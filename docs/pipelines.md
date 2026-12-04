# The registry and pipelines

How a release pipeline asks for a scan, and why it cannot choose what the scan touches.

## The registry

`seamline run` takes the app's name, version, commit and environment from the pipeline, and everything else from the harness's registry (`deploy/local/registry.json`): the target and its hosts, personas, the sign-in check path, allowed methods, denied paths, which plugins run and their budgets. The scanned repository supplies none of it. Plugins marked `read_only` get a ticket that allows only GET, HEAD and OPTIONS.

The registry's fields, with `deploy/local/registry.json` as the worked example:

| Field | What it holds |
| --- | --- |
| `proxy_url` | Where plugins reach the scope proxy |
| `runner` | How plugins are started: `kind` is `docker` or `ecs` (`exec` starts plugins as local processes with no sandbox and is for development and tests only), with the Docker `network` or the ECS cluster, subnets, security groups and transit bucket |
| `canary` | The plugin that runs the sign-in check |
| `plugins` | Each plugin's `image` (or `task_definition` on ECS, or `command` for `exec`), whether it is `read_only`, any model `services` it may call with `service_requests` as their budget, and `env`, extra non-secret settings handed to the plugin (names beginning `SEAMLINE_PROXY`, and `SEAMLINE_JOB` and `SEAMLINE_WORK`, are the harness's own and are refused). The registry does not load if a plugin a profile lists, or the sign-in check when an app has personas, lacks the field its runner needs; that check does not show the image exists |
| `apps.<name>.environments` | Per environment, the `base_url` and the `hosts` a plugin may reach |
| `apps.<name>.personas`, `canary_path`, `methods`, `deny_paths` | Who the plugins test as, the path that proves a sign-in, and what they may and may not send |
| `apps.<name>.persona_identities` | Optional. What the app puts in a resource's owner field for each persona's test account, so persona-swap can tell whose a shared resource is ([design](design.md#declaring-authorization-intent)) |
| `apps.<name>.profiles` | Named lists of `plugins` with `max_requests` and `max_minutes`. A release is scanned with `release-fast` unless another is named, so every app needs a profile with that name. `parallel` (optional, up to 8) runs that many of the profile's plugins at the same time; without it they run one after another. The record and the findings file keep the listed order either way. Plugins that run together send their traffic together, and one that writes data can change what another reads, so use it for a target that can take both. A profile with `parallel` above 1 may not include persona-swap with writes turned on; the registry does not load |
| `apps.<name>.allow_services` | Model services this app's plugins may use |
| `apps.<name>.gate` | The [release gate](gate.md) policy |
| `apps.<name>.pipeline` | Which pipeline may request scans, described below |
| `sinks` | Where finished runs are sent ([sinks](sinks.md)) |
| `release_source` | The release record system, for pipelines that cannot prove their job |

Before any plugin runs, the orchestrator runs a sign-in check as every persona. If one cannot sign in, the run is an error and no plugin is started: an unauthenticated scan that finds nothing is not a pass. The same check runs again after the last plugin, and the result is in the run record as `canary_after`. If a persona can no longer sign in by then, the run is an error: its sessions were lost part-way, so a plugin that found nothing may have been testing as nobody. A plugin's findings are accepted only if each one matches the spec and names the job that plugin was given.

Once a run has started, anything that goes wrong ends it as an error record that is stored and sent to the sinks like any other: a document that cannot be read, a plugin that cannot be started, output that cannot be collected. A release refused before that point (an unknown app, a production environment name) leaves no record. A run cut off by a restart is recorded as an error when the service next starts.

## Pipelines

A pipeline does not hold the signing key or run the scan. It asks the harness service, and proves which pipeline it is with its CI system's workload token (OIDC). In the registry, each app names the one pipeline allowed to request its scans:

```json
"pipeline": {
  "issuer": "https://token.actions.githubusercontent.com",
  "audience": "https://seamline.example.test",
  "match": { "repository_id": ["123456789"], "ref": ["refs/heads/main"] }
}
```

The service verifies the token's signature, issuer, audience and expiry, then requires every claim in `match`. What the request says about itself counts for nothing.

- **Bind to the repository's numeric ID.** A name can be renamed or re-registered by someone else. A GitHub binding without `repository_id`, or without `ref` or `environment`, is refused when the registry loads.
- **The scanned commit is the token's commit.** A request naming any other commit is refused, so a pipeline cannot have one build scanned and ship another.
- **One token starts one run**, and one run per app and environment happens at a time.
- **Only the bound pipeline can read a run.**
- An app with no binding cannot be scanned through the service at all.

In a workflow (full example in `examples/github-actions/release-scan.yml`):

```yaml
permissions:
  id-token: write
  contents: read
steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  - uses: juliedavila/seamline/.github/actions/scan@<commit SHA>  # a commit of this repository, never a branch name
    with:
      harness-url: https://seamline.example.test
      audience: https://seamline.example.test
      app: orders-api
      version: ${{ github.sha }}
      env: staging
      openapi: api/openapi.json
```

In `enforce` mode the step fails unless the gate passes. In `warn` mode, or with no gate policy, it fails only when the scan itself is partial or an error. In every mode it fails if the harness is unreachable, refuses the request, or does not answer in time. Make the job a required check so it cannot be skipped. When the workflow is cancelled, the Action asks the harness to stop the scan it started.

**Calling the service from another CI system.** The Action is a thin wrapper over four endpoints. `seamline serve` listens on `127.0.0.1:8070` unless `-listen` says otherwise, so a service that pipelines must reach needs `-listen` set.

| Request | Answer |
| --- | --- |
| `POST /v1/runs` with `Authorization: Bearer <workload token>` and a JSON body of `app`, `version`, `commit`, `env`, and optionally `profile`, `openapi` (the document as text) or `release_id` | `202` with `run_id` and `state` of `running` |
| `GET /v1/runs/<run_id>` with a fresh token from the same pipeline | `200` with `state` of `running` or `finished`, and the `record` once finished |
| `DELETE /v1/runs/<run_id>` with a fresh token from the same pipeline | Stops that one run. `202` with `state` of `running` when the run was still going: it finishes within moments as an `error` whose `problem` names the caller. `200` with the `record` when it had already finished, which changes nothing |
| `GET /healthz` | `200` |

Refusals carry an `error` text: `400` a malformed request, `401` a token that does not verify, `403` a pipeline not bound to the app or naming another commit or profile, `404` an unknown run, `409` a token already used or a scan of that app already running, `429` the harness at its limit, with a `Retry-After` header, `500` a fault in the harness, `502` the release record system or the OpenAPI document's source unreachable.

**Profiles.** A profile is a named list of plugins and budgets in the registry. A release is scanned with the app's `release-fast` profile. A pipeline may ask for another one only if the app's binding lists it under `profiles`, for example `"profiles": ["release-deep"]` for a nightly job; any other name is refused with 403. This keeps the choice of plugins with the harness.

**The OpenAPI document.** A pipeline proves which commit it runs at, but a document it sends is only what it says the document is. A pipeline that sent an older one would have the gate compare the wrong thing. To close that, give the binding an `openapi_source`, and the harness reads the document from the repository host at the proven commit and ignores what the pipeline sent:

```json
"openapi_source": {
  "url": "https://api.github.com/repos/example/orders-api/contents/openapi.json?ref={commit}",
  "accept": "application/vnd.github.raw",
  "token_env": "SEAMLINE_REPO_TOKEN"
}
```

The URL must be HTTPS and name `{commit}` once. The token is the harness's own read-only credential for that repository; the harness needs a network route to the host. Only a full commit ID is fetched, redirects are not followed, and if the document cannot be read no run starts. The run record's `release.openapi_from` says `harness` or `pipeline`. Without `openapi_source` the harness believes the pipeline about the document.

Other CI systems that issue OIDC workload tokens fit the same binding: set `issuer`, `audience`, the claims to `match`, and `commit_claim` if the commit is not in `sha`.

## Pipelines that cannot prove their job

Some CI systems give a job no identity of its own. The usual case is a shared build server: every job on it can obtain the same application credential, so a token shows which application is asking, but not which job, branch or commit. A token like that cannot carry the binding above.

**For these pipelines the harness takes one thing from the request, a release ID, and looks the release up itself** in the organization's release record system. The commit and version come from the record; when the record has no version, the run is named after the release ID. The app, the environment and the profile are still the request's, and each is checked against the registry: the token must be the app's, the environment one the app has, the profile one its binding permits. Without `openapi_source`, the document's text is the pipeline's too.

Tell the harness how to read a record, once, in the registry:

```json
"release_source": {
  "url": "https://releases.example.test/v1/releases/{id}",
  "token_env": "SEAMLINE_RELEASES_TOKEN",
  "fields": { "component": "component.name", "commit": "artifact.commit", "version": "artifact.version" },
  "require": { "status": ["open", "approved"] }
}
```

Then bind the app:

```json
"pipeline": {
  "issuer": "https://idp.example.test",
  "audience": "https://seamline.example.test",
  "match": { "client_id": ["orders-api-deployer"] },
  "commit_from": "release_source",
  "release_component": "orders",
  "reveal": "decision"
}
```

| Field | Meaning |
| --- | --- |
| `release_source.url` | The record's address, with `{id}` where the release ID goes |
| `release_source.token_env` | Environment variable holding the harness's own read-only credential for the release system. `header` and `prefix` change how it is sent; the default is `Authorization: Bearer` |
| `release_source.fields` | Where the component, commit and version are in the record, as dot-separated paths. Defaults: `component`, `commit`, `version` |
| `release_source.require` | Values a record must have before it is scanned |
| `commit_from` | `release_source` to take the commit from the record. The default, `token`, takes it from the workload token |
| `release_component` | The app's name in the release system, when it differs from its name in the registry |
| `reveal` | `decision` lets the caller read back the release it asked about, the scan's status and times, the finding count, and the gate's decision and mode. Findings, plugin results and reasons are left out. The default, `record`, is the whole run record |

What the service does with a request under this binding:

1. Verifies the token and the `match` claims, as for any pipeline.
2. Reads the release record with its own credential. A release ID that is malformed never leaves the harness.
3. Refuses if the record does not exist, is not in a required state, names no commit, or belongs to another component.
4. Scans the commit the record names, and records the release ID on the run and on every event sent to the sinks.

If the release system cannot be read, the service answers 502. That is an error to retry, not a pass and not a scan of whatever the pipeline claimed.

**What this binding does not give you.** Anyone who can obtain the same token can start a scan of the app's release, and can do so repeatedly: there is no per-job token to hold to one run. They cannot choose which commit is scanned or how it is judged, and they can pick only among the environments and profiles the registry gives the app, and one scan per app and environment runs at a time. Use `"reveal": "decision"` so they also learn nothing about the app's flaws; the full record goes to the sinks. A GitHub binding cannot use `commit_from: release_source`, because that would only weaken it.

**Where the decision is enforced.** With this binding the pipeline need not wait for the scan. Every finished run is sent to the sinks as a `seamline.run.finished` event that carries the gate's decision and the release ID (the webhook sink signs it), so the system that approves production releases can require a passing decision for that release. See [sinks](sinks.md).

A job requests the scan with `examples/jenkins/resources/seamline/request-scan.sh`, which needs only `curl`, and `jq` when it waits:

```sh
SEAMLINE_URL=https://seamline.example.test SEAMLINE_APP=orders-api SEAMLINE_ENV=qa \
SEAMLINE_RELEASE_ID="$RELEASE_ID" SEAMLINE_TOKEN_COMMAND=./get-token.sh \
  sh request-scan.sh
```

It starts the scan and returns. With `SEAMLINE_WAIT=1` it waits and exits with the gate's verdict instead. `examples/jenkins/vars/seamlineScan.groovy` wraps it as a Jenkins shared-library step. CI runs that step on a real Jenkins in a container (`TestTheJenkinsStepOnARealJenkins`, image in `examples/jenkins/test`): it starts a scan, waits for a decision, fails the build on a refusal, and an argument cannot run a command on the build agent.

Move an app to the ordinary binding as soon as its CI system can issue per-job tokens that name the commit.

## Current limits

`seamline serve` speaks plain HTTP unless given a certificate, so put it behind TLS; the runners must be able to reach it; and the build that ships is tied to the scan by commit only, not by image digest.
