# Seamline

Seamline is a small harness for running dynamic security tests at release time. A release triggers a job; the harness runs containerized attack plugins against the new build; every plugin emits the same finding objects. Scanners and AI agents are interchangeable plugins. Identity, scope and evidence belong to the harness, not to any plugin.

> **Status: early scaffold (spec 0.1).** The scope proxy (including HTTPS interception and persona injection), the identity broker, the orchestrator and `seamline` CLI, the spec, the demo API and three plugins work and are tested. A GitHub Actions job can request a scan with its own workload identity, and the run ends in a release decision from the gate. Everything is verified locally under Docker and in CI. An AWS target (ECS Fargate, Terraform) is written and validated but has not been run on AWS. See [Roadmap](#roadmap).

> **This is an attack tool.** Use it only against systems you own or are authorized to test, and only in pre-production. Read [docs/responsible-use.md](docs/responsible-use.md).

## What works today

| Piece | What it does | Where |
| --- | --- | --- |
| Scope proxy | The only route from a plugin to a target. Per-job credentials, host allowlist, method and path rules, request budget, and a hard block on link-local and cloud metadata addresses. Applies the same rules to HTTPS by intercepting TLS with a name-constrained, in-memory CA | `cmd/seamline-proxy`, `internal/proxy` |
| Persona injection | A plugin names a persona in a header; the proxy attaches that persona's session and counts how the app answered. The plugin never holds a token | `internal/proxy` |
| Orchestrator and CLI | `seamline run` turns a release into a run: a fresh job and a signed, short-lived ticket per plugin, a sign-in check before anything else, each plugin started in a container on the sandbox network, findings checked against the spec, and one run record | `cmd/seamline`, `internal/orchestrator`, `internal/ticket` |
| AWS target | A runner that starts each plugin as a Fargate task with no IAM role, moving job files and output through S3 by presigned URL, and Terraform for the network, services and roles. Validated in CI, not yet run on AWS | `deploy/aws`, `internal/orchestrator/ecs.go`, `internal/jobio`, `internal/sigv4`, `cmd/seamline-io` |
| Harness service and GitHub Action | `seamline serve` takes scan requests from pipelines. A pipeline authenticates with its CI system's workload token, and may only scan the app the registry binds it to, at the commit the token names. The Action requests the scan, waits, and fails the job if the gate blocks the release | `internal/server`, `.github/actions/scan`, `examples/github-actions` |
| Sinks | Every finished run is sent to a central store: files to S3, and a signed summary event to a webhook or an SQS queue. A run that could not be recorded is an error | `internal/sink` |
| Release gate | Turns a run into pass, review, fail or error, from the harness's policy: blocking severity, suppressions with an approver and an expiry, approval for widened access, and floor rules | `internal/gate`, `internal/intent` |
| Identity broker | Signs test identities in through the identity provider's real login flow and hands the sessions to the proxy only. Signs in only against an allowlist of non-production issuers, asks OPA which personas a job may have, and ships a negative test that fails unless a production stand-in refuses those sessions | `cmd/seamline-broker`, `internal/broker`, `internal/oidc` |
| Agent plugin | An AI model probing the app with two tools: send one request through the proxy, and report a finding. It holds no model key, sees redacted responses, and a finding is confirmed only when the plugin replays it and a fixed rule holds. Tested against a scripted stand-in model only | `internal/plugins/agent`, `cmd/plugin-agent`, `internal/redact`, `internal/modeltest` |
| Persona-swap plugin | The first plugin. Replays one persona's request as another to find authorization flaws, and reports them as spec-valid findings with evidence | `cmd/plugin-persona-swap`, `internal/plugins/personaswap` |
| Schemathesis plugin | Adapter for the Schemathesis API fuzzer. Runs the upstream tool through the proxy, confirms each failure by replay and reports it as a finding | `cmd/plugin-schemathesis`, `internal/plugins/schemathesis`, `plugins/schemathesis` |
| Nuclei plugin | Adapter for the Nuclei template scanner. Runs HTTP templates from a curated directory through the proxy, unauthenticated and as a persona, and replays each match before filing it | `cmd/plugin-nuclei`, `internal/plugins/nuclei`, `plugins/nuclei` |
| Spec 0.1 | JSON Schemas for the job, plugin manifest, finding and environment profile, with a dependency-free validator | `spec/`, `internal/spec` |
| Demo API | A deliberately vulnerable orders API with four seeded, documented flaws | `cmd/demo-api`, `internal/demoapi`, `demo/FLAWS.md` |
| Proof tests | End-to-end tests that back Seamline's claims by running the real proxy in front of the demo API | `internal/proof` |
| Tailoring kit | Instructions for a coding agent to adapt Seamline to a private environment | `adapt/AGENTS.md` |

## Quick start

Requires Go 1.24 or later. There are no third-party Go dependencies.

```sh
go test ./...
```

Run every end-to-end check against the local stack (requires Docker, Go, `jq`, Python 3 and `openssl`):

```sh
deploy/local/check.sh
```

This is the script CI runs. It starts the stack, runs each stage, prints one line per check and stops the stack. Lines marked `guard` protect a security property; a failing one is a security regression. To run some stages only, name them: `deploy/local/check.sh up smoke`.

To run the pieces by hand:

```sh
go run ./cmd/seamline keygen -out deploy/local/keys
docker compose -f deploy/local/compose.yaml up --build -d
docker compose -f deploy/local/compose.yaml run --rm negative-test
docker compose -f deploy/local/compose.yaml run --rm smoke
docker compose -f deploy/local/compose.yaml run --rm persona-swap
docker compose -f deploy/local/compose.yaml run --rm schemathesis
docker compose -f deploy/local/compose.yaml run --rm nuclei
```

The stack includes Keycloak, so the first commands wait up to a few minutes while it starts.

The negative test signs each test identity in to the demo realm, presents the session to a stand-in for a production API that trusts a different realm, and fails unless every session is refused.

The smoke container stands in for a plugin. It sits on a network whose only neighbour is the proxy, and checks that in-scope requests pass, that out-of-scope hosts, denied paths, disallowed methods and metadata addresses are blocked, that personas are attached and swapped by the proxy, and that it has no direct route to the target, the identity broker or the identity provider.

The persona-swap run prints a summary. Against the demo API it reports two findings: an order readable by a user who does not own it, and an admin operation reachable by a customer. The summary also says how many authenticated operations declare who may call them, and lists the ones that do not.

The Schemathesis run reports one finding: a server error on generated input to `POST /orders`.

The Nuclei run reports one finding: a debug endpoint that exposes configuration without sign-in.

Those commands start one plugin at a time against a fixed demo job. To scan a release the way a pipeline would:

```sh
docker compose -f deploy/local/compose.yaml --profile plugins build
go build -o bin/seamline ./cmd/seamline
bin/seamline run \
  -registry deploy/local/registry.json -key deploy/local/keys/ticket.key \
  -app orders-api -version 0.1.0 -commit 0000000 -env local \
  -openapi internal/demoapi/openapi.json
```

It checks that every persona can sign in, runs the three plugins in turn, and prints a run record with four findings and the gate's decision. Output goes to `seamline-runs/<run id>/`. Against the demo API the decision is `fail` and the command exits 3, because the demo's flaws are real.

Between them the three plugins find all four flaws seeded in the demo API (`demo/FLAWS.md`), and none of them holds a credential.

## Design rules

These hold in every deployment. The tailoring kit treats them as invariants.

1. **Plugins never hold credentials or sessions.** The job file carries persona names only.
2. **All plugin traffic leaves through the scope proxy.** Scope is enforced outside the plugin, so a misbehaving template or agent cannot leave it.
3. **Test identities live only in a non-production realm** that no production app trusts.
4. **No network route from scanning to production.**
5. **The harness decides targets and gate mode**, never the repository being scanned.
6. **A failed or unauthenticated scan is never a pass.**

More in [docs/design.md](docs/design.md) and [docs/threat-model.md](docs/threat-model.md).

## Scope proxy configuration

```json
{
  "listen": ":8080",
  "upstream_ca_file": "/etc/seamline/preprod-ca.pem",
  "broker": { "url": "http://broker:8090", "token_env": "SEAMLINE_BROKER_TOKEN" },
  "allowed_issuers": ["https://id.example.test/realms/nonprod"],
  "jobs": [
    {
      "job_id": "demo-job",
      "app": "orders-api",
      "env": "staging",
      "token_sha256": "<sha256 of the job token, lowercase hex>",
      "allowed_hosts": ["orders.example.test:443"],
      "methods": ["GET", "HEAD", "OPTIONS", "POST"],
      "deny_paths": ["/logout", "/account/close"],
      "max_requests": 20000,
      "intercept_tls": true,
      "personas": {
        "customer_basic": {
          "header": "Authorization",
          "prefix": "Bearer ",
          "broker": true
        }
      }
    }
  ]
}
```

**Job credentials.** A plugin uses the proxy with its job ID as the username and its job token as the password: `http://<job_id>:<token>@proxy:8080`. The configuration stores only the token's hash.

**HTTPS.** With `intercept_tls`, the proxy terminates TLS so method, path, budget and persona rules apply to HTTPS exactly as they do to HTTP. It still verifies the target's own certificate (add a private CA with `upstream_ca_file`). The interception CA is created in memory at startup, so its key is never on disk, and it is name-constrained to the hosts in scope: it cannot issue a certificate a client would accept for any other name. Plugins fetch its certificate from `http://proxy:8080/.seamline/ca.pem`. **Only plugin containers should trust it.**

Without `intercept_tls`, `CONNECT` is refused unless a job sets `allow_tunnel`, and a tunnel is not inspected.

**Personas.** A plugin adds `X-Seamline-Persona: customer_basic` to a request. The proxy removes that header, attaches the persona's session, and strips any `Set-Cookie` from the response. With `"broker": true` the proxy fetches the persona's session from the identity broker on first use, keeps it in memory and renews it before it expires. It attaches a session only if the token names an issuer in `allowed_issuers`; if no valid session is available the request is not sent at all. A persona can instead take a fixed value from the proxy's environment with `value_env`, for apps that have no login to drive. A credential the plugin supplies itself for a harness-managed header is dropped. A persona can be bound to specific hosts with `hosts`.

**Authentication coverage.** `GET http://proxy:8080/.seamline/stats`, sent with the job's proxy credentials, returns per-persona counts of authenticated and rejected responses. A scan whose personas show no authenticated responses never got past the login.

Current limits, each on the roadmap:

- **Response bodies are not scrubbed.** If an app echoes a token in a response body, the plugin can read it. Keep token and login endpoints on the deny list.
- **Budgets are counted per proxy.** With several proxy replicas, a job must stay on one replica or its budget becomes approximate.

## Job tickets

The proxy keeps no list of jobs. For each job the orchestrator signs a ticket that states the job's hosts, methods, denied paths, budget, personas and expiry, and the plugin presents it as its proxy password. The proxy verifies the signature and enforces the ticket.

```json
"tickets": {
  "public_key_files": ["/etc/seamline/ticket.pub"],
  "max_ttl_seconds": 1800,
  "max_requests": 20000,
  "scopes": [
    { "app": "orders-api", "env": "staging", "hosts": ["orders.example.test:443"],
      "methods": ["GET", "HEAD", "OPTIONS", "POST"], "deny_paths": ["/logout"], "intercept_tls": true }
  ]
}
```

**The proxy's scopes are a ceiling.** A ticket is refused if it names a host, method, budget or lifetime beyond the scope for its app and environment, and a production environment cannot be a scope. A stolen signing key therefore cannot aim a job at anything the proxy was not already configured to reach.

**The proxy cannot mint jobs.** It holds only the public key and has no interface for adding jobs.

**Tickets are not secrets from the plugin.** A ticket states scope and carries no credential. It cannot be revoked, so it expires shortly after the plugin's time limit.

**The signing key is the thing to protect.** `seamline keygen` writes it to a file; in a deployment it belongs in a key management service. Fixed `jobs` in the proxy configuration still work alongside tickets.

## The registry

`seamline run` takes the app's name, version, commit and environment from the pipeline, and everything else from the harness's registry (`deploy/local/registry.json`): the target and its hosts, personas, the sign-in check path, allowed methods, denied paths, which plugins run and their budgets. The scanned repository supplies none of it. Plugins marked `read_only` get a ticket that allows only GET, HEAD and OPTIONS.

Before any plugin runs, the orchestrator runs a sign-in check as every persona. If one cannot sign in, the run is an error and no plugin is started: an unauthenticated scan that finds nothing is not a pass. A plugin's findings are accepted only if each one matches the spec and names the job that plugin was given.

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
  - uses: actions/checkout@v4
  - uses: juliedavila/seamline/.github/actions/scan@main  # pin to a commit SHA
    with:
      harness-url: https://seamline.example.test
      audience: https://seamline.example.test
      app: orders-api
      version: ${{ github.sha }}
      env: staging
      openapi: api/openapi.json
```

The step fails unless the gate passes, and it also fails if the harness is unreachable, refuses the request, or does not answer in time. Make the job a required check so it cannot be skipped.

Other CI systems that issue OIDC workload tokens fit the same binding: set `issuer`, `audience`, the claims to `match`, and `commit_claim` if the commit is not in `sha`.

Current limits: `seamline serve` speaks plain HTTP unless given a certificate, so put it behind TLS; the runners must be able to reach it; and the build that ships is tied to the scan by commit only, not by image digest.

## Agent plugin

The agent plugin lets an AI model probe the app. The model is boxed in by the plugin and the proxy, not by its own good behaviour.

> **Tested against a scripted stand-in model only.** The tests and CI prove the containment, the replay rule and the reporting. They say nothing about how well a real model finds flaws.

| Control | How |
| --- | --- |
| Two tools | `http_request` (a path on the target, never a URL) and `report_finding`. A call to any other tool gets an error |
| No credentials | The proxy attaches persona sessions and the model API key. The plugin has neither |
| Scope | Every request goes through the scope proxy: hosts, methods, denied paths and budget as for any plugin. The plugin is read-only by default |
| Data to the model | Response bodies are redacted (tokens, keys, passwords, emails, card and social security numbers, private keys) and capped at 4,000 bytes before the model sees them, and are passed as labelled data. The proxy then redacts every request to the model again, whatever the plugin did, and counts what it had to remove |
| Findings | The plugin checks each claim itself. `unauthorized_access`, `unauthenticated_access` and `server_error` are confirmed only if a replay reproduces them against the declared intent. `cross_user_read` is confirmed only if the app's own listings show the object belongs to one persona and another persona gets it back unchanged. A claim that fails its check is discarded; anything else is recorded as unconfirmed, which the gate treats as a warning |
| Limits | Tool calls, tokens, target requests, model calls and time |
| No silencing | There is no tool to close, suppress or downgrade a finding |

A run that finds nothing is not evidence of coverage, and the summary says so.

**The model is a proxy service.** A service is a narrow exception to "plugins reach only their target": one host, listed methods and path prefixes, its own budget, and a credential the proxy attaches.

```json
"services": {
  "model": {
    "host": "api.anthropic.com:443",
    "header": "x-api-key",
    "value_env": "SEAMLINE_MODEL_KEY",
    "path_prefixes": ["/v1/messages"]
  }
}
```

**Redaction at the boundary.** The model service is where data leaves the harness, so the proxy redacts the body of every request to it. It walks the JSON instead of matching on its text, because the data that matters is nested: an app response inside a tool result inside a model request, each escaped inside the one above. A request with nothing to remove passes through byte for byte. The count of what the proxy removed is in the job's proxy statistics and in the agent's summary as `proxy_redactions`; it should be zero, and anything else means the plugin's own redaction missed something. Set `"no_redaction": true` on a service only if its requests must not be altered.

For a gateway that speaks the chat-completions shape, use `"header": "Authorization"`, `"prefix": "Bearer "` and `"path_prefixes": ["/v1/chat/completions"]`.

Three things must all agree before an agent runs against an app: the proxy's ticket scope for the app lists the service, the registry's app entry has `"allow_services": ["model"]`, and a profile includes the plugin. Allowing the service for an app is the decision that a model provider may see that app's redacted responses.

```json
"agent": {
  "image": "seamline-plugin-agent:0.1.0",
  "read_only": true,
  "services": ["model"],
  "service_requests": 60,
  "env": {
    "SEAMLINE_MODEL_API": "anthropic",
    "SEAMLINE_MODEL_URL": "https://api.anthropic.com",
    "SEAMLINE_MODEL": "<model name>"
  }
}
```

`SEAMLINE_MODEL_API` is `anthropic` (the Messages API) or `openai` (the chat-completions shape).

Current limits: redaction is a filter of known shapes, not a guarantee, so use pre-production data; and a cross-user read can be confirmed only where the API has a listing that shows who an object belongs to.

## Sinks: where results go

A run directory on the harness is not somewhere other systems can look. List sinks in the registry and every finished run is sent to each.

```json
"sinks": [
  { "kind": "s3", "bucket": "security-findings", "prefix": "seamline", "region": "eu-west-1" },
  { "kind": "webhook", "url": "https://hooks.example.test/seamline", "secret_env": "SEAMLINE_SINK_SECRET" },
  { "kind": "sqs", "queue_url": "https://sqs.eu-west-1.amazonaws.com/123456789012/seamline-runs", "region": "eu-west-1", "optional": true }
]
```

| Sink | Receives |
| --- | --- |
| `s3` | `run.json`, `findings.jsonl`, the gate decision and the OpenAPI document, under `PREFIX/app=APP/env=ENV/date=YYYY-MM-DD/run=RUN_ID/`. That layout can be queried by app, environment and date. Evidence files are stored only with `"include_evidence": true`, because they hold requests and responses from the app |
| `webhook` | A JSON event: run ID, release, status, finding count, the gate's decision with its blocking flaws, and where the files were stored |
| `sqs` | The same event, as a message |

**Findings are stable data.** Each finding is an OCSF Vulnerability Finding with a fingerprint (`finding_info.uid`) that is the same every time the same flaw is found, and a correlation key shared by every plugin that finds it. A consumer can upsert on either and track one flaw across releases.

**Webhook events are signed.** `X-Seamline-Signature` is `sha256=` followed by the hex HMAC-SHA256 of `TIMESTAMP.BODY`, using the shared secret, where `TIMESTAMP` is the `X-Seamline-Timestamp` header. Check the signature and reject old timestamps. Server errors are retried twice; a refusal is not.

**An unrecorded run is an error.** If a sink fails and is not marked `"optional": true`, the run's status and the gate's decision become `error`, whatever was found. A pass nobody can find later is not a pass.

`seamline gate` sends its new decision to the same sinks as a `seamline.gate.decided` event. The S3 and SQS sinks use the AWS CLI and have been tested against a stand-in for it, not against AWS.

## Release gate

An app's gate policy lives in the registry, so the scanned repository cannot set the mode, suppress a finding, approve its own change or relax a rule.

```json
"gate": {
  "mode": "enforce",
  "block_severity": 4,
  "floor": [
    { "path_prefix": "/admin", "only": ["admin"] },
    { "path_prefix": "/", "require_declared": true }
  ],
  "suppressions": [
    { "fingerprint": "<finding uid>", "reason": "fix ships in 2.4", "approved_by": "security-lead", "expires": "2027-01-31" }
  ],
  "intent_approvals": [
    { "document_sha256": "<sha256 of the OpenAPI document>", "approved_by": "security-lead", "reason": "support console" }
  ]
}
```

| Decision | Meaning | Exit code (enforce) |
| --- | --- | --- |
| `pass` | Nothing stands in the way | 0 |
| `error` | The scan cannot be trusted: it failed, stopped early, or a persona could not sign in | 1 |
| `fail` | A confirmed flaw at or above `block_severity`, or a broken floor rule | 3 |
| `review` | The release widens who may reach something, and security has not approved it | 4 |

In `warn` mode the same decision is reported and nothing is blocked.

**Findings.** One flaw reported by several plugins counts once. Flaws below the threshold, and unconfirmed ones, are warnings.

**Suppressions** need a reason, an approver and an expiry date, apply to one fingerprint, and stop applying after the date. One that runs more than 180 days is ignored.

**Widened access.** The harness keeps the last accepted OpenAPI document for each app and environment and compares each release with it. Adding a persona to an allowed list, opening an operation to `*`, removing a declaration, removing sign-in, or adding a privileged persona makes the decision `review`. Security approves by adding the new document's hash to `intent_approvals`, then `seamline gate -run <dir>` judges the same run again without rescanning. Narrowing needs nobody. This is what stops a team from silencing an authorization finding by editing the declaration the finding was measured against.

**Floor rules** are the harness's own: an operation under `/admin` may only ever allow `admin`, whatever the app declares. An approval does not cover a floor violation.

Current limits: the first document seen for an app is accepted as the baseline with nothing to compare it with; a new operation is reported but not flagged, so sensitive paths need a floor rule; and the state directory and registry must be writable only by the harness.

## Identity broker configuration

```json
{
  "listen": ":8090",
  "caller_token_env": "SEAMLINE_BROKER_CALLER_TOKEN",
  "allowed_issuers": ["https://id.example.test/realms/nonprod"],
  "opa_url": "http://opa:8181/v1/data/seamline/broker/allow",
  "apps": {
    "orders-api": {
      "issuer": "https://id.example.test/realms/nonprod",
      "client_id": "orders-web",
      "redirect_uri": "https://orders.example.test/callback",
      "personas": {
        "customer_basic": { "username": "alice", "password_env": "SEAMLINE_IDENTITY_ALICE" }
      }
    }
  },
  "negative_tests": [
    { "app": "orders-api", "env": "staging", "persona": "customer_basic", "url": "https://orders.example.com/whoami" }
  ]
}
```

**Non-production only.** `allowed_issuers` is required. The broker refuses to start if any app names an issuer outside it, refuses any request for a production environment, and discards a token whose issuer is not the one it asked for. These checks are in code and do not depend on the policy. The proxy repeats the issuer check with its own list.

**Real login path.** The broker loads the identity provider's login page, submits the form and exchanges the code with PKCE, as a browser would. It does not use the password grant. An identity that needs an extra step (a password change, a second factor) fails to sign in; the broker does not work around it.

**Policy.** Before each sign-in the broker asks OPA whether this app, environment, persona and issuer are allowed (`deploy/local/opa/broker.rego`). No answer means no session.

**Callers.** Only a caller with the broker token gets a session. In the reference stack that is the proxy, and plugins have no network route to the broker.

**Negative test.** `seamline-broker -negative-test` signs each listed identity in and presents its session to a URL that must refuse it. It fails if any session is accepted, and also if a check could not be made. Run it on a schedule against production.

Current limits: test identity passwords come from the environment (use a secret store), the login driver handles a username-and-password form only, and the broker authenticates its caller with a shared token rather than a workload identity.

## What the repository pulls

Everything is pinned to content, not to a name that can be moved:

- GitHub Actions by commit SHA.
- Container images by digest, in every Dockerfile and in the Compose file.
- The Schemathesis image's Python packages by exact version and hash (`plugins/schemathesis/requirements.txt`).
- The Terraform AWS provider by version and hash (`deploy/aws/.terraform.lock.hcl`).
- The Go code has no third-party dependencies.

`scripts/check-pins.sh` runs in CI and fails if an unpinned Action, image or `pip install` is added. Dependabot proposes updates as pull requests, which CI runs against the whole stack.

When you use the release-scan Action in your own workflow, pin it to a commit of this repository the same way.

## Repository layout

```
spec/            schemas and examples
cmd/             seamline (CLI), seamline-proxy, seamline-broker, demo-api, plugins
internal/orchestrator  runs, registry, runners
internal/ticket  signed job tickets
internal/gate    release decision
internal/sink    S3, webhook and SQS sinks for finished runs
internal/server  harness service for pipelines
.github/actions/scan  GitHub Action that requests a scan
examples/        example release workflow
internal/intent  declared authorization intent and how it changed
internal/proxy   scope proxy
internal/broker  identity broker
internal/oidc    token verification, and a test identity provider
internal/spec    schema validator
internal/demoapi vulnerable demo API
internal/pluginkit  shared plugin runtime
internal/plugins    plugin implementations
plugins/         plugin manifests
internal/proof   proof tests
deploy/local/    Docker Compose stack: proxy, broker, Keycloak, OPA, demo API
deploy/aws/      Terraform for ECS Fargate (not yet run on AWS)
demo/            seeded-flaw catalogue
adapt/           tailoring kit for coding agents
docs/            design, threat model, responsible use
```

## Roadmap

1. ~~TLS interception and persona injection in the proxy.~~ Done.
2. ~~Identity broker on Keycloak and OPA, with a demo realm and a negative test proving a second realm rejects its tokens.~~ Done.
3. ~~Orchestrator with a local runner, and the `seamline` CLI.~~ Done, with signed job tickets.
3a. ~~Release gate: findings policy, flagging widened authorization intent, harness floor rules.~~ Done.
4. ~~Plugins: persona-swap, Schemathesis and Nuclei.~~ Done.
5. ~~Proof that each seeded flaw is found and reported as a valid finding.~~ Done: all four, checked in CI with the real tools.
6. ~~GitHub Actions workflow for release-time scans.~~ Done, with the harness service and pipeline bindings.
7. AWS as a second deployment target. Written and validated; needs a first real deployment (see `deploy/aws/README.md`).
8. ~~Agent plugin, behind the same contract.~~ Done against a scripted model. Not yet run with a real model.

## License

MIT. See [LICENSE](LICENSE).
