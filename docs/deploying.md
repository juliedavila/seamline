# Deploy Seamline at your scale

This page is for the security or platform engineer who will run Seamline. It describes four levels, from a laptop demo to an organization-wide service, and says for each one what you run, what you configure, how to check it, and what this repository has and has not tested. It also says [what to do when the service is down and which signals to watch](#operating-the-harness-service).

**Start at level 1 and move up one level at a time.** Each level reuses everything from the one before it. The six [design rules](../README.md#design-rules) hold at every level; none of them is relaxed to make a smaller deployment easier.

## Choose a level

| | 1. Demo | 2. One team | 3. Shared service | 4. Organization on AWS |
| --- | --- | --- | --- | --- |
| Apps scanned | The demo API | 1 to a few | Many | Many |
| Who starts a scan | You, by hand | You or one pipeline, with the CLI | Each app's own pipeline, through the harness service | Each app's own pipeline, through the harness service |
| Command | `deploy/local/check.sh` | `seamline run` | `seamline serve` and the GitHub Action | `seamline serve` on ECS |
| Where plugins run | Docker on your machine | Docker on one host | Docker on one host | One Fargate task per plugin |
| Where results go | A local directory | A local directory | S3, a signed webhook or SQS | S3, a signed webhook or SQS |
| Sinks tested | A signed webhook, by `check.sh` | Not used | The webhook, in CI. S3 and SQS in CI, against a stand-in and against AWS itself | S3 and SQS, from inside the VPC on a test run |
| Who holds the signing key | You | The host | The harness service only | The harness service only |
| Tested in this repository | Yes, in CI on every change | The command is, in CI; your app's wiring is yours to test | Yes, in CI, with real GitHub workload tokens | The Terraform passes validation in CI and is not applied there. Applied by hand four times to a test account |

**Words this page uses.** The [README](../README.md#words-used-here) defines harness, scope proxy, identity broker, registry, plugin, persona, sink and gate. Four more:

- **Profile:** a named list of plugins in the registry, with each one's time and request limits.
- **Ticket:** the signed statement of what one plugin's job may reach, which the harness writes and the proxy enforces.
- **Baseline:** the last OpenAPI document the gate accepted for an app and environment. Each release is compared with it.
- **First sighting:** the run in which a flaw was first reported, kept so a later run can tell a new flaw from a known one.

## What every level needs

These come from the design rules and do not change with scale.

- **A pre-production instance of the app.** Seamline refuses environments named `prod`, `production`, `live` or `prd`, and the network must give it no route to production.
- **Test identities in a non-production realm** that no production app trusts, if the app has sign-in. The broker and the proxy each hold an allowlist of non-production issuers.
- **The app's OpenAPI document as JSON**, from the repository at the released commit. Authorization checks read who may call what from it; see [declaring authorization intent](design.md#declaring-authorization-intent).
- **A harness owner.** The registry, the proxy and broker configuration, and the signing key belong to the team that runs Seamline, not to the teams being scanned.

## Level 1: run the demo

**Use this to** see every part work and to learn what a passing check looks like.

Follow [Get started](../README.md#get-started) in the README. Nothing is configured: the stack scans its own vulnerable demo API.

**You are done when** `deploy/local/check.sh` ends without a `FAIL` line.

## Level 2: scan one team's app from one host

**Use this when** one team wants release scans for one app or a few, and the same people run the harness and own the apps.

**What you run.** The level 1 stack on one host: the scope proxy, the identity broker and OPA under Docker Compose, with your own identity provider's non-production realm in place of the demo Keycloak. You, or one pipeline job on that host, run `seamline run` once per release.

**What you configure.** Each step names the file in `deploy/local/` to copy and change.

1. **Describe the app in the registry** (`registry.json`): its environment's `base_url` and `hosts`, its `personas`, a `canary_path` that answers 2xx only to a signed-in caller (Seamline calls it before and after the plugins to confirm every persona can sign in; this page calls that the sign-in check, and the run record calls it `canary` and `canary_after`), allowed `methods`, `deny_paths` (always include logout and account-closing paths), and a profile named `release-fast` listing the plugins and their budgets. Reference: [the registry](pipelines.md#the-registry).
2. **Give the proxy a matching scope** (`proxy.json`, under `tickets.scopes`): the same app, environment and hosts. The scope is a ceiling, so a ticket asking for more is refused. Set `allowed_issuers` to your non-production issuer. Reference: [job tickets](proxy.md#job-tickets).
3. **Tell the broker how to sign in** (`broker.json`): the issuer, the app's client ID and redirect URI, and each persona's username and the name of the environment variable holding its password. Reference: [identity broker](broker.md).
4. **Allow the personas in policy** (`opa/data.json`): the app, its issuer, its environments and its personas.
5. **Give the proxy a route to the app.** Every network in the local Compose file is internal, so the proxy cannot reach anything outside it. Attach the proxy, and only the proxy, to a network that reaches your pre-production app and nothing in production: in your copy of `compose.yaml`, add a second, non-internal network to the `proxy` service alone. 
6. **Remove the demo from your copy of `compose.yaml`**: the demo services (`demo-api`, `keycloak`, `prodlike-api`) and the proxy's fixed demo job.
7. **Build the plugin images** the registry names: `docker compose --profile plugins build`.
8. **Create the signing key**: `seamline keygen -out <dir>`. Mount `ticket.pub` into the proxy. Keep `ticket.key` readable only by the account that runs `seamline run`.
9. **Set a gate policy** for the app, starting with `"mode": "warn"`. Reference: [release gate](gate.md).

**The same values in four files.** A mismatch in one cell is the likeliest first failure.

| Value | `registry.json` | `proxy.json` | `broker.json` | `opa/data.json` |
| --- | --- | --- | --- | --- |
| App name | `apps.<name>` | `tickets.scopes[].app` | `apps.<name>` | `seamline_config.apps.<name>` |
| Environment | `apps.<name>.environments.<env>` | `tickets.scopes[].env` | | `apps.<name>.environments` |
| Hosts | `environments.<env>.base_url`, `hosts` | `tickets.scopes[].hosts` | | |
| Methods, denied paths | `apps.<name>.methods`, `deny_paths` | `tickets.scopes[].methods`, `deny_paths` (the ceiling) | | |
| Non-production issuer | | `allowed_issuers` | `allowed_issuers`, `apps.<name>.issuer` | `nonproduction_issuers`, `apps.<name>.issuer` |
| Personas | `apps.<name>.personas` | | `apps.<name>.personas` | `apps.<name>.personas` |
| Signing key pair | Not in the file: `ticket.key` is given to `seamline run -key` | `ticket.pub` | | |

**Check it.**

1. Run the negative test against a real production URL: `seamline-broker -config <file> -negative-test`. It must report every session refused.
2. Scan one release: `seamline run -registry <file> -key <ticket.key> -app <name> -version <v> -commit <sha> -env <env> -openapi <file> [-profile <name>]`. Without `-profile` it uses the app's `release-fast` profile. Run records go to `-out` (default `seamline-runs`) and what the gate remembers between runs to `-state` (default `seamline-state`).
3. In the printed run record, confirm `canary.status` and `canary_after.status` are both `complete`. That is the proof every persona could sign in before the plugins ran and still could afterwards.
4. Read `gate.untested_plugins`. A sign-in check that passed does not show that anything was tested: a plugin named there finished without testing a single operation, and the decision is `review` until it has something to judge.
5. Read `gate.decision`, and check the exit code your pipeline will act on:

| Gate mode | Exit codes |
| --- | --- |
| `enforce` | 0 pass, 3 fail, 4 review, 1 error |
| `warn`, or no gate | 0 the scan completed, 2 it was partial, 1 error |

**Limits at this level.** Results stay in a directory on the host. Whoever can run the command can scan any app in the registry. The configuration steps against an app other than the demo are not tested by this repository's CI, so treat your first scan as the test of your wiring. They have been followed once by hand against an open-source app that was not built for Seamline; [what that showed](#what-a-first-real-app-showed) is below.

Hand the app's team [the page written for them](app-teams.md): what to declare in the OpenAPI document, what each result means, and what they cannot change.

**Move to level 3 when** a second team wants scans, or when the people starting scans should no longer be able to read the signing key.

### What a first real app showed

The steps above were followed against an open-source service (a schema registry) that takes bearer tokens from an identity provider and has roles. Its OpenAPI document was used as published. The scan completed in about two minutes with all three plugins running together. What needed care:

- **A path prefix goes in `base_url`.** The document's paths sat under `/apis/.../v3`. Put the prefix in the environment's `base_url`; `canary_path` and the document's paths are then relative to it. `deny_paths` in the proxy's scope are full paths.
- **Pick a `canary_path` that refuses a caller with no session.** The app's "who am I" path answered 200 to anyone. The sign-in check noticed and stopped the scan before any plugin ran. A listing path that answers 401 without a session worked.
- **A published document may declare no security and no intent.** With nothing declared, persona-swap had no operation to judge. After the admin operations were declared admin-only in a copy, it tested them and reported where the app's behaviour differed from the declaration.
- **Shared reads with owner-only writes need ownership declared.** Every signed-in caller of this app can list every resource, and only writes are owner-only, so listings gave persona-swap no owner to swap. With the owner field named in the document, the test accounts' identities in Seamline's `registry.json` and writes turned on, it tested 13 operations. It reported that one test account could change a group another had created, and clear that group's rules. The app has a separate setting that extends owner-only writes to groups; with it on, the same scan tested 17 operations and those findings were gone. See [declaring who owns a resource](design.md#declaring-authorization-intent).
- **Writes do change the target.** The accepted write to that group cleared its labels. Scan an environment whose data you can lose.
- **Schemathesis did most of the work**: about 4,000 requests across all 79 operations, as a signed-in persona, reporting server errors on generated input as unconfirmed findings.

It also found one defect in Seamline, now fixed: a document with an extension field in its `paths` section, which code generators write, was refused outright.

## Level 3: run a shared harness service for many pipelines

**Use this when** several teams' pipelines should request their own scans, and none of them should hold the signing key, choose targets or change gate policy.

**What you run.** Everything from level 2, plus `seamline serve` on the harness host. Pipelines call it; plugins still run under Docker on that host.

**What you add.**

1. **Bind each app to its one pipeline** in the registry: the CI issuer, an audience, and the claims the workload token must carry. For GitHub Actions that is the repository's numeric ID and a ref or environment. An app with no binding cannot be scanned through the service. Reference: [pipelines](pipelines.md#pipelines). If your CI system gives jobs no identity of their own, as a shared Jenkins controller does, use a [release-source binding](pipelines.md#pipelines-that-cannot-prove-their-job) instead: the harness reads the commit from your release record system.
2. **Start the service with TLS**: `seamline serve -registry <file> -key <ticket.key> -listen <addr> -tls-cert <file> -tls-key <file>`, or put it behind a load balancer that terminates TLS. CI runners must be able to reach it.
3. **Add the scan step to each pipeline**, pinned to a commit of this repository, and make the job a required check. Example: `examples/github-actions/release-scan.yml`.
4. **Send results to a central store** by listing sinks in the registry. Reference: [sinks](sinks.md). A run that cannot be recorded becomes an error, so check the sink before relying on the gate.
5. **Move each app's gate from `warn` to `enforce`** once its team has seen a few runs and dealt with the first findings. In `enforce`, a confirmed flaw at or above `block_severity` fails the pipeline job.

**Check it.** From a pipeline that is not bound to the app, request a scan and confirm the service answers 403 (or 401, if that pipeline's tokens come from another issuer or audience). From the bound pipeline, name a commit other than the one the job is running at and confirm 403. The pipeline checks in `.github/actions/scan/test/pipeline-checks.sh` show the exact requests.

**Size it.** These are the numbers that bound throughput on one host.

| Limit | Value | Set by |
| --- | --- | --- |
| Scans in progress at once | 4 by default | `seamline serve -max-concurrent` |
| Scans in progress per app and environment | 1 | Fixed |
| Longest a scan can take | 1.5 minutes for each of the two sign-in checks, plus each plugin's `max_minutes` plus 30 seconds, added up. The sum is for plugins run one after another; with `parallel` the plugins' share is shorter | The profile |
| Requests a plugin may send | The profile's `max_requests`, for each plugin. It must not exceed the proxy's `tickets.max_requests`: a ticket that asks for more is refused, not trimmed | The profile, under the proxy's ceiling |

With the demo profile (three plugins at 5 minutes each) those allowances add up to 19.5 minutes: 1.5 for each of the two sign-in checks and 5.5 for each plugin. Recording the run at your sinks comes after that, so treat 19.5 minutes as the scanning part and not as a promise for the whole job. A request beyond the concurrent limit is answered 429, and a second request for an app and environment already being scanned is answered 409. The harness does not queue requests. The GitHub Action asks again for a while before it fails the step; the Jenkins script (`examples/jenkins/resources/seamline/request-scan.sh`) fails at once.

**Limits at this level.**

- **One proxy and one service process.** A second proxy would count a job's requests separately, so a plugin could exceed its request budget.
- **A restart fails the scans in progress.** Request budgets and runs in progress are held in memory. The service stops its runs on SIGTERM and records each as an error; a run cut off without warning is recorded as an error at the next start. Either way its pipeline gets that result.
- **Used workload tokens survive a restart.** They are kept in the state directory (`used-tokens.json`), so a token that started a run cannot start another afterwards.
- **Secrets are plain.** The proxy can prove itself to the broker with no shared secret ([the four ways](broker.md)); the shared token remains for platforms with nothing better. The programs read test passwords and the signing key from environment variables or a file, and fetch nothing from a secret manager themselves. On the AWS target ECS hands them over from Secrets Manager; elsewhere, have your platform's secret store do the same. Nothing signs through a key management service.

**Move to level 4 when** one host's Docker capacity is the constraint, or when each plugin must run in its own task with no credentials and no shared host.

## Level 4: run across an organization on AWS

**Use this when** scan volume or isolation requirements exceed one host.

> **Status: applied four times to an AWS test account.** In CI the Terraform passes `terraform validate`, the images build, and the three-container task layout runs under Docker. The stack has also been applied four times to a test account, the third time scanning from a real GitHub pipeline through a public endpoint and the fourth running the agent plugin: see [what the test runs covered](../deploy/aws/README.md#what-the-test-runs-covered), which also says what they did not reach. Work through the [first deployment checks](../deploy/aws/README.md#first-deployment-checks) before trusting a result from your own.

**What changes.** The harness service and the proxy run as Fargate services in a VPC that by default has no internet gateway and no NAT gateway. Setting `harness_egress_domains` adds both, with a route for the harness alone, so it can reach your CI system's keys; the proxy and the plugins still have no route out. Each plugin runs as its own Fargate task with no IAM role, and gets its job file and returns its output through presigned S3 URLs. Run records go to EFS and to your sinks. The pipeline side is the same as level 3.

**What you do.** Follow [deploy/aws/README.md](../deploy/aws/README.md). You supply the routing to pre-production targets, TLS in front of the harness service, the identity broker and provider, the images, and the signing key in Secrets Manager.

**Limits at this level.** Still one proxy task and one harness task, with the same in-memory state as level 3, so `-max-concurrent` on that one task remains the ceiling on scans in progress. Fargate removes the host's capacity limit for plugins; it does not make the harness highly available. Running several proxy or harness tasks is not supported yet.

## Operating the harness service

This applies at levels 3 and 4. At level 2 there is no service: only the run-record rows of the table below apply. On AWS, where this says restart or signal the service, apply the Terraform, which replaces the harness task.

### When the harness is down

Once the scan is a required step, a harness that cannot answer stops releases. That is the design: no part of Seamline fails open, and there is no switch that turns an unreachable harness into a pass.

- **What the pipeline sees.** The step fails. A harness that is down, one that is busy (429), one already scanning that app and environment (409) and a scan that ended in `error` all fail the step, with different messages in its log. From the GitHub Action: a harness that cannot be reached is a `curl` error, a refusal is "The harness refused the scan request" with the HTTP status and the reason, a busy harness is "The harness was still busy after 10 minutes", and an `error` scan prints the run's summary with its problem.
- **Busy is not broken.** 429 and 409 clear by themselves. The GitHub Action asks again every 30 seconds for up to `busy-wait-minutes` (10 unless you set it) before it fails the step. The Jenkins script does not wait: run the step again, or keep two releases of one app from scanning at once.
- **Decide in advance who may release without a scan.** Who that is, how that is recorded, and when the skipped scan is run afterwards are your organization's rules, held in the pipeline system's own controls (branch or environment protection). Write them down before you make the step required. The harness cannot grant an exception and will not know one was made.
- **To change the registry, edit the file and send the service SIGHUP.** No restart is needed, so scans in progress are spared ([the steps](gate.md#acting-on-a-decision)). Changing where runs and state are kept, the signing key or the listen address still needs a restart.
- **To stop a single scan, the app's pipeline asks.** `DELETE /v1/runs/<run_id>`, with a token from the pipeline bound to that app, ends that run and no other ([the endpoints](pipelines.md#pipelines)). Its plugins are stopped, and the run is recorded as an `error` that names who asked, so a stopped scan never passes a release. Cancelling a GitHub workflow that uses the Action does this for you. A `seamline run` at a terminal stops on Ctrl-C the same way. An operator with no pipeline token has two blunter tools: stop the service, which ends every run in progress and records each as an error, or cut the proxy's route to the target.
- **Bring it back.** Restart the service. Runs cut off are recorded as errors at the next start. The state directory must survive the restart: it holds each app's baseline (the last OpenAPI document the gate accepted), the first sightings (when each flaw was first seen) and the used tokens. Back it up with the run directory; without the baselines every app's next scan is a `review`.

### What to watch

Seamline sends no alerts. These are the signals that exist; send them where someone will see them.

| Signal | Where | What it means | What to do |
| --- | --- | --- | --- |
| `run` log lines with `event` set to `plugin_started`, `plugin_finished`, `gate_decided`, `gate_not_evaluated`, `sink_delivery` or `retracted` | Service log | Where a run in progress has got to, and how each stage ended. Every line names the run, the app and the environment. The sign-in checks are the plugins `canary` and `canary-after`. A plugin's line carries its job ID as `job`, the name the proxy's log gives it | Follow a run by its ID. A plugin that has started and not finished is the one still running. A line at level `WARN` is something to look at: a plugin or sign-in check that did not complete, a gate decision of `error`, a gate that could not be evaluated (`gate_not_evaluated`), a sink that refused the run, or a run taken back. A release the gate fails or sends for review is logged at `INFO`. The run record says why, because a log line never repeats what a plugin wrote |
| A run with `status: error` | Run record, sink event | The scan could not be trusted. `problem` in the record says why | Fix what `problem` names and scan again |
| `canary` or `canary_after` not `complete` | Run record | A test persona cannot sign in | Fix the test identity. Every scan of that app is an error until then |
| `gate.untested_plugins` not empty | Run record | A plugin ran and tested nothing | Have the app's team declare who may call what, or take the plugin out of the profile |
| `corrections` in a record | Run record, sink event | One sink accepted the result, then a required sink failed. The sinks were first told the run's decision and then told it is an error. The pipeline only ever got the error | Fix the failing sink. If anything acts on sink events, check it acted on the later one |
| `auth` or `release` log lines with `decision: deny` | Service log | A pipeline was refused | A burst from one app is a broken binding, or someone trying another app's name. Check the app's binding in the registry |
| `used_tokens_unwritable`, `first sightings could not be saved`, `record not rewritten` | Service log | The state or run directory cannot be written | Fix its permissions or free space. Until then a used token may be accepted again after a restart, known flaws are marked new again, and a stored record may lack its last deliveries |
| A rise in 429 answers | Service log, pipeline logs | More scans are asked for than the concurrent limit allows | Raise `-max-concurrent` if the host has room, or spread the releases |
| `/healthz` | Service and broker | The process is up. It does not check the proxy, the broker, the sinks or the disk | Use it to restart a dead process, and nothing more |

## Adapting to a private environment

Do not fork this repository to hold your organization's hostnames, account IDs or identity provider details. Keep them in a private overlay: a private repository of your own that holds only your values and is used alongside this one. [adapt/AGENTS.md](../adapt/AGENTS.md) gives the procedure and the rules. It is written for a coding agent, and a person can follow it too. It ends with a gap report and a change plan for a person to approve.

## In short

Level 1 proves the harness works. Level 2 proves it works against your app and your identity provider. Level 3 takes the signing key and the choice of target away from the pipelines being scanned. Level 4 moves plugin execution off a single host. It has been applied three times to a test account and is not covered end to end by CI.

Last verified against the repository on 2026-12-02. Levels 1 and 3 are tested in CI; levels 2 and 4 carry the caveats stated above.
