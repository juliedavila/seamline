<p align="center"><img src="docs/assets/seamline-mark.svg" width="140" alt="Seamline logo: two panels joined by a stitched seam, with one stitch marked"></p>

# Seamline

[![ci](https://github.com/juliedavila/seamline/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/juliedavila/seamline/actions/workflows/ci.yml)

Seamline is a small harness for running dynamic application security tests (DAST) at release time. A release triggers a job; the harness runs containerized attack plugins against the new build; every plugin emits the same finding objects. Scanners and AI agents are interchangeable plugins. Identity, scope and evidence belong to the harness, not to any plugin.

> **Status: 1.0.** The interfaces are frozen within the major version ([docs/interfaces.md](docs/interfaces.md)). Everything below works and is tested locally under Docker and in CI. The AWS target (ECS Fargate, Terraform) passes validation in CI and has been applied three times to a test account; it is not yet in production use.

> **This is an attack tool.** Use it only against systems you own or are authorized to test, and only in pre-production. Read [docs/responsible-use.md](docs/responsible-use.md).

## Words used here

| Word | Meaning |
| --- | --- |
| Plugin | One attack tool in a container: a scanner, a fuzzer or an AI agent |
| Persona | A test identity, such as `customer_basic` or `admin`. Plugins refer to personas by name and never hold their credentials |
| Scope proxy | The only network route from a plugin to the app. It enforces what a job may touch |
| Ticket | A short-lived token the harness signs for one plugin job. It tells the proxy what that job may do |
| Registry | The harness's own configuration: which apps exist, where they run, which plugins and personas apply |
| Gate | The harness's release decision for a run: pass, review, fail or error |
| Sink | A store the harness sends every finished run to |
| Workload token | The signed identity a CI system gives a pipeline job (OIDC) |

## See it run

A release with flaws is scanned and blocked. The commands and the output are real.

![Terminal recording: seamline run scans release 1.4.0 and exits 3; the run record shows four findings and a gate decision of fail; the evidence shows one customer reading another customer's order](docs/assets/demo-1-blocked.gif)

**The docs are also a site, with search: <https://juliedavila.github.io/seamline/>.**

Four more recordings are in [docs/demo.md](docs/demo.md): the fixed release passing, a plugin held to its scope, a floor rule, and a first scan waiting for security's approval.

## How it works

Three diagrams, from the whole system down to a single request.

### The components and who trusts whom

<img src="docs/assets/components.png" width="760" alt="Components in three trust zones. Partly trusted: the release pipeline and, when an app allows the agent plugin, a model provider. Harness-owned: the harness, the scope proxy, the identity broker and your stores. Untrusted: the plugin containers and the app under test. The pipeline asks the harness; the harness hands plugins a job file and a ticket; plugins send every request to the scope proxy, which gets a session from the broker and forwards to the app; findings come back to the harness as a file; the harness records the run and answers the pipeline with the decision.">

A solid arrow is a network connection. A dashed arrow is a file the harness moves into or out of a plugin's container; there is no network route behind it.

<sub>Diagram source: [docs/diagrams/components.mmd](docs/diagrams/components.mmd)</sub>

The plugins and the app under test are untrusted. The pipeline, and a model provider if the agent plugin is used, are partly trusted. Everything else belongs to the harness. Each box holds only what its job needs:

- **The pipeline** holds a workload token that proves which pipeline it is. It does not hold the key that signs tickets, and it cannot choose the target, the plugins or the gate policy.
- **The harness** holds the registry and the ticket signing key. It decides what a release is scanned with.
- **Plugins** hold a ticket and nothing else. The scope proxy is their only route to the app, and to a model if the agent plugin is used.
- **The scope proxy** holds the persona sessions and the ticket verification key. It is the only component with a route to the app.
- **The identity broker** holds the test identities' passwords and signs them in through the identity provider's real login flow. It refuses an identity provider that is not on its non-production list.

### One release scan, step by step

<img src="docs/assets/release-scan.png" width="900" alt="Sequence of one release scan: token check, the request accepted with a run ID the pipeline polls, a sign-in check for every persona, each plugin in the profile, the sign-in check again, findings validated, gate decision, run recorded, decision returned.">

<sub>Diagram source: [docs/diagrams/release-scan.mmd](docs/diagrams/release-scan.mmd)</sub>

The figure shows Seamline running as an HTTP service (`seamline serve`). `seamline run` does the same work in one command and prints the run's record, the file that holds the decision and what was tested. A run that cannot be recorded at a required sink becomes an error. A failed, partial or unauthenticated scan is never reported as a pass.

### What the scope proxy checks on every request

<img src="docs/assets/proxy-checks.png" width="560" alt="Decision flow in the scope proxy for a request to the app: ticket, host, method and path, persona session, budget, then address check before a request is forwarded. The first check that fails blocks the request and nothing is sent to the app.">

<sub>Diagram source: [docs/diagrams/proxy-checks.mmd](docs/diagrams/proxy-checks.mmd)</sub>

The plugin names a persona in a header; it never sees the session. A request the proxy cannot attach a session to is not sent at all, so no request that names a persona reaches the app without one. Each check and its block reason are listed in [docs/proxy.md](docs/proxy.md), with the two paths the figure leaves out: an agent's calls to a model, and HTTPS tunnels.

For how the code is organized, see the [engineering guide](CONTRIBUTING.md#engineering-guide).

## Design rules

These hold in every deployment.

1. **Plugins never hold credentials or sessions.** The job file carries persona names only.
2. **All plugin traffic leaves through the scope proxy.** Scope is enforced outside the plugin, so a misbehaving template or agent cannot leave it.
3. **Test identities live only in a non-production realm** that no production app trusts.
4. **No network route from scanning to production.**
5. **The harness decides targets and gate mode**, never the repository being scanned.
6. **A failed or unauthenticated scan is never a pass.**

The reasoning is in [docs/design.md](docs/design.md) and [docs/threat-model.md](docs/threat-model.md).

## Get started

This takes about 10 minutes the first time, most of it building images and waiting for containers to start. (The same checks take about 6 minutes in CI.) You will run the whole harness on your machine against a deliberately vulnerable demo API and watch it block a release.

**You need** Git, Go 1.25 or later, Docker with Compose, `jq`, Python 3 and `openssl`. Docker pulls base images during the build. After that, all scan traffic stays on your machine: the stack's networks are internal, and the AI agent stage talks to a scripted stand-in, not a model provider.

1. **Get the code and run the unit tests.** This needs only Go.

   ```sh
   git clone https://github.com/juliedavila/seamline.git
   cd seamline
   go test ./...
   ```

   Every line should start with `ok`.

2. **Run every end-to-end check.**

   ```sh
   deploy/local/check.sh
   ```

   The script creates a signing key and test certificates, builds and starts the stack, runs each stage, and stops the stack. The early stages wait while the identity provider starts. Each check prints one line, like these:

   ```
   == negative
   guard  ok    a production stand-in refuses test sessions
   == run
   guard  ok    the sign-in check ran and passed before any attack plugin
   check  ok    all three plugins completed and found all four seeded flaws
   guard  ok    the gate fails the release on the confirmed high-severity flaws
   guard  ok    a blocked release exits 3
   ```

   You are done when it ends with no `FAIL` line. A `guard` line protects a security property; a `check` line confirms the stack works. The smoke stage prints its own `PASS` lines, one per guard.

3. **Read what it found.** The run record printed during the `run` stage shows `"findings": 4` and a gate decision of `fail`. Later stages scroll it away; `deploy/local/check.sh up run` prints it again. The four flaws are the ones seeded in the demo API, listed in [demo/FLAWS.md](demo/FLAWS.md). No plugin held a credential while finding them.

**If a stage fails,** run it again on its own to see its output: `deploy/local/check.sh up smoke`. The stages are `up`, `negative`, `smoke`, `plugins`, `run`, `tls`, `agent`, `fixed` and `down`. A failed check stops the script and leaves the stack running: stop it with `deploy/local/check.sh down`. The `run` stage listens on host port 18200. To run each step by hand and see what it prints, read [docs/local-stack.md](docs/local-stack.md).

### Where to go next

| You want to | Read |
| --- | --- |
| Scan your own app, or run Seamline for several teams | [Deploy Seamline at your scale](docs/deploying.md) |
| Understand why it is built this way | [docs/design.md](docs/design.md), [docs/threat-model.md](docs/threat-model.md) |
| Adapt it to a private environment with a coding agent | [adapt/AGENTS.md](adapt/AGENTS.md) |
| Write a plugin | [The plugin contract](docs/design.md#plugin-contract) |

## What is in the repository

| Piece | What it does | Read more |
| --- | --- | --- |
| Scope proxy | The only route from a plugin to a target: host, method, path and budget rules, TLS interception, persona sessions, signed job tickets | [docs/proxy.md](docs/proxy.md) |
| Identity broker | Signs test identities in through the identity provider's real login flow, against non-production issuers only | [docs/broker.md](docs/broker.md) |
| Orchestrator and CLI | `seamline run` turns a release into a run from the harness's registry | [docs/pipelines.md](docs/pipelines.md) |
| Harness service and GitHub Action | `seamline serve` takes scan requests from pipelines that prove their identity | [docs/pipelines.md](docs/pipelines.md) |
| Release gate | Pass, review, fail or error, from the harness's policy; flags widened access | [docs/gate.md](docs/gate.md) |
| Sinks | Sends every finished run to S3, a signed webhook or SQS | [docs/sinks.md](docs/sinks.md) |
| Plugins | Persona-swap (authorization flaws), and adapters for Schemathesis and Nuclei | [docs/design.md](docs/design.md#plugin-contract) |
| Interfaces | The seven interfaces 1.0 freezes, and the compatibility rule | [docs/interfaces.md](docs/interfaces.md) |
| Agent plugin | An AI model probing the app with two tools, boxed in by the plugin and the proxy | [docs/agent.md](docs/agent.md) |
| Spec 1.0 | JSON Schemas for the job, plugin manifest, finding, environment profile and run record | `spec/` |
| Demo API | A vulnerable orders API with four seeded, documented flaws | [demo/FLAWS.md](demo/FLAWS.md) |
| Local stack | Docker Compose reference deployment | [docs/local-stack.md](docs/local-stack.md) |
| AWS target | ECS Fargate runner and Terraform. Validated in CI; applied three times to a test account | [deploy/aws/README.md](deploy/aws/README.md) |
| For app teams | What the team whose app is scanned prepares, and what each result means for them | [docs/app-teams.md](docs/app-teams.md) |
| Tailoring kit | Instructions for a coding agent to adapt Seamline to a private environment | [adapt/AGENTS.md](adapt/AGENTS.md) |

Dependencies are pinned to content: see [docs/supply-chain.md](docs/supply-chain.md).

## Repository layout

```
cmd/             seamline (CLI), seamline-proxy, seamline-broker, demo-api, plugins
internal/        the implementation, one package per component
spec/            schemas and examples
plugins/         plugin manifests and image inputs
deploy/local/    Docker Compose stack and its checks
deploy/aws/      Terraform for ECS Fargate
.github/actions/scan  GitHub Action that requests a scan
examples/        example GitHub Actions workflow and Jenkins step
demo/            seeded-flaw catalogue
adapt/           tailoring kit for coding agents
scripts/         pin check, image release, diagram rendering
docs/            design, threat model, one page per component, diagram sources
```

## What each plugin tests

The sign-in check runs as every persona and attacks nothing. Of the four attack plugins, persona-swap and the AI agent test as every persona. The Schemathesis adapter, a fuzzer, and the Nuclei adapter, a template scanner, test as one.

| Plugin | Looks for | Tests as | Changes the target | A finding is confirmed when |
| --- | --- | --- | --- | --- |
| Sign-in check | Nothing. It proves each persona can sign in, before and after the others | Every persona | No | Not applicable |
| persona-swap | One persona reading another's resources. A persona calling an operation its role is not allowed. An operation that needs sign-in answering with no session. The same checks for writes, when writes are turned on | Every persona | Only when the plugin is not `read_only` and `SEAMLINE_PERSONA_SWAP_WRITES=1`. Writes carry an empty body | A read: a second request gets the same answer. A write across owners: the owner reads the resource back changed. A role's write: the app accepted it |
| Schemathesis adapter | Server errors on generated input | One persona: the first the app has, unless `SEAMLINE_PERSONA` in the plugin's settings names another | Yes, unless `read_only`: a fuzzer creates junk data | One replay reproduces it |
| Nuclei adapter | What its templates describe. One demo template ships | One persona, chosen the same way | Depends on the template | It was a GET and a replay gets the same status. Other matches stay unconfirmed |
| AI agent | A persona reaching what it should not, an operation answering with no sign-in, one user reading another's data, and server errors (`unauthorized_access`, `unauthenticated_access`, `cross_user_read`, `server_error`) | Every persona | Yes, unless the registry marks it `read_only`, as the demo does. The model chooses each request's method and body, within the methods the app allows | The plugin replays the request itself, gets the same result, and that result breaks what the OpenAPI document declares about who may call the operation |

## What a pass does not cover

A pass means three things: the plugins in the profile ran signed in, each plugin that reports what it tested did test something, and none found a flaw that blocks. Only persona-swap and the AI agent report what they tested. For the Schemathesis and Nuclei adapters, a pass means they ran to the end. A pass says nothing about the following, because nothing shipped here tests for them:

- **Fields a caller should not be able to set or see** (mass assignment, excess data in a response). persona-swap's writes carry an empty body.
- **Resource limits**: missing rate limits, unbounded page sizes, oversized payloads.
- **Server-side request forgery.** Plugin containers have no route to the internet and out-of-band callbacks are off, so a plugin cannot receive the callback that blind detection depends on.
- **Injection**, beyond what the Schemathesis adapter happens to trip as a server error.
- **Abuse of a business flow.** Nothing shipped here knows your app's business rules.
- **Misconfiguration.** The Nuclei adapter works, and it ships with one template, written for the demo. Bring your own templates.
- **Routes the OpenAPI document does not list**, in any systematic way. The AI agent is asked to try a few and a Nuclei template names its own paths, but nothing here discovers an app's undocumented routes.
- **Personas other than the one the Schemathesis and Nuclei adapters run as.** Only persona-swap and the AI agent test as every persona.

## What is not done

- **AWS has only been run in a test account.** Three test runs passed, the third from a real GitHub pipeline through a public endpoint with the target in a peered VPC. It has not been run in production. [deploy/aws/README.md](deploy/aws/README.md#what-the-test-runs-covered) lists what was covered.
- **The proxy authenticates to the broker with a shared token**, not a workload identity.
- **The programs read their secrets from files and the environment.** The AWS target keeps the signing key, the broker token and the registry in Secrets Manager and has ECS hand them to the containers. The local stack uses files. Nothing signs through a key management service: the signing key is in the harness's memory.
- **The S3 and SQS sinks are not run against AWS in CI.** There they are tested against a stand-in for the AWS CLI. An opt-in test (`TestS3AndSQSSinksAgainstAWS`) runs them against a real bucket and queue, and they delivered from inside the VPC on a test run. The webhook sink runs in the end-to-end check.
- **Plugins run one after another unless a profile sets `parallel`.** Running them together is opt-in, because their traffic then overlaps on the target.
- **The authorization check needs intent to judge by.** persona-swap tests reads and, when turned on, writes, including on nested resources. It learns ownership from listings, or from an owner field the document declares. With neither, and no allowed-personas declaration, an operation is listed as skipped or undeclared, with the reason ([docs/design.md](docs/design.md#declaring-authorization-intent)).
- **Jenkins is tested on one version.** A request script and a shared-library step are in `examples/jenkins`, for CI systems with or without per-job tokens ([docs/pipelines.md](docs/pipelines.md#pipelines-that-cannot-prove-their-job)). CI runs the step on a Jenkins LTS in a container, against the harness service with stand-ins for the token issuer and the release record system. It has not been run on anyone's production Jenkins.

Each component's page lists its own current limits.

## Security

Report a vulnerability in Seamline privately: see [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).
