# Seamline

Seamline is a small harness for running dynamic security tests at release time. A release triggers a job; the harness runs containerized attack plugins against the new build; every plugin emits the same finding objects. Scanners and AI agents are interchangeable plugins. Identity, scope and evidence belong to the harness, not to any plugin.

> **Status: early (spec 0.1).** Everything below works and is verified locally under Docker and in CI. The AWS target (ECS Fargate, Terraform) is written and validated but has not been run on AWS. Interfaces may still change.

> **This is an attack tool.** Use it only against systems you own or are authorized to test, and only in pre-production. Read [docs/responsible-use.md](docs/responsible-use.md).

## How it works

```
release pipeline -> harness -> plugin runners -> scope proxy -> app under test
                       |                             ^
                identity broker ------ sessions -----+
                       |
                 gate decision, findings and evidence -> your stores
```

1. A pipeline asks the harness to scan a release and proves which pipeline it is with its workload token.
2. The harness looks the app up in its own registry, checks that every test persona can sign in, and starts each plugin in a container with a signed, short-lived ticket.
3. Plugins reach the app only through the scope proxy, which enforces the ticket and attaches persona sessions. Plugins hold no credentials.
4. The harness validates the findings, records the run in a central store, and the gate returns pass, review, fail or error.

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

**You need** Git, Go 1.24 or later, Docker with Compose, `jq`, Python 3 and `openssl`. Docker pulls base images during the build. After that, all scan traffic stays on your machine: the stack's networks are internal, and the AI agent stage talks to a scripted stand-in, not a model provider.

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

   The script creates a signing key, builds and starts the stack, runs each stage, and stops the stack. The early stages wait while the identity provider starts. Each check prints one line, like these:

   ```
   == negative
   guard  ok    a production stand-in refuses test sessions
   == run
   guard  ok    the sign-in check ran and passed before any attack plugin
   check  ok    all three plugins completed and found all four seeded flaws
   guard  ok    the gate fails the release on the confirmed high-severity flaws
   guard  ok    a blocked release exits 3
   ```

   You are done when it ends with no `FAIL` line. A `guard` line protects a security property; a `check` line confirms the stack works.

3. **Read what it found.** The run record printed during the `run` stage lists four findings and a gate decision of `fail`. The four flaws are the ones seeded in the demo API, listed in [demo/FLAWS.md](demo/FLAWS.md). No plugin held a credential while finding them.

**If a stage fails,** run it again on its own to see its output: `deploy/local/check.sh up smoke`. The stages are `up`, `negative`, `smoke`, `plugins`, `run`, `agent` and `down`. To run each step by hand and see what it prints, read [docs/local-stack.md](docs/local-stack.md).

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
| Agent plugin | An AI model probing the app with two tools, boxed in by the plugin and the proxy | [docs/agent.md](docs/agent.md) |
| Spec 0.1 | JSON Schemas for the job, plugin manifest, finding and environment profile | `spec/` |
| Demo API | A vulnerable orders API with four seeded, documented flaws | [demo/FLAWS.md](demo/FLAWS.md) |
| Local stack | Docker Compose reference deployment | [docs/local-stack.md](docs/local-stack.md) |
| AWS target | ECS Fargate runner and Terraform. Validated, not yet run on AWS | [deploy/aws/README.md](deploy/aws/README.md) |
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
examples/        example release workflow
demo/            seeded-flaw catalogue
adapt/           tailoring kit for coding agents
docs/            design, threat model, and one page per component
```

## What is not done

- **AWS has not been deployed.** The target is validated in CI only. The first-deployment checks are in [deploy/aws/README.md](deploy/aws/README.md).
- **The proxy authenticates to the broker with a shared token**, not a workload identity.
- **Keys and test passwords come from files and the environment.** A deployment should use a key management service and a secret store.
- **Plugins run one after another.**
- **Jenkins has not been run.** A request script and a shared-library step are in `examples/jenkins`, for CI systems with or without per-job tokens ([docs/pipelines.md](docs/pipelines.md#pipelines-that-cannot-prove-their-job)). The script is tested against the harness service; the Jenkins step itself has not been run on a Jenkins.

Each component's page lists its own current limits.

## Security

Report a vulnerability in Seamline privately: see [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).
