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

## Quick start

Requires Go 1.24 or later. There are no third-party Go dependencies.

```sh
go test ./...
```

Run every end-to-end check against the local stack (requires Docker, Go, `jq`, Python 3 and `openssl`):

```sh
deploy/local/check.sh
```

This is the script CI runs. It starts the stack, runs each stage, prints one line per check and stops the stack. The stack includes Keycloak, so the first stage waits up to a few minutes while it starts. Lines marked `guard` protect a security property; a failing one is a security regression. To run some stages only, name them: `deploy/local/check.sh up smoke`.

The checks run three plugins and an agent against a deliberately vulnerable demo API. Between them the plugins find all four flaws seeded in it ([demo/FLAWS.md](demo/FLAWS.md)), none of them holds a credential, and the gate blocks the release.

To run the steps by hand and see what each prints, read [docs/local-stack.md](docs/local-stack.md).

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
- **Jenkins and other CI systems** fit the pipeline binding if they issue OIDC workload tokens, but only the GitHub Action is written.

Each component's page lists its own current limits.

## Security

Report a vulnerability in Seamline privately: see [SECURITY.md](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).
