# Seamline

Seamline is a small harness for running dynamic security tests at release time. A release triggers a job; the harness runs containerized attack plugins against the new build; every plugin emits the same finding objects. Scanners and AI agents are interchangeable plugins. Identity, scope and evidence belong to the harness, not to any plugin.

> **Status: early scaffold (spec 0.1).** The scope proxy, the spec and the demo API work and are tested. The orchestrator, CLI, identity broker and plugins are not built yet. See [Roadmap](#roadmap).

> **This is an attack tool.** Use it only against systems you own or are authorized to test, and only in pre-production. Read [docs/responsible-use.md](docs/responsible-use.md).

## What works today

| Piece | What it does | Where |
| --- | --- | --- |
| Scope proxy | The only route from a plugin to a target. Per-job credentials, host allowlist, method and path rules, request budget, and a hard block on link-local and cloud metadata addresses | `cmd/seamline-proxy`, `internal/proxy` |
| Spec 0.1 | JSON Schemas for the job, plugin manifest, finding and environment profile, with a dependency-free validator | `spec/`, `internal/spec` |
| Demo API | A deliberately vulnerable orders API with four seeded, documented flaws | `cmd/demo-api`, `internal/demoapi`, `demo/FLAWS.md` |
| Proof tests | End-to-end tests that back Seamline's claims by running the real proxy in front of the demo API | `internal/proof` |
| Tailoring kit | Instructions for a coding agent to adapt Seamline to a private environment | `adapt/AGENTS.md` |

## Quick start

Requires Go 1.24 or later. There are no third-party Go dependencies.

```sh
go test ./...
```

Run the local stack (requires Docker):

```sh
docker compose -f deploy/local/compose.yaml up --build -d
docker compose -f deploy/local/compose.yaml run --rm smoke
```

The smoke container stands in for a plugin. It sits on a network whose only neighbour is the proxy, and checks that in-scope requests pass, that out-of-scope hosts, denied paths, disallowed methods and metadata addresses are blocked, and that it has no direct route to the target.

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
  "jobs": [
    {
      "job_id": "demo-job",
      "token_sha256": "<sha256 of the job token, lowercase hex>",
      "allowed_hosts": ["demo-api:9000"],
      "methods": ["GET", "HEAD", "OPTIONS", "POST"],
      "deny_paths": ["/debug"],
      "max_requests": 20000
    }
  ]
}
```

A plugin uses the proxy with its job ID as the username and its job token as the password: `http://<job_id>:<token>@proxy:8080`. The configuration stores only the token's hash.

Current limits, each on the roadmap:

- **HTTPS is tunnelled, not inspected.** `CONNECT` is off unless a job sets `allow_tunnel`, and inside a tunnel the proxy cannot see methods or paths. TLS interception with a harness-only certificate authority comes next.
- **No persona injection yet.** The proxy already strips `X-Seamline-*` headers so they never reach a target; attaching sessions arrives with the identity broker.
- **Jobs come from a static file.** The orchestrator will issue them per run.

## Repository layout

```
spec/            schemas and examples
cmd/             seamline-proxy, demo-api
internal/proxy   scope proxy
internal/spec    schema validator
internal/demoapi vulnerable demo API
internal/proof   proof tests
deploy/local/    Docker Compose stack and smoke test
demo/            seeded-flaw catalogue
adapt/           tailoring kit for coding agents
docs/            design, threat model, responsible use
```

## Roadmap

1. TLS interception and persona injection in the proxy.
2. Identity broker on Keycloak and OPA, with a demo realm and a negative test proving a second realm rejects its tokens.
3. Orchestrator with a local runner, and the `seamline` CLI.
4. Plugins: Nuclei and Schemathesis adapters, and a persona-swap plugin.
5. Proof tests that each seeded flaw is found and reported as a valid finding.
6. GitHub Actions workflow for release-time scans.
7. AWS as a second deployment target.
8. Agent plugin, behind the same contract.

## License

MIT. See [LICENSE](LICENSE).
