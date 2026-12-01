# Seamline

Seamline is a small harness for running dynamic security tests at release time. A release triggers a job; the harness runs containerized attack plugins against the new build; every plugin emits the same finding objects. Scanners and AI agents are interchangeable plugins. Identity, scope and evidence belong to the harness, not to any plugin.

> **Status: early scaffold (spec 0.1).** The scope proxy (including HTTPS interception and persona injection), the spec, the demo API and three plugins work and are tested. The orchestrator, CLI and identity broker are not built yet, so plugins are started by hand and sessions are static. See [Roadmap](#roadmap).

> **This is an attack tool.** Use it only against systems you own or are authorized to test, and only in pre-production. Read [docs/responsible-use.md](docs/responsible-use.md).

## What works today

| Piece | What it does | Where |
| --- | --- | --- |
| Scope proxy | The only route from a plugin to a target. Per-job credentials, host allowlist, method and path rules, request budget, and a hard block on link-local and cloud metadata addresses. Applies the same rules to HTTPS by intercepting TLS with a name-constrained, in-memory CA | `cmd/seamline-proxy`, `internal/proxy` |
| Persona injection | A plugin names a persona in a header; the proxy attaches that persona's session and counts how the app answered. The plugin never holds a token | `internal/proxy` |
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

Run the local stack (requires Docker):

```sh
docker compose -f deploy/local/compose.yaml up --build -d
docker compose -f deploy/local/compose.yaml run --rm smoke
docker compose -f deploy/local/compose.yaml run --rm persona-swap
docker compose -f deploy/local/compose.yaml run --rm schemathesis
docker compose -f deploy/local/compose.yaml run --rm nuclei
```

The smoke container stands in for a plugin. It sits on a network whose only neighbour is the proxy, and checks that in-scope requests pass, that out-of-scope hosts, denied paths, disallowed methods and metadata addresses are blocked, that personas are attached and swapped by the proxy, and that it has no direct route to the target.

The persona-swap run prints a summary. Against the demo API it reports two findings: an order readable by a user who does not own it, and an admin operation reachable by a customer. The summary also says how many authenticated operations declare who may call them, and lists the ones that do not.

The Schemathesis run reports one finding: a server error on generated input to `POST /orders`.

The Nuclei run reports one finding: a debug endpoint that exposes configuration without sign-in.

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
  "jobs": [
    {
      "job_id": "demo-job",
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
          "value_env": "SEAMLINE_SESSION_CUSTOMER_BASIC"
        }
      }
    }
  ]
}
```

**Job credentials.** A plugin uses the proxy with its job ID as the username and its job token as the password: `http://<job_id>:<token>@proxy:8080`. The configuration stores only the token's hash.

**HTTPS.** With `intercept_tls`, the proxy terminates TLS so method, path, budget and persona rules apply to HTTPS exactly as they do to HTTP. It still verifies the target's own certificate (add a private CA with `upstream_ca_file`). The interception CA is created in memory at startup, so its key is never on disk, and it is name-constrained to the hosts in scope: it cannot issue a certificate a client would accept for any other name. Plugins fetch its certificate from `http://proxy:8080/.seamline/ca.pem`. **Only plugin containers should trust it.**

Without `intercept_tls`, `CONNECT` is refused unless a job sets `allow_tunnel`, and a tunnel is not inspected.

**Personas.** A plugin adds `X-Seamline-Persona: customer_basic` to a request. The proxy removes that header, attaches the persona's session, and strips any `Set-Cookie` from the response. Session values come from the proxy's environment (`value_env`), never from the configuration file, and the proxy refuses to start if one is missing. A credential the plugin supplies itself for a harness-managed header is dropped. A persona can be bound to specific hosts with `hosts`.

**Authentication coverage.** `GET http://proxy:8080/.seamline/stats`, sent with the job's proxy credentials, returns per-persona counts of authenticated and rejected responses. A scan whose personas show no authenticated responses never got past the login.

Current limits, each on the roadmap:

- **Sessions are static.** They are read from the environment at startup. The identity broker will mint and rotate them.
- **Response bodies are not scrubbed.** If an app echoes a token in a response body, the plugin can read it. Keep token and login endpoints on the deny list.
- **Jobs come from a static file.** The orchestrator will issue them per run.

## Repository layout

```
spec/            schemas and examples
cmd/             seamline-proxy, demo-api
internal/proxy   scope proxy
internal/spec    schema validator
internal/demoapi vulnerable demo API
internal/pluginkit  shared plugin runtime
internal/plugins    plugin implementations
plugins/         plugin manifests
internal/proof   proof tests
deploy/local/    Docker Compose stack and smoke test
demo/            seeded-flaw catalogue
adapt/           tailoring kit for coding agents
docs/            design, threat model, responsible use
```

## Roadmap

1. ~~TLS interception and persona injection in the proxy.~~ Done.
2. Identity broker on Keycloak and OPA, with a demo realm and a negative test proving a second realm rejects its tokens.
3. Orchestrator with a local runner, and the `seamline` CLI.
4. ~~Plugins: persona-swap, Schemathesis and Nuclei.~~ Done.
5. ~~Proof that each seeded flaw is found and reported as a valid finding.~~ Done: all four, checked in CI with the real tools.
6. GitHub Actions workflow for release-time scans.
7. AWS as a second deployment target.
8. Agent plugin, behind the same contract.

## License

MIT. See [LICENSE](LICENSE).
