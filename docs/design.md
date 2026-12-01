# Design

Seamline is a thin harness, not a scanner. A release event starts a job. An orchestrator fans the job out to containerized plugins that all speak one contract. Every plugin's traffic leaves through the scope proxy, and every plugin writes the same finding objects.

```
release pipeline -> orchestrator -> plugin runners -> scope proxy -> app under test
                         |                |               ^
                  identity broker --------+--- sessions --+
                                          |
                                  findings + evidence -> consumers (gate, vuln management)
```

## Components

| Component | Responsibility | State |
| --- | --- | --- |
| Scope proxy | Only egress for plugins. Enforces scope; will hold and attach sessions | Allowlist mode built |
| Identity broker | Mints short-lived sessions through the real login path, against non-production issuers only | Planned |
| Orchestrator | Turns a release into a job, runs plugins, records results | Planned |
| Plugins | One attack mechanic each, behind the contract | Planned |
| Consumers | Release gate, vulnerability management sync | Planned |

## Plugin contract

A plugin is a container image plus a manifest (`spec/plugin.schema.json`). At run time it:

1. Reads `job.json` (`spec/job.schema.json`) from `$SEAMLINE_WORK`.
2. Sends all traffic through the proxy given in `HTTPS_PROXY` / `HTTP_PROXY`, authenticating with its job ID and job token.
3. Selects a persona per request with the `X-Seamline-Persona` header. The proxy removes the header and attaches that persona's session. The plugin never sees a token.
4. Writes findings, one JSON object per line, to `$SEAMLINE_WORK/out/findings.jsonl` (`spec/finding.schema.json`), and evidence files to `$SEAMLINE_WORK/out/evidence/`.
5. Exits `0` when complete, `2` when it stopped on its budget with partial results, `1` on failure.

A plugin never talks to storage, the event bus or the identity provider.

Agent plugins use the same contract with three additions in the manifest: a step and cost budget, a tool allowlist, and a requirement to record reproduction steps. An agent's finding stays `confirmed: false` until a deterministic replay reproduces it.

## Findings

The envelope follows OCSF Vulnerability Finding. Two keys matter:

- `finding_info.uid` is a stable fingerprint of one plugin's finding. Fuzzer findings fingerprint on endpoint, status class and check name, not on the random payload.
- `unmapped.seamline.correlation_key` is weakness class + endpoint + parameter. It lets a consumer merge one flaw reported by several plugins.

Finding text originates from the app under test and, for agents, from a model the app can try to manipulate. Runners validate every line against the schema and consumers render it as plain text.

## Authenticated scanning

1. The pipeline proves its identity to the harness with a workload token.
2. The broker checks which personas that app may use, then drives the real login for each test identity.
3. Sessions live only in the scope proxy, bound to the job and to the hosts they were minted for.
4. Before plugins run, the harness calls a who-am-I canary per persona. During the run the proxy counts authenticated responses. A scan that never got past the login page is a coverage failure, not a pass.

Test identities exist only in a non-production realm. The broker mints only against an allowlist of non-production issuers, the proxy rejects any other issuer, and a recurring negative test presents a test token to production and expects a rejection. The cost of a separate realm is drift: its flows and policies must be generated from the same source as production's and compared on a schedule, or authenticated scans stop proving the production path.

## Scope enforcement

The harness, not the scanned repository, decides what an app may scan. Allowed hosts, personas and gate mode live in a harness-owned registry keyed to the pipeline's identity. A file in the repository may narrow that scope and never widen it.

The proxy resolves each target itself and connects to the address it checked. Link-local ranges, which include cloud metadata services, are never reachable whatever the allowlist says. Redirects are not followed by the proxy; when a plugin follows one, the new request is checked like any other.

## Runtime

Every plugin is an OCI image. Runner, storage and events are interfaces. The reference implementation is local (Docker Compose, filesystem). A cloud target maps short plugins to functions and long ones to batch jobs; the plugin image does not change.
