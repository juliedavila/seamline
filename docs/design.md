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
| Scope proxy | Only egress for plugins. Enforces scope; holds and attaches sessions | Built |
| Identity broker | Mints short-lived sessions through the real login path, against non-production issuers only | Built (Keycloak and OPA reference) |
| Orchestrator | Turns a release into jobs with signed tickets, checks sign-in, runs plugins, validates findings, records the run | Built (Docker runner verified; ECS Fargate runner run in a test account) |
| Plugins | One attack mechanic each, behind the contract | Five built: sign-in check, persona-swap, Schemathesis adapter, Nuclei adapter, AI agent |
| Consumers | Release gate, findings store, vulnerability management sync | Gate and sinks (S3, signed webhook, SQS) built; a sync to a specific vulnerability management tool is a consumer of those |

## Plugin contract

A plugin is a container image plus a manifest (`spec/plugin.schema.json`). In this release the manifest is a description for people and reviews: nothing reads it at run time. What the harness obeys is the registry, where `read_only` decides a plugin's methods and `services` decides what else it may call. It reads four environment variables. The harness sets the first three. The fourth is optional: without it, a plugin built on the kit asks the proxy for its certificate.

| Variable | Meaning |
| --- | --- |
| `SEAMLINE_PROXY` | Scope proxy URL, including the job ID and job token. Required. There is no direct-connection fallback |
| `SEAMLINE_JOB` | Path to `job.json`. Defaults to `$SEAMLINE_WORK/job.json` |
| `SEAMLINE_WORK` | Writable work directory. Defaults to `/work` |
| `SEAMLINE_CA_FILE` | Optional. A file holding the proxy's interception CA certificate, set in the plugin's `env` when the image already has one |

At run time a plugin:

1. Reads the job (`spec/job.schema.json`). It carries persona names, never credentials. A plugin accepts any `1.x` `spec_version` and ignores fields it does not know, so that a later harness can add one ([interfaces](interfaces.md)).
2. Sends all traffic through the scope proxy.
3. Selects a persona per request with the `X-Seamline-Persona` header. The proxy removes the header and attaches that persona's session. The plugin never sees a token.
4. Writes findings, one JSON object per line, to `$SEAMLINE_WORK/out/findings.jsonl` (`spec/finding.schema.json`), evidence files to `$SEAMLINE_WORK/out/evidence/<fingerprint>/`, and a run summary to `$SEAMLINE_WORK/out/summary.json`.
5. Exits `0` when complete, `2` when it stopped on its budget with partial results, `1` on failure. A run in which no persona authenticated is a failure, not a clean result.

A plugin never talks to storage, the event bus or the identity provider. Go plugins get all of this from `internal/pluginkit`.

**Adapters.** A plugin that wraps an upstream tool runs it as a subprocess pointed at the scope proxy, strips any proxy settings inherited from the environment, parses the tool's own report, and replays each reported failure once through the plugin runtime before filing it. A failure that does not reproduce is filed with `confirmed: false`. The two shipped adapters differ in how much the replay proves: Schemathesis failures are replayed as reported; a Nuclei match is replayed only when it was a GET, and counts as confirmed when the app answers with the same status again, without running the template's matchers a second time. Other Nuclei matches stay unconfirmed. Because the tool's requests bypass the runtime, the adapter takes its request and authentication counts from the proxy.

Agent plugins use the same contract with three additions: a step and token budget, a tool allowlist, and a requirement to record reproduction steps. The shipped agent enforces these in its own code and the registry; its manifest does not yet carry the `agent` block the schema describes. An agent's finding stays `confirmed: false` until a deterministic replay reproduces it.

### Declaring authorization intent

A plugin cannot know who is meant to reach what unless something says so. The persona-swap plugin infers ownership from what each persona's own collection returns, and reads role intent from two OpenAPI extensions:

| Extension | Where | Meaning |
| --- | --- | --- |
| `x-seamline-allowed-personas` | On an operation | Only these personas may call it. Anyone else succeeding is a finding |
| `x-seamline-privileged-personas` | Document root | These personas may read other owners' resources, so they are not used as the "other user" in cross-owner checks |

**Who writes the answer key.** The app team declares intent, because it is the only group that knows it. The harness controls how that declaration can change, the same way a repository may narrow scan scope but not widen it:

1. **The document comes from the repository at the released commit**, mounted by the harness as a file. A job that points at a URL is refused. The running app is not a trusted source for what it is supposed to allow. *Built, with one condition:* the harness fetches the document itself only when the app's pipeline binding sets `openapi_source` ([pipelines](pipelines.md)). Without it the pipeline sends the document's text, and with `seamline run` the caller names a file, so where the document came from is the caller's word.
2. **Undeclared operations are reported.** An authenticated operation with no `x-seamline-allowed-personas` is listed in the run summary, with a declared-of-total count and the document's hash. Missing intent is a coverage gap, not silence. *Built.*
3. **Widening is an event.** A release that adds a persona to an allowed list, or adds a privileged persona, is flagged by the release gate for security review, and so is removing a declaration or removing sign-in. The comparison is with the last document the harness accepted, which the harness stores, and approval is bound to the new document's hash. Narrowing passes. *Built.*
4. **Floor rules.** The harness may hold a few rules no app declaration can override, such as "operations under `/admin` may only ever allow `admin`". An approval of widened access does not cover a floor violation. *Built.*

One limit applies whoever writes the declaration: ownership is inferred from what each persona can list, so a resource that never appears in a list is not tested. That produces missed flaws, never false alarms, and the summary says what was skipped.

**What persona-swap tests.** Three checks, over every operation in the document:

- **Reads across owners.** A resource only one persona lists is requested by another. Nested resources such as `/projects/{projectId}/notes/{noteId}` are reached by listing each parent in turn.
- **Operations by role.** An operation with `x-seamline-allowed-personas` is requested by a persona not on the list. For a path with parameters, a listed resource supplies the values. The list says who may call the operation, not whose resources they may call it on, so the cross-owner checks still run among the personas it allows.
- **Writes across owners and roles.** A PUT, PATCH, POST or DELETE is sent by a persona that should be refused. Off by default.
- **Reads with nobody signed in.** Each GET the document says needs sign-in is requested once with no session, when the plugin can build its path: one with a path parameter needs a listed resource to fill it, as the checks above do. A successful answer is a `missing-authentication` finding (CWE-306), asked a second time to confirm it; a refusal is not a finding. These are listed in the summary as `operations_requested_without_session`, apart from `operations_tested`, which counts only the checks of who may do what.

**Writes change the target, so they need two switches.** The plugin's entry in the registry sets `SEAMLINE_PERSONA_SWAP_WRITES` to `1` under `env` and drops `read_only`, and the app's `methods` and the proxy's scope allow the method. With either missing, no write is sent and the summary says why. When writes are on:

- A write is sent only as a persona that should be refused: not the persona the evidence names as owner, not a persona an allowed list names for a role check, and never a privileged persona. If the app refuses, nothing changes.
- Who owns a resource is learned from the app's own answers. An app that misreports an owner can therefore receive a write from the real one. This is one more reason for the last point in this list.
- The body is an empty JSON object, and nothing for DELETE.
- Up to three resources are tried per operation, and the first accepted write ends that check. DELETE operations go last.
- For a write across owners, an accepted write is the finding. It is confirmed when the owner then reads the resource back changed, or gets 404 or 410 after a DELETE. It is unconfirmed when the document has no read for that path, when the read fails some other way, or when two reads before the write already differed, as they do for a resource that carries a timestamp of its last read.
- A write sent by a role that should not have the operation is confirmed by the accepted answer itself; there is no owner to read it back.
- persona-swap with writes turned on runs alone: the registry refuses a profile that sets `parallel` above 1 and includes it. That rule is about this one setting. It does not look at what other plugins send, and a fuzzer given write methods can still run beside others.
- Run it against an environment whose data you can lose. A flawed DELETE deletes.

**Declaring who owns a resource.** Many apps let every signed-in caller list and read every resource and restrict only writes. Listings then say nothing about ownership. Two declarations fill the gap:

- In the document, at the root: `"x-seamline-owner-field": "owner"` names the field of a resource that holds its owner's identity. Declaring it also declares that only the owner, and privileged personas, may write to a resource.
- In the registry, on the app: `"persona_identities": {"customer_basic": "alice", "customer_other": "bob"}` says what the app puts in that field for each test account. It reaches plugins in the job as `persona_identities`.

**What the checks can miss.** A read counts as crossing owners when the other persona gets the same bytes as the owner, so an app that answers each caller with a slightly different body is not flagged. Only the first few resources of each collection are tried. IDs come from the app, and one that could not stand as a single path segment, such as `..`, is not used.

With both, a write is sent by a persona the owner field does not name. The field is read from the resource's listing entry, then from the resource itself, then from each parent: a note with no owner of its own belongs to whoever owns its project. Reads are still judged by listings, because a resource another persona can list is one it is meant to read. Removing or renaming the owner field in a later release is flagged by the gate for security review, like removing any other declaration.

**What it still does not test.** Each case below is listed per operation under `operations_skipped`, with the reason, except the last, which is listed under `operations_undeclared`:

- **Shared resources with no declared owner.** Without `x-seamline-owner-field`, ownership is inferred from listings, and a resource every persona can list has no owner to swap.
- **Resources owned by nobody in the job.** An owner field that names an account other than a test persona is left alone.
- **Resources nobody owns yet.** A freshly installed app has nothing to swap. Seed test data for each persona first.
- **Writes the app answers with neither a refusal nor a success.** An app that checks the body before the caller answers an empty write with 400, which says nothing about who may call it.
- **Parameters with no listing operation above them.**
- **Operations with no declaration and no path parameter.** There is nothing to judge them by. They appear under `operations_undeclared`, and a GET among them is still asked for with no session.

Read `operations_tested` before reading "no findings" as "no flaws". The gate reads it too: a plugin that finishes with `operations_tested` empty or zero holds the release for review ([gate](gate.md)). A plugin of your own can report the same field in its summary to be judged the same way.

**Evidence is redacted when it is filed.** The plugin kit replaces whatever looks like a credential, a key, a password in a URL, an email address, a card or a social security number with a marker such as `[redacted:credential]` before an evidence file is written, and does the same to a finding's title and description. A response that leaked a secret is the finding; the secret is not kept. A plugin that does not use the kit has to do this itself.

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

In the reference stack steps 2 and 3 are built: the proxy asks the broker for a persona's session on first use, and the broker asks OPA, signs in through Keycloak's login form with PKCE, and returns the token to the proxy alone. Step 1 is built for the pipeline-to-harness hop: the harness service verifies the pipeline's OIDC workload token against the app's binding. The proxy proves itself to the broker with an OIDC workload token, its AWS role or a client certificate, or with a shared token where the platform offers none of those ([the four ways](broker.md)). The canary in step 4 runs before every scan.

Test identities exist only in a non-production realm. The broker mints only against an allowlist of non-production issuers, the proxy rejects any other issuer, and a recurring negative test presents a test token to production and expects a rejection. The cost of a separate realm is drift: its flows and policies must be generated from the same source as production's and compared on a schedule, or authenticated scans stop proving the production path.

## Scope enforcement

The harness, not the scanned repository, decides what an app may scan. Allowed hosts, personas and gate mode live in a harness-owned registry keyed to the pipeline's identity. A file in the repository that narrows that scope, and can never widen it, is planned. *Not built.*

The proxy resolves each target itself and connects to the address it checked. Link-local ranges, which include cloud metadata services, are never reachable whatever the allowlist says. Redirects are not followed by the proxy; when a plugin follows one, the new request is checked like any other.

## Runtime

Every plugin is an OCI image. Runner, storage and events are interfaces. The reference implementation is local (Docker Compose, filesystem). The cloud target that is built runs each plugin as one Fargate task on ECS (`deploy/aws`); the plugin image does not change.
