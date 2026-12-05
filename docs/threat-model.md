# Threat model

Seamline is a credentialed attack tool with network reach to every onboarded app. It runs third-party code and, optionally, an AI agent, and its verdict can gate releases. The worst outcomes are an attacker steering it at a target of their choice, stealing the sessions it holds, or making it report a clean scan that never happened.

Ratings are a judgment of impact and likelihood, not a score. Challenge them.

## Assets

Test identity credentials and live sessions; the scanning network's reach; the proxy's certificate authority key; findings and evidence; the gate verdict; the target registry and profiles; plugin images and template packs; model credentials and agent transcripts; the audit trail.

## Trust zones

| Zone | Trust |
| --- | --- |
| Harness control plane, identity broker, scope proxy, findings store | Harness-owned |
| CI pipelines, model endpoint | Partly trusted |
| Plugin sandbox, app under test | Untrusted: assume hostile |

## Threats

| ID | Threat | Rating | Control | In the code today |
| --- | --- | --- | --- | --- |
| T1 | Pipeline identity confusion: another repository, a fork pull request or a shared CI controller submits a scan as a different app | High | Bind tokens to an immutable repository ID and a protected branch or environment; refuse fork pull requests | Yes, through the harness service |
| T2 | Gate bypass: a team sets the gate to warn, removes the step, or scans a different build than it ships | High | Gate mode set in the harness registry; required-workflow rules; deploy checks a signed attestation for the commit and image | Partly |
| T3 | A plugin takes the runner's cloud credentials | High | Runner role can write one job's results and nothing else; no service account token; metadata service blocked | Yes |
| T4 | Poisoned plugin or template pack | High | Pinned digests, signed images and templates, internal mirrors, code-executing templates disabled, two-person review of profile changes | Partly: pinned digests and signed images; the rest is yours |
| T5 | Scope proxy compromise | High | Name-constrained CA trusted only inside plugin containers; key in a KMS; sessions in memory or encrypted; proxy isolated | Partly: isolation and KMS-held keys are deployment work |
| T6 | Test identities work beyond pre-production | High | Hard requirement: non-production realm only, issuer allowlists in broker and proxy, recurring negative test against production | Yes |
| T7 | The app redirects the scanner off scope: redirects, DNS rebinding, metadata links | High | Every hop checked; the proxy resolves names and connects to the address it checked; link-local blocked; no route to production | Yes |
| T8 | Agent manipulated by app content | High | Method and path limits enforced at the proxy; agents cannot close or suppress findings; a clean agent run is not coverage; model calls through a gateway | Yes |
| T9 | Findings altered or deleted to force a pass | High | Write-only runner access; versioned, locked storage; hash manifest verified by the gate | No: design only |
| T10 | Fail-open abuse: crash or flood the harness so scans are skipped | Medium | Rate limits, server-side budgets, alert on every fail-open release | Partly: limits and budgets; alerting is yours |
| T11 | A reused runner still holds the previous job's files | Medium | Wipe the work directory at start and end; new proxy token per job | Partly |
| T12 | A session minted for one app is used on another | Medium | Proxy binds each session to its hosts and token audience | Yes |
| T13 | Exfiltration from the sandbox through evidence, DNS, out-of-band callbacks or prompts | Medium | The sandbox resolves only the stack's own names and the AWS endpoints it needs (a DNS firewall in the AWS reference; internal networks in the local stack); callbacks off by default; evidence size caps; gateway logging | Partly |
| T14 | Evidence exposure | Medium | Per-app access, secret scrubbing (done by the plugin kit when evidence is filed; shapes it does not know pass through), retention limits, separate key | Partly: scrubbing only |
| T15 | Real attack traffic disguised as scanner traffic | Medium | Defenders correlate source address with the proxy's job log; no blanket suppression for scanner ranges | No: yours to operate |
| T16 | Operator abuse | Medium | Two-person change control, break-glass access to evidence, separate audit log | No: design only |
| T17 | Suppression abuse | Medium | Approval, expiry and reporting for suppressions | Partly: who may edit the registry is yours |

## What the current code covers

| Threat | Covered by code today |
| --- | --- |
| T1 | Through the harness service: the pipeline's OIDC workload token is verified (issuer, audience, signature, expiry) and its claims must match the app's binding. GitHub bindings must use the immutable `repository_id` and a `ref` or `environment`, so a renamed repository, a fork or a pull request cannot request another app's scan. The commit scanned is the commit in the token. A token starts one run. `seamline run` on a workstation still trusts whoever holds the signing key; keep that key with the service. Where a CI system cannot issue per-job tokens, a release-source binding takes the commit from the release record instead of the pipeline and lets the caller read back the decision only; it identifies the application, not the job, so any job that can obtain the application's token can start a scan of that application's release |
| T2 | Partly: targets, personas, plugins, budgets and the gate's mode and policy come from the harness registry, not the scanned repository. A scan that failed, stopped early or could not sign in is an error, never a pass. Widened access declarations need an approval bound to the document's hash, and floor rules cannot be approved away. With the gate in `enforce` mode the Action fails the job on anything but a pass, including no answer; in `warn` mode it fails only on a partial or errored scan. Partly covered: the scan is tied to the pipeline's commit, not to an image digest. Not covered: making the pipeline step a required check, which is repository configuration |
| T3 | A plugin is given a job ticket and nothing else. Under Docker it gets no cloud credentials and a clean environment. On AWS the plugin task has no IAM role, the storage URLs go to helper containers and not to the plugin container, and the plugin's output is unpacked as untrusted input (plain files under `out/` only, size-capped). The AWS half held on two test runs: a task in the plugin's network position had no credentials and could reach only the proxy |
| T5 | Partly: per-job proxy credentials; an in-memory, name-constrained interception CA. Sessions are fetched at run time, held in process memory and renewed before expiry. Test identity passwords are read from the broker's environment. Proxy isolation and KMS-held keys are deployment work |
| T6 | Issuer allowlist enforced in code in the broker (startup, every request, every token received) and again in the proxy before a session is attached; the broker refuses production environments; a negative test fails unless a production stand-in refuses test sessions, and CI runs it. Keeping the test realm in step with production is deployment work |
| T7 | Host allowlist on every request, including each one a plugin makes after a redirect; the proxy resolves names and connects to the address it checked; link-local and metadata addresses blocked; inside intercepted TLS the Host header must match the tunnel |
| T8 | The agent plugin has two tools and no way to name another host; method and path limits are enforced at the proxy; app responses reach the model redacted, capped and labelled as untrusted data, and the model's key is attached by the proxy and sent only over TLS; a finding is confirmed only by the plugin's own replay against a fixed rule, and a claim that does not reproduce is discarded; there is no tool to close or suppress a finding; a clean run is reported as not being coverage. Model calls go through the proxy as a narrow service with its own budget. The proxy redacts every request to the model itself, so redaction does not depend on the plugin, and counts what it removed. Run with a scripted model in CI and with a real model on demand |
| T10 | One run per app and environment at a time, a cap on concurrent runs, and no replay of a workload token. Request budgets per job, set by the orchestrator and capped by the proxy. A failed sign-in check, a failed plugin or an invalid finding makes the run an error, never a pass |
| T11 | Partly: a new job ID, ticket and work directory per plugin per run; tickets expire shortly after the plugin's time limit |
| T12 | A persona's session can be bound to specific hosts, and a job cannot use another job's personas. The broker gives sessions only to a caller that proves it is the proxy (a workload token, an AWS role, a client certificate or a shared token) and only for personas the policy allows; plugins have no network route to it |
| T13 | Partly: sessions never reach the plugin; `Set-Cookie` is stripped from persona responses, and so is any response header that echoes the session or a service key the proxy attached. Response bodies are not scrubbed |
| T17 | Suppressions live in the harness registry, need a reason, an approver and an expiry date, apply to one fingerprint, lapse on their date, and are ignored if they run more than 180 days. Every run record lists what was suppressed and by whom. Not covered: who may edit the registry |

A threat with no row here (T4, T9, T14, T15, T16) has no more in the code than the last column of the table above says. Everything else is design, not code. Do not rely on a control this document lists unless the code or your own environment provides it.

## Assumptions to verify in any deployment

- Pre-production environments hold no production data.
- No production app trusts the non-production realm's signing keys.
- The CI system can issue per-job workload tokens with claims that cannot be set by the job itself. Where it cannot, the release record system is the source of truth for what was released: pipelines must not be able to write the fields the harness reads (component, commit, state), and the harness's credential for it is read-only.
- The model endpoint used by an agent plugin is approved for the data it will see.
- The non-production realm is kept in step with production's flows and policies.
