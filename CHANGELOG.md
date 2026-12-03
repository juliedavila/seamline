# Changelog

Notable changes to Seamline. Versions follow [semantic versioning](https://semver.org/); before 1.0, a minor version may change an interface.

## Unreleased

**Security fixes.** Each closes a way to break a rule the README states.

- **A declaration could take an operation out of authorization testing.** An operation declared open to nobody (an empty `x-seamline-allowed-personas` list, a list naming only unknown personas, or a value of the wrong type) was skipped by persona-swap and passed by the gate. The gate now holds such a release for `review` until security approves the document, and refuses a declaration that is not a list of persona names. Run records gain an `untestable` list under `gate.intent`. A release whose document already has such an operation will need an approval.

## 0.1.0

The first public release. It implements spec 0.1.

**Proven in CI on every change**, against a local stack with a real identity provider and real scanners:

- **Scope proxy.** The only route from a plugin to a target. Enforces host, method, path and request budget per job; attaches persona sessions so plugins never hold them; verifies signed, short-lived job tickets; intercepts TLS for in-scope hosts.
- **Identity broker.** Signs test identities in through the identity provider's real login flow, for non-production issuers only, with a policy check before every sign-in and a negative test against a production stand-in.
- **Orchestrator and CLI.** `seamline run` turns a release into a run: a sign-in check for every persona, then each plugin with its own job and ticket, then validated findings.
- **Release gate.** Pass, review, fail or error from the harness's own policy: blocking severity, suppressions that expire, floor rules, and detection of widened access in an app's declared authorization intent.
- **Harness service and GitHub Action.** `seamline serve` takes scan requests from pipelines that prove their identity with a workload token. An alternative binding reads the commit from a release record, for CI systems that cannot issue per-job tokens.
- **Sinks.** Every finished run goes to S3, a signed webhook or SQS; a run that cannot be recorded is an error.
- **Plugins.** A sign-in check, persona-swap (authorization flaws), adapters for Schemathesis and Nuclei, and an AI agent with two tools whose claims are confirmed by replay.
- **Demo API** with four seeded, documented flaws, all found by the plugins.

**Written and validated, not yet run on AWS:**

- **AWS target.** An ECS Fargate runner and Terraform for a VPC with no internet route. CI validates the Terraform and exercises the task layout under Docker. An opt-in workflow applies it to AWS's local emulator. Nobody has applied it to an account.

**Not yet exercised:**

- The Jenkins shared-library step in `examples/jenkins`. The script it wraps is tested.

The nine container images for this release, with their digests, are listed in [docs/supply-chain.md](docs/supply-chain.md#published-images).

Known limits are listed in the [README](README.md#what-is-not-done) and on each component's page under `docs/`.
