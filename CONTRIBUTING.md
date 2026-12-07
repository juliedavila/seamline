# Contributing

## Before you start

- **Keep real environments out.** No organization names, hostnames, account IDs or internal identifiers in code, tests, documents, issues, pull requests or commit messages. Use `orders-api` and `example.test`.
- **Report vulnerabilities privately.** See [SECURITY.md](SECURITY.md).
- **The design rules are not negotiable.** The six rules in the [README](README.md#design-rules) hold in every deployment. A change that weakens one will not be merged, whatever it adds.

## Run the checks

```sh
go test ./...               # unit and proof tests; no Docker needed
deploy/local/check.sh       # every end-to-end check; needs Docker
scripts/check-pins.sh       # nothing unpinned was added
```

CI runs all three, the tests with the race detector on (`go test -race ./...`), and a lint job: `gofmt`, `go mod tidy -diff`, `golangci-lint` (the linters in `.golangci.yml`, with `go vet` and `staticcheck` among them), `deadcode`, `actionlint`, `zizmor`, `shellcheck` and `govulncheck`. To run the Go linters before you push: `go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run ./...`. In `check.sh` output, a failing `guard` line means a security property broke.

A pull request that changes Go code also gets a mutation report in the `mutation` workflow's summary. The tool changes each line you touched, one small step at a time, and runs the tests; a change no test noticed is listed. The report is advice and does not fail the pull request. To run it yourself: `go run github.com/go-gremlins/gremlins/cmd/gremlins@v0.7.0 unleash . -D origin/main -S l`.

### Tests CI does not run

These skip unless you set them up. A maintainer runs them before a release, and after a change to the code they cover.

| Test | Needs | Run it when you change |
|---|---|---|
| `TestSchemathesisFindsTheSeededServerError`, `TestSchemathesisIsQuietOnAFixedApp` (`internal/proof`) | The Schemathesis CLI `st` on your path, at the version in `plugins/schemathesis/requirements.txt` | The Schemathesis adapter. CI runs the first claim through the real image in `check.sh`; the second, that a fixed app yields nothing, runs only here |
| `TestOpenAPISourceAgainstGitHub` (`internal/docsource`) | `SEAMLINE_LIVE_GITHUB=1`, and network access to GitHub | How the harness fetches the OpenAPI document |
| `TestPresignedURLsAgainstS3` (`internal/sigv4`) | AWS credentials, `SEAMLINE_LIVE_REGION`, `SEAMLINE_LIVE_S3_BUCKET` | Request signing or the ECS runner's file transfer |
| `TestS3AndSQSSinksAgainstAWS` (`internal/sink`) | The same, plus `SEAMLINE_LIVE_SQS_QUEUE` | The S3 or SQS sink |
| `TestAnAWSRoleAgainstAWS` (`internal/callerauth`) | AWS credentials, `SEAMLINE_LIVE_AWS=1`, `SEAMLINE_LIVE_AWS_REGION`, `SEAMLINE_LIVE_AWS_ROLE` (the IAM role the credentials belong to) | How the proxy proves its AWS role to the broker |

In CI a test that needs a tool fails when the tool is missing; it does not skip. The Schemathesis and GitHub tests above are the exceptions: CI does not install `st`. The three AWS tests run in CI's `aws-live` job on main and on this repository's own pull requests, against a test account; a pull request from a fork has no AWS sign-in and skips them.

## A pull request from a fork

Anyone may open one. This is what happens to it.

- **CI waits for the maintainer.** A fork's workflows run after the maintainer approves them, each time.
- **It gets no secrets.** Every workflow uses the plain `pull_request` trigger, so a fork's run has a read-only token, no AWS sign-in and no model key. The tests against AWS and the real-model run skip with a notice; they run on main after the merge. `go test ./internal/proof` fails if a workflow gains a trigger that would change this.
- **A person reads it.** The maintainer reads the whole change and merges it. Nothing merges on green checks alone. Changes under `.github/`, `scripts/`, `deploy/aws/` and any Dockerfile are flagged by [.github/CODEOWNERS](.github/CODEOWNERS) and get the closest read.
- **Small is faster.** One change per pull request, with its tests. For anything larger than a fix, an issue first saves you work.

## What a change needs

- **Tests.** A new behaviour has a test. A new security property has a `guard` line in `deploy/local/check.sh` or a proof test in `internal/proof`.
- **No new Go dependencies.** The Go code uses the standard library only. If you believe a dependency is justified, open an issue first.
- **Pinned inputs.** Actions by commit SHA, images by digest, Python packages by hash. See [docs/supply-chain.md](docs/supply-chain.md).
- **Formatted code.** `gofmt` and `golangci-lint` are clean, and the rest of the lint job passes.
- **Diagrams re-rendered.** The diagrams are images, because not every GitHub client renders Mermaid. Edit the source in `docs/diagrams/`, run `scripts/render-diagrams.py` (it needs Python Playwright, a local Chrome and Mermaid's browser bundle; the script's header says how), and commit the PNGs and `docs/assets/diagram-sources.sha256`. Look at each image before you commit it: the layout is automatic and can put a line where none belongs.
- **Docs that check out.** `go test ./internal/proof` fails on a link or heading anchor that leads nowhere, a figure whose source changed without a new render, and a Go version that differs between `go.mod`, the Dockerfiles and the README.
- **Recordings and the site.** The terminal recordings in `docs/demo.md` are made from tapes in `docs/demo/`; after changing a tape, run `docs/demo/record.sh` (it needs [VHS](https://github.com/charmbracelet/vhs) and the local stack). The docs site is built from `docs/` by the setup in `site/`: a new page needs an entry in the sidebar in `site/.vitepress/config.ts`. To see it, run `bun install && bun run dev` in `site/`.
- **Documents kept in step.** Each component is described once, on its page under `docs/`. Update that page, and the threat model if the change moves a trust boundary.

## Engineering guide

This section explains how the code is organized, so you can find where a change belongs. For what the system does and why, read the [README](README.md#how-it-works) and [docs/design.md](docs/design.md) first.

### The shape of the code

Seamline is one Go module with no third-party dependencies. `cmd/` holds one small `main` package per binary. Everything else is in `internal/`, one package per component.

| Binary | Package behind it | Where it runs |
| --- | --- | --- |
| `seamline` (`run`, `serve`, `gate`, `keygen`) | `orchestrator`, `server`, `gate` | The harness host. The only place the signing key lives |
| `seamline-proxy` | `proxy` | Between the sandbox and the app under test |
| `seamline-broker` | `broker` | Beside the identity provider, reachable by the proxy only |
| `plugin-*` | `plugins/*` on top of `pluginkit` | Inside a plugin container, in the sandbox |
| `seamline-io` | `jobio` | Helper containers on ECS, around a plugin |
| `demo-api`, `scripted-model` | `demoapi`, `modeltest` | The local stack only. Never deployed |

### Package map

No part imports another; they share only six leaf packages. A dot means "imports". `TestTheImportGraphKeepsTheTrustBoundaries` holds the rules below.

| | `ticket` | `oidc` | `envname` | `intent` | `redact` | `spec` |
| --- | --- | --- | --- | --- | --- | --- |
| Harness (`server`, `orchestrator`, `gate`, `sink`, `releasesource`, `docsource`, `jobio`, `sigv4`) | ● | ● | ● | ● | | ● |
| `proxy` | ● | ● | ● | | ● | |
| `broker` | | ● | ● | | | |
| `plugins/*` and `pluginkit` | | | | ● | ● | ● |

Plugins share nothing with the packages that handle tickets and tokens. Left out: `configsrc`, a small helper that several packages use to read configuration, and the root `spec` package, which only embeds the schema files for `internal/spec` to read.

| Package | What it owns |
| --- | --- |
| `server` | The HTTP service pipelines call: verifies the workload token against the app's binding, limits concurrency, serves run status |
| `orchestrator` | A run from start to finish. `registry.go` is the registry and its validation; `orchestrator.go` is the run; `job.go` is one plugin job; `publish.go` is the gate and sinks; `runner.go` and `ecs.go` are the ways to start a plugin |
| `gate` | The release decision: severity, suppressions, floor rules, widened access |
| `intent` | The one reader of an app's declared authorization intent in its OpenAPI document. The gate and the plugins both use it |
| `proxy` | The scope proxy. `admission.go` turns a ticket into a job; `forward.go` is app traffic and the dial check; `session.go` fetches persona sessions; `service.go` is model traffic; `policy.go` is configuration |
| `broker` | Signs test identities in through the identity provider and hands sessions to the proxy |
| `ticket` | Signs and verifies job tickets (Ed25519) |
| `oidc` | Verifies RS256 tokens against an issuer's published keys. `oidc/oidctest` is a fake issuer for tests |
| `pluginkit` | What every Go plugin uses: reads the job, sends requests through the proxy by persona, reports findings in the spec's format, redacting evidence, titles and descriptions as it files them |
| `plugins/*` | One package per plugin. `resourceids` is shared by the two that need to find other users' records |
| `spec` | Validates jobs, manifests, findings, environment profiles and run records against the JSON Schemas in `spec/` |
| `sink` | Sends a finished run to S3, a signed webhook or SQS |
| `redact` | Removes secrets from text and JSON: before a model sees it, and from evidence before it is stored. It knows the common shapes of a secret; a shape it does not know passes through |
| `docsource` | Fetches an app's OpenAPI document from its repository at the released commit |
| `releasesource` | Reads a release record for pipelines whose token names no commit |
| `jobio`, `sigv4` | Moving a job in and a plugin's output out through presigned URLs, and unpacking that output as untrusted input |
| `envname`, `configsrc` | The shared production-name rule; reading configuration from a file or the environment |
| `proof` | Tests only: the design rules, proven against the real components wired together |

### Dependency rules

The import graph enforces the trust boundaries: what a component cannot import, it cannot come to hold. `TestTheImportGraphKeepsTheTrustBoundaries` in `internal/proof` fails if a change breaks one of the first three rules.

1. **Plugins do not import `proxy`, `broker`, `ticket`, `orchestrator`, `server`, `sink` or `gate`.** A plugin that imported one could come to hold what a plugin must never hold. In practice a plugin needs only `pluginkit`, `intent` and `redact`. The test lists what is forbidden, so a new harness package must be added to it; and it is skipped where `go list` is unavailable.
2. **`proxy` and `broker` do not import `orchestrator` or `server`.** They trust a signed ticket and their own configuration, not the harness process.
3. **`orchestrator` does not import `proxy` or `broker`.** It reaches them over the network, as a deployment would.
4. **Shared rules live in one leaf package.** The production-name check is in `envname` and the intent reader is in `intent`, because two copies of a security rule drift.

### Follow one scan through the code

| Step | Where |
| --- | --- |
| A pipeline's request arrives and its token is checked | `server.Server.submit`, `authorize` |
| The registry is consulted and the run starts | `orchestrator.Orchestrator.Run` |
| The sign-in check and then each plugin get a job file and a signed ticket | `orchestrator.runJob`, `writeJobFile`, `signTicket` in `job.go` |
| The plugin is started | `Runner.Run`: `DockerRunner`, `ExecRunner` in `runner.go`, `ECSRunner` in `ecs.go` |
| The plugin reads its job and sends requests | `pluginkit.New`, `Kit.Get`, `Kit.Send` |
| The proxy admits the ticket | `proxy.jobFromTicket`, `admitTicket` in `admission.go` |
| The proxy applies the request rules and attaches a session | `proxy.forward`, `brokeredSession`, `safeDial` |
| The broker signs the persona in | `broker.SessionFor` |
| The plugin reports | `Kit.Report`, `Kit.Finish` |
| The harness checks what came back | `collectFindings`, `judge` in `job.go` |
| The gate decides | `Orchestrator.Gate`, `gate.Evaluate` |
| The run is recorded | `Orchestrator.Publish`, `sink.Deliver` |

### Where a change belongs

| You want to | Change | And add |
| --- | --- | --- |
| Add a plugin | A package under `internal/plugins`, a `main` under `cmd`, a manifest under `plugins/` | A proof test that it finds a seeded flaw while holding no credential |
| Add a check the proxy makes | `proxy/forward.go`, with a new block reason | A test in `proxy`, and a `guard` line in `deploy/local/check.sh` |
| Add a gate rule | `gate/gate.go` | A table test in `gate`; update `docs/gate.md` |
| Add a place results go | `sink/sink.go` | A test against a local stand-in |
| Add a way to run plugins | A type implementing `orchestrator.Runner` | A test with a fake of the platform |
| Support another CI system | Usually configuration only: a pipeline binding in the registry | A case in `server`'s tests if the code changes |
| Add a configuration field | The struct, and its `Validate` | A test that a bad value is refused when the file loads |

### How the tests are layered

| Layer | What it proves | Run it with |
| --- | --- | --- |
| Unit tests beside each package | That package's behaviour | `go test ./...` |
| `internal/proof` | The design rules hold when the real proxy, broker, plugins and demo API are wired together in one process | `go test ./internal/proof` |
| `deploy/local/check.sh` | The same, across real containers and networks, with a real identity provider and real scanners | `deploy/local/check.sh` |
| Script tests in `server` | The GitHub Action's script and the request script behave correctly against the service | `go test ./internal/server` |

The fakes are `oidc/oidctest` (an identity provider), `modeltest` (a scripted model), and `orchestrator/testdata/fake-aws.sh` (the AWS CLI). Nothing in the tests calls a real cloud, a real code host or a real model, except the opt-in tests listed under [Tests CI does not run](#tests-ci-does-not-run) and the opt-in real-model workflow.

### Conventions

- **Treat three inputs as hostile:** what a pipeline sends, what a plugin writes, and what the app under test returns. Each is validated or size-capped where it enters, and none is trusted to describe itself.
- **Fail closed.** When something cannot be verified, the result is an error, never a pass. A new code path needs an answer to "what happens if this step fails?".
- **Validate configuration when it loads.** A bad registry, proxy policy or broker configuration stops the process at startup with a sentence that says what to fix.
- **Write errors and comments as plain sentences** that say what happened and why the rule exists. A reader should not need the surrounding code to understand a refusal.
- **Keep files to one responsibility.** If a file needs a section comment to separate two jobs, it is two files.
- **Keep functions small enough to read at once.** A function in production code has a complexity of 15 or less (decision points plus one), nests no deeper than 3, and is 80 lines or fewer. One over a limit is doing more than one job: split it into steps that are each named for what they do. `TestEveryFunctionIsSmallEnoughToReadAtOnce` in `internal/proof` fails on a function over a limit and names it. Tests are exempt.

## Adding a plugin

A plugin is a container image and a manifest. The contract is in [docs/design.md](docs/design.md#plugin-contract). Go plugins get the runtime from `internal/pluginkit`. A plugin that wraps an upstream tool replays each reported failure once before filing it; see the Schemathesis and Nuclei adapters.

## Adapting Seamline to your own environment

Do that in a private overlay, not in a fork of this repository. [adapt/AGENTS.md](adapt/AGENTS.md) explains how.
