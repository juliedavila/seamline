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

CI runs all three. In `check.sh` output, a failing `guard` line means a security property broke.

## What a change needs

- **Tests.** A new behaviour has a test. A new security property has a `guard` line in `deploy/local/check.sh` or a proof test in `internal/proof`.
- **No new Go dependencies.** The Go code uses the standard library only. If you believe a dependency is justified, open an issue first.
- **Pinned inputs.** Actions by commit SHA, images by digest, Python packages by hash. See [docs/supply-chain.md](docs/supply-chain.md).
- **Formatted code.** `gofmt` and `go vet` are clean.
- **Documents kept in step.** Each component is described once, on its page under `docs/`. Update that page, and the threat model if the change moves a trust boundary.

## Adding a plugin

A plugin is a container image and a manifest. The contract is in [docs/design.md](docs/design.md#plugin-contract). Go plugins get the runtime from `internal/pluginkit`. A plugin that wraps an upstream tool replays each reported failure once before filing it; see the Schemathesis and Nuclei adapters.

## Adapting Seamline to your own environment

Do that in a private overlay, not in a fork of this repository. [adapt/AGENTS.md](adapt/AGENTS.md) explains how.
