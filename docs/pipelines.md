# The registry and pipelines

How a release pipeline asks for a scan, and why it cannot choose what the scan touches.

## The registry

`seamline run` takes the app's name, version, commit and environment from the pipeline, and everything else from the harness's registry (`deploy/local/registry.json`): the target and its hosts, personas, the sign-in check path, allowed methods, denied paths, which plugins run and their budgets. The scanned repository supplies none of it. Plugins marked `read_only` get a ticket that allows only GET, HEAD and OPTIONS.

Before any plugin runs, the orchestrator runs a sign-in check as every persona. If one cannot sign in, the run is an error and no plugin is started: an unauthenticated scan that finds nothing is not a pass. A plugin's findings are accepted only if each one matches the spec and names the job that plugin was given.

## Pipelines

A pipeline does not hold the signing key or run the scan. It asks the harness service, and proves which pipeline it is with its CI system's workload token (OIDC). In the registry, each app names the one pipeline allowed to request its scans:

```json
"pipeline": {
  "issuer": "https://token.actions.githubusercontent.com",
  "audience": "https://seamline.example.test",
  "match": { "repository_id": ["123456789"], "ref": ["refs/heads/main"] }
}
```

The service verifies the token's signature, issuer, audience and expiry, then requires every claim in `match`. What the request says about itself counts for nothing.

- **Bind to the repository's numeric ID.** A name can be renamed or re-registered by someone else. A GitHub binding without `repository_id`, or without `ref` or `environment`, is refused when the registry loads.
- **The scanned commit is the token's commit.** A request naming any other commit is refused, so a pipeline cannot have one build scanned and ship another.
- **One token starts one run**, and one run per app and environment happens at a time.
- **Only the bound pipeline can read a run.**
- An app with no binding cannot be scanned through the service at all.

In a workflow (full example in `examples/github-actions/release-scan.yml`):

```yaml
permissions:
  id-token: write
  contents: read
steps:
  - uses: actions/checkout@v4
  - uses: juliedavila/seamline/.github/actions/scan@main  # pin to a commit SHA
    with:
      harness-url: https://seamline.example.test
      audience: https://seamline.example.test
      app: orders-api
      version: ${{ github.sha }}
      env: staging
      openapi: api/openapi.json
```

The step fails unless the gate passes, and it also fails if the harness is unreachable, refuses the request, or does not answer in time. Make the job a required check so it cannot be skipped.

Other CI systems that issue OIDC workload tokens fit the same binding: set `issuer`, `audience`, the claims to `match`, and `commit_claim` if the commit is not in `sha`.

Current limits: `seamline serve` speaks plain HTTP unless given a certificate, so put it behind TLS; the runners must be able to reach it; and the build that ships is tied to the scan by commit only, not by image digest.
