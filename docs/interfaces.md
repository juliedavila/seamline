# Interfaces and compatibility

> **This is what 1.0 freezes.** The rule takes effect when 1.0 is tagged. Until then a minor version may still change an interface, and the changelog says when one does.

Seamline has seven interfaces: places where something outside this repository depends on a format or a behaviour. Everything else is internal and can change in any release.

## The interfaces

| # | Interface | Who depends on it | Defined in |
| --- | --- | --- | --- |
| 1 | **Spec schemas**: the job, the finding, the run record, the plugin manifest, the environment | Plugin authors, and anything that reads findings or run records | `spec/*.schema.json`, with examples in `spec/examples/` |
| 2 | **Registry file** | Whoever runs the harness | [pipelines.md](pipelines.md) |
| 3 | **Proxy configuration**, including ticket scopes | Whoever runs the proxy | [proxy.md](proxy.md) |
| 4 | **HTTP API**: `POST /v1/runs`, `GET /v1/runs/<id>`, `GET /healthz` | Pipelines, the GitHub Action, the Jenkins step | [pipelines.md](pipelines.md) |
| 5 | **Command line and exit codes** of `seamline` | Pipelines and scripts | `cmd/seamline/main.go`, [pipelines.md](pipelines.md) |
| 6 | **Plugin contract**: environment variables, the proxy and persona header, output files, exit codes | Plugin authors | [design.md](design.md#plugin-contract) |
| 7 | **Intent extensions** in an app's OpenAPI document: `x-seamline-allowed-personas`, `x-seamline-privileged-personas`, `x-seamline-owner-field` | App teams | [design.md](design.md#declaring-authorization-intent) |

Outputs that people and sinks read are part of these. The run record (`spec/run.schema.json`) is what `seamline run` prints, what is stored, and what the HTTP API returns, reduced to the decision when the app's binding sets `"reveal": "decision"`. Findings follow `spec/finding.schema.json`. A finding carries no version of its own: it belongs to a run, and its version is the `spec_version` of that run's record, which is stored and sent beside it.

## The rule, from 1.0

Within a major version:

- **Nothing is removed or renamed.** No field, flag, route, exit code, environment variable or extension key.
- **Nothing changes meaning.** A value that meant one thing does not come to mean another.
- **Additions are allowed**, and only these: an optional field, a new route, a new flag, a new skip reason or other free text, a new value in an output that consumers were told to expect.
- **Configuration moves forward only.** A registry or proxy configuration written for 1.2 loads on 1.2 and every later 1.x. It is not promised to load on 1.1. Both files refuse unknown fields on purpose, so that a mistyped setting is an error and not silence.
- **Writers are exact, readers are tolerant.** A schema says exactly what the harness of that version writes: it writes no other field. Whoever reads a job, a finding, a run record or an answer from the API ignores fields it does not know, so that an addition in a later 1.x does not break it. A plugin reads its job this way.
- **`spec_version` is `1.x`.** It rises in its minor number when a schema gains a field. A reader accepts any `1.x` and refuses anything else. The harness reads plugin findings and stored run records this way.
- **Lists of values in outputs are closed.** A run's `status`, a plugin's `status`, and a gate's `decision` and `mode` take only the values their schema lists. A new one takes a major version, so a consumer may switch on them. A consumer that still meets a value it does not know must treat the run as not passed.
- **Exit code 2 means a partial scan.** A command line that does not parse exits 1, like any other failure to start.
- **Removal takes a major version.** Something can be marked deprecated in the changelog in 1.x. It keeps working until 2.0.

One exception: **a behaviour that is a security flaw can change in a minor or patch release.** The changelog says so under the release, with what to do.

What is not covered: the Go packages under `internal/`, the wording of log lines and error messages, the layout of the run directory beyond the files named in the plugin contract, the local stack in `deploy/local`, and the Terraform module's resource names. The Terraform module's input variables and outputs follow the same rule as configuration.

## How the rule is kept

- Each schema's examples are validated in CI. Records the harness and the service produce in tests are checked against the run schema, and a plugin is tested against a job from a later 1.x harness.
- The GitHub Action and the Jenkins step are run against the service in CI, so a break in the HTTP API fails the build.
- A change to any of the seven interfaces gets a changelog entry that names the interface.

## Settled before the freeze

Four changes were made so that the rule could hold from the first 1.0 release:

1. **Plugins ignore unknown job fields.** A plugin used to refuse a job with a field it did not know, so adding an optional field broke every plugin image built earlier.
2. **`spec_version` is `1.0`**, and readers accept any `1.x`.
3. **The run record names the image that ran.** Each plugin result carries `image_digest` where the runner can learn it: the digest in the image reference, the one ECS reports for the plugin container, or the local image ID for a docker image that was never pushed.
4. **The run record has a schema**, `spec/run.schema.json`, and carries `spec_version`.
