# Interfaces and compatibility

> **Draft for 1.0.** This page proposes what Seamline 1.0 freezes. Until 1.0 is tagged, a minor version may still change any of it, and the changelog says when one does. The open questions at the end are not settled.

Seamline has seven interfaces: places where something outside this repository depends on a format or a behaviour. Everything else is internal and can change in any release.

## The interfaces

| # | Interface | Who depends on it | Defined in |
| --- | --- | --- | --- |
| 1 | **Spec schemas**: the job, the finding, the plugin manifest, the environment | Plugin authors, and anything that reads findings | `spec/*.schema.json`, with examples in `spec/examples/` |
| 2 | **Registry file** | Whoever runs the harness | [pipelines.md](pipelines.md) |
| 3 | **Proxy configuration**, including ticket scopes | Whoever runs the proxy | [proxy.md](proxy.md) |
| 4 | **HTTP API**: `POST /v1/runs`, `GET /v1/runs/<id>`, `GET /healthz` | Pipelines, the GitHub Action, the Jenkins step | [pipelines.md](pipelines.md) |
| 5 | **Command line and exit codes** of `seamline` | Pipelines and scripts | `cmd/seamline/main.go`, [pipelines.md](pipelines.md) |
| 6 | **Plugin contract**: environment variables, the proxy and persona header, output files, exit codes | Plugin authors | [design.md](design.md#plugin-contract) |
| 7 | **Intent extensions** in an app's OpenAPI document: `x-seamline-allowed-personas`, `x-seamline-privileged-personas`, `x-seamline-owner-field` | App teams | [design.md](design.md#declaring-authorization-intent) |

Outputs that people and sinks read are part of these: the run record and gate decision belong with the HTTP API and the command line, which both return them, and findings belong with the spec.

## The rule, from 1.0

Within a major version:

- **Nothing is removed or renamed.** No field, flag, route, exit code, environment variable or extension key.
- **Nothing changes meaning.** A value that meant one thing does not come to mean another.
- **Additions are allowed**, and only these: an optional field, a new route, a new flag, a new skip reason or other free text, a new value in an output that consumers were told to expect.
- **Configuration moves forward only.** A registry or proxy configuration written for 1.2 loads on 1.2 and every later 1.x. It is not promised to load on 1.1. Both files refuse unknown fields on purpose, so that a mistyped setting is an error and not silence.
- **Readers of output ignore what they do not know.** A consumer of findings, run records or the API's answers must ignore unknown fields, so that an addition does not break it.
- **Removal takes a major version.** Something can be marked deprecated in the changelog in 1.x. It keeps working until 2.0.

One exception: **a behaviour that is a security flaw can change in a minor or patch release.** The changelog says so under the release, with what to do.

What is not covered: the Go packages under `internal/`, the wording of log lines and error messages, the layout of the run directory beyond the files named in the plugin contract, the local stack in `deploy/local`, and the Terraform module's resource names. The Terraform module's input variables and outputs follow the same rule as configuration.

## How the rule is kept

- Each schema's examples are validated in CI, and plugins validate the job they are given.
- The GitHub Action and the Jenkins step are run against the service in CI, so a break in the HTTP API fails the build.
- A change to any of the seven interfaces gets a changelog entry that names the interface.

## Open before 1.0

These would each change an interface, so they are settled before the freeze or left out of it.

1. **Should plugins ignore unknown job fields?** Today a plugin validates its job strictly, so adding an optional job field breaks every plugin image built earlier. That happened with `persona_identities`. Under the rule above, plugins would ignore unknown fields in the job, and the job schema would say so.
2. **`spec_version` moves from `0.1` to `1.0`.** Plugins and the harness would accept any `1.x`.
3. **The run record names the image that ran.** A field for each plugin's image digest, so a record says exactly what code produced its findings. Reserving the field now avoids adding a required one later.
4. **The run record gets a schema.** It is returned by the API and the command line and sent to sinks, but unlike the job and the finding it has no schema file.
