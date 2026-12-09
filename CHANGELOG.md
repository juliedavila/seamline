# Changelog

Notable changes to Seamline. Versions follow [semantic versioning](https://semver.org/); from 1.0 the compatibility rule in [docs/interfaces.md](docs/interfaces.md) applies, and before it a minor version could change an interface.

## Unreleased

## 1.2.0

A run can now be followed from the service's log alone, and the repository takes pull requests from forks. Nothing in the 1.x interfaces changed, and there is nothing to do when you upgrade.

### Changed

- Pull requests from forks are welcome, and [CONTRIBUTING.md](CONTRIBUTING.md#a-pull-request-from-a-fork) says how one is handled. A proof test now fails if any workflow uses a trigger that would give an outside person's event this repository's secrets, and a code owners file flags changes to the workflows, scripts, AWS deployment and Dockerfiles.
- **A run can be followed in the service's log.** `seamline serve` now logs a line as each stage of a run starts or ends: every plugin and both sign-in checks, the gate's decision, each sink's delivery, and a run that is taken back. Each line names the run, the app and the environment, and a plugin's line carries its job ID under `job`, as the scope proxy's log does, so the two can be joined. Until now the log said `accepted` and then nothing until `finished`. A line carries statuses and counts and never a ticket or anything a plugin wrote. The orchestrator's three warnings, which went to the process's default log as plain text, are now JSON lines in the same log. `seamline run` prints what it printed before. [docs/deploying.md](docs/deploying.md#what-to-watch) lists the lines ([#135](https://github.com/juliedavila/seamline/issues/135)). Contributed by [@tgrecojr](https://github.com/tgrecojr) in [#154](https://github.com/juliedavila/seamline/pull/154).

## 1.1.0

Security fixes at the places where an application's text or a credential crosses a boundary, new features, and stricter checks on the code itself. Nothing in the 1.0 interfaces changed.

**Two things to do when you upgrade.** A service reached over plain HTTP, such as a stand-in model on a local network, needs `"plain_http": true` on that service; without it the proxy now refuses the call. Building from source needs Go 1.27.

- **A service call without TLS is refused.** The proxy attaches a service's credential, such as a model API key. A plugin that asked for the service over plain HTTP had the credential sent in the clear. The proxy now answers `service_needs_tls` and sends nothing. **If you run a stand-in service over plain HTTP, add `"plain_http": true` to that service**; the local deployment's configuration has it.
- **A short token after `Bearer` is redacted.** In a line such as `Authorization: Bearer abc123`, a token shorter than twelve characters was left in place and the word `Bearer` was replaced instead. The token is now the part replaced.
- **A sign-in token with no expiry is refused for that reason.** It was refused before, with a message saying it had expired.
- **A key set that answers with an error status is reported as such.** The status was not checked, so an error page that happened to parse gave an empty key set and a later "unknown key" message.
- **A finding's title and description are redacted for every plugin.** The plugin kit already replaced anything that looks like a secret or personal data in evidence files. A title and a description were stored as the plugin wrote them, so the protection rested on each plugin. The kit now treats them the same way.
- **The agent plugin redacts and caps an application's content type.** The response body was redacted and capped before the model saw it, and the `Content-Type` header was passed as the application sent it, so a long or sensitive header reached the model and the transcript. It is now treated like the body. The parameter name a model gives for a finding is redacted and capped as well.
- **The agent plugin judges a request against the same operation on every run.** When a request fitted two templates with the same number of literal parts, such as `/orders/{id}` and `/{tenant}/export`, the choice followed map order and could change from run to run. The tie is now settled by name.
- **A quoted secret with spaces is redacted whole.** In free text, a value in quotes under a sensitive name, such as `password="correct horse battery"`, was redacted only up to its first space, and the rest stayed in the evidence. The value is now redacted up to its closing quote. A JSON document's own fields were already redacted whole; this is for text, and for JSON nested past the depth the redactor opens. A value with no quotes still ends at the first space.
- **Pull requests get a mutation report.** A new workflow changes each line a pull request touches, runs the tests, and lists every change no test noticed. It is advice and does not block a merge. Once a week it does the same for the whole codebase and keeps the result.
- **More is checked by a tool on every pull request.** The lint job now runs `golangci-lint` with a wider set of Go linters, `deadcode` for functions nothing reaches, `zizmor` for security mistakes in the workflows, and a check that `go.mod` is tidy. What they found is fixed: requests and commands now carry a context, errors are wrapped so a caller can tell them apart, deferred cleanup runs before a command exits, and the workflows no longer keep a git credential they do not use. Dependabot waits a week before it proposes a new release.
- **Every function is held to a size limit.** Each function in production code now has a complexity of 15 or less, nests no deeper than 3 and is 80 lines or fewer, and a test fails on one that goes over. Fifty functions were split to get there, starting with the gate's decision and the settings checks. Nothing changes in behaviour.
- **The AWS target can run the agent plugin.** `services` gives the proxy a model service with its key in Secrets Manager, and a plugin's entry takes `services`, `service_requests` and `env`. A fourth test run on AWS ran the agent against the stand-in model, with the proxy admitted to the broker by its task role and no shared token.
- **CI runs the AWS tests against AWS.** The S3 and SQS sinks, presigned URLs and the proxy's AWS role proof run in a new `aws-live` job on main and on this repository's own pull requests, signed in to a test account as a role that can use one bucket prefix and one queue.
- **The proxy can prove itself to the broker without a shared secret.** Three ways join the shared token: an OIDC workload token read from a file (`broker.token_file`, `caller_oidc`), an AWS role proved by a signed who-am-I request that the broker checks with AWS (`broker.aws`, `caller_aws`), and a client certificate over mutual TLS (`broker.tls`, `tls`, `caller_tls`). The broker admits a caller by any one that is set and names the caller in its log. `caller_token_env` is no longer required when another way is set; existing configurations work unchanged. The AWS target gains `broker_audience` and a `proxy_role_arn` output. The AWS way was run against AWS itself.
- **Built with Go 1.27.** The images are built with it and `go.mod` now asks for it, so building from source needs Go 1.27 or later. The released images need nothing from you.
- **One scan can be stopped.** `DELETE /v1/runs/<run_id>`, from the pipeline bound to the app, ends that run and no other. The run is recorded as an `error` whose `problem` names the caller, so a stopped scan never passes. The GitHub Action calls it when its workflow is cancelled. This adds to the HTTP API and changes nothing that existed.
- **The code is scanned on every change.** A `codeql` workflow analyzes the Go code and the workflows on each pull request, on `main` and weekly. Dependabot now also watches the docs site's generator.
- **The demo app has a fixed mode.** `demo-api -fixed`, or `SEAMLINE_DEMO_FIXED=1`, closes the four seeded flaws, so the local stack can show a scan that passes as well as one that fails. `deploy/local/check.sh` gains a `fixed` stage that scans the fixed app and expects `pass` and exit code 0. The app stays vulnerable unless told otherwise.
- **Five recordings show the harness running.** [docs/demo.md](docs/demo.md) has them, and the README shows the first. They are recorded from tapes in `docs/demo/` by `docs/demo/record.sh`; a tape changed without recording again fails the docs test.
- **A docs site can be built from `docs/`.** `site/` holds a VitePress setup that turns the Markdown in `docs/` into a searchable site, with the pages unchanged, and `docs/index.md` is its front page. The `site` workflow builds it on every change to the docs and publishes it to GitHub Pages from `main` while the repository variable `DOCS_SITE` is `on`. It is live at <https://juliedavila.github.io/seamline/>.

## 1.0.0

The first release under the compatibility rule. `v1.0.0-rc.1` was its release candidate; nothing in the code changed between the two.

**Needs action when you upgrade from 0.1.1.** The entries below give the detail.

- Before you upgrade, copy the state directory, the registry and the proxy configuration. Going back to 0.1.1 has not been tested; if you must, restore all three and run the 0.1.1 images.
- Rebuild plugin images, and update plugin manifests, environment profiles (the file in a private overlay that describes one real environment) and anything that reads sink events, for `spec_version` `1.0`. A job, plugin manifest, environment profile or sink event that says `0.1` is refused.
- Give every fixed job (one listed under `jobs` in the proxy configuration) a `max_requests`. Without one the proxy does not start.
- Check that the registry still loads, by starting the service or running one scan. It is refused if a plugin lacks what its runner starts (an image for docker, a command for exec, a task definition for ECS), or if a profile sets `parallel` and includes persona-swap with writes turned on.
- Expect some releases that passed before to stop. A plugin that reports it tested nothing now makes the decision `review`, which is exit code 4 in `enforce` mode. persona-swap 0.3.0 also reports a new kind of finding, `missing-authentication`, which can block.
- Scan again where you need a fresh decision on an old release: run records stored by 0.1.1 cannot be judged again with `seamline gate`.
- Update any script that treats exit code 2 as a usage error: a command line that does not parse now exits 1, and 2 means a partial scan.
- Install Go 1.25 if you build from source.

**Changes that can stop a start or hold a release.**

- **The interfaces are listed, with the compatibility rule 1.0 will keep** ([docs/interfaces.md](docs/interfaces.md)). The rule: within a major version nothing is removed, renamed or given a new meaning, additions are optional, and a reader ignores fields it does not know. Four changes were needed to keep it, and each changes an interface:
  - **`spec_version` is `1.0`** in jobs, plugin manifests, environment profiles and sink events, and readers accept any `1.x`. A job, plugin manifest, environment profile or sink event that says `0.1` is refused: rebuild plugin images, and update plugin manifests, environment profiles and anything that reads sink events.
  - **Plugins ignore job fields they do not know.** The schema still says exactly what the harness writes.
  - **The run record has a schema** (`spec/run.schema.json`) and carries `spec_version`.
  - **Each plugin result carries `image_digest`**, the digest of the image that ran, where the runner can learn it.
- **A second independent review, and what it changed.** Each of these changes behaviour:
  - **An allowed-personas list no longer switches off the ownership check.** On a path with parameters, persona-swap ran only the role check once an operation had a list, so a list naming every test persona hid a cross-owner flaw. Both checks now run.
  - **A privileged persona never sends a write**, and the ownership check sends one only as a persona the operation's list allows.
  - **An accepted write is called confirmed more carefully**: not when the owner's read was already changing by itself, and not on an error other than 404 or 410 after a DELETE. Up to three resources are tried, not one.
  - **An ID from the app that is not one path segment is dropped**, such as `..`.
  - **A profile that runs plugins together cannot include persona-swap with writes turned on.** Such a registry no longer loads. The rule covers that one setting; it does not look at what other plugins send.
  - **The harness ignores finding fields it does not know**, as the compatibility rule says a reader does. Known fields are checked as before.
  - **`seamline gate` and the service refuse a stored run record that is not `spec_version` 1.x.** Records written by 0.1.1 have none and are refused.
  - **The run schema describes the whole gate decision**, and the API's reduced record fills every list (empty) with `intent.baseline` of `withheld`. An error record from the service always has a `plugins` list.
  - **With a release record system, the version a pipeline sends is never used.** Before, it was used when the record had none.
  - **A command line that does not parse exits 1, not 2.** 2 means a partial scan.
  - **The agent plugin refuses a step or token limit that is not a positive number.** Before, a typo was read as the default.
  - **The release workflow did not parse** after the change that attached image digests, so a tag would have published nothing. It is repaired, and CI now lints every workflow, runs static analysis and checks for known vulnerabilities.
- **A fixed proxy job needs `max_requests`.** Leaving it out used to mean no limit; now the configuration does not load.
- **A registry naming a plugin its runner cannot start does not load**: an image for docker, a command for exec, a task definition for ECS, checked for every plugin a profile lists and for the sign-in check.
- **A scan that tested nothing is held for review.** When a plugin finishes and its summary says `operations_tested` is empty or zero, the gate's decision is `review` at best and `untested_plugins` names it. An app whose document declares nothing for persona-swap to judge gets `review` in enforce mode until it does.
- **persona-swap 0.3.0 asks for each signed-in read with no session**, and reports an answer as `missing-authentication`.

**Defects fixed.**

- **The released harness image did not know its version.** Run records from it said `harness_version: unknown`, because an image build has no Git checkout to read. The release now passes the version and commit into the build, checks that the image reports them, and refuses to publish one that does not. `seamline version` prints it.
- **The AWS target could not trust a private CA.** The proxy reads `upstream_ca_file` from a file, and its container on AWS has none to read. `upstream_ca_file` now also accepts `env:NAME`, and the Terraform gains `upstream_ca_pem`. Before, TLS interception on AWS worked only for targets with publicly trusted certificates.
- **Schemathesis could not scan a target over intercepted HTTPS.** A plugin fetched the proxy's CA certificate for its own requests but did not hand it to the tool it runs, so Schemathesis refused every connection and the run was recorded as an error. The certificate is now written to the work directory and passed on. Found on the second AWS run; the local stack's target was plain HTTP at the time.
- **Every `terraform apply` on AWS restarted the proxy and the harness.** ECS fills in defaults the task definitions left out, so each plan saw a difference and replaced all of them, even with nothing changed. A restart drops request budgets and runs in progress. The defaults are now written out, and a second plan against a live stack is empty.
- **A token stored with a trailing newline broke sign-in.** A secret created from a file usually ends in one. The proxy put it in a header as it was, so every persona failed with `session_unavailable`. Tokens read from the environment are now trimmed: the proxy's broker token, the broker's caller token, and the release and OpenAPI source tokens.
- **A listed DNS name that is an alias can now be looked up on AWS.** Before, a name in `resolvable_domains` that was an alias (a CNAME) returned nothing, because the DNS firewall checked every name in the alias chain against the list. The allow rule now trusts the whole chain a listed name points through: whoever owns a listed name is trusted to say where it leads.
- **A run that fails after it started ends as an error record**, on disk and at the sinks. Before, some failures left `run.json` saying `running` until the next restart.
- **One persona's slow sign-in no longer holds up the others** at the proxy.
- **Judging a run again accepts nothing until the sinks have the decision.** `seamline gate` used to store the run's document as the new baseline before it sent the decision out, so a sink failure left a baseline no sink had heard of. It now sends first.
- **An OpenAPI document with extension fields under `paths` is accepted.** A field such as `x-codegen-contextRoot`, which code generators write, made persona-swap and the gate refuse the whole document. Found by scanning an open-source app that was not built for Seamline; the deployment guide records what else that showed.

**New.**

- **The AWS stack can serve pipelines on hosted CI.** Two optional variables: `public_endpoint` gives the harness a public HTTPS address through an API Gateway HTTP API, and `harness_egress_domains` gives the harness alone a route to the hosts it must reach, such as the CI system's token issuer. Both are off by default. A third AWS test run scanned from a real GitHub pipeline with both on.
- **Images can be built for an architecture other than the build machine's.** The Dockerfiles cross-compile, so an x86 image builds on an ARM machine.
- **The service reads its registry again on SIGHUP.** An approval or a suppression used to need a restart, which failed every scan in progress. Now the new registry applies to requests from then on, scans in progress finish under the one they started with, and a registry that does not load is refused while the old one stays in use.
- **The GitHub Action waits out a busy harness.** A 429 (at the limit of scans) or a 409 (this app and environment is already being scanned) used to fail the step like an outage. The Action now asks again every 30 seconds for up to `busy-wait-minutes`, 10 by default; 0 keeps the old behaviour.
- **Each flaw says when it was first seen.** `first_seen` and `new` on every flaw in the gate's decision; the first sightings live in the state directory and are added to after every scan that did not end as an error.
- **Evidence is redacted when it is filed**, for every plugin built on the kit. Before, only the agent redacted its own.
- **Ownership can be declared.** `x-seamline-owner-field` at the root of the OpenAPI document names the field that holds a resource's owner, and `persona_identities` on an app in the registry says who each persona is to the app. persona-swap then tests writes on resources every caller can list, which listings alone cannot judge. The gate flags removing or renaming the field. The job gains an optional `persona_identities` field: plugins built before this release refuse a job that carries it, so rebuild plugin images before setting it. A delete that leaves a resource readable but changed is now confirmed, and IDs are escaped when put in a path.
- **persona-swap tests nested resources and, when turned on, writes.** It lists each parent collection in turn to reach paths with several parameters. With `SEAMLINE_PERSONA_SWAP_WRITES=1` in the plugin's `env` and the method allowed in the job's scope, it sends PUT, PATCH, POST and DELETE as a persona that should be refused, never as the owner, with deletes last. Listings wrapped under the resource's own name are read. Its intent counts now cover every operation, not only GET, so `intent_total` rises for the same document. Plugin version 0.2.0.
- **Plugins can run at the same time.** A profile's new `parallel` setting runs up to that many of its plugins together, 8 at most. Without it they run one after another, as before. The run record and the findings file keep the profile's order either way. A profile that lists one plugin twice is now refused when the registry loads.
- **The broker logs why a session failed**, including a policy engine that could not be reached.
- **Image digests are on the release page.** The release run attaches `image-digests.txt` to the tag's release, from a job that can do nothing else.

**Tests, docs and release process.**

- **Three test runs on AWS.** The stack was applied to a test account three times. The first run passed the first deployment checks. The second added personas through a broker, TLS interception, the service's HTTP API and sinks, and found four defects, each with its own entry under Defects fixed: the private CA, Schemathesis over intercepted HTTPS, the restart on every apply, and the trailing newline. The third scanned from a real GitHub pipeline through a public endpoint and found two: the alias that could not be looked up, and images that could not be built for another architecture. `deploy/aws/README.md` says what was and was not covered.
- **A release cannot publish from a commit whose CI failed, and a build failure cannot leave it half published.** The release run now requires a successful `ci` run for the tagged commit, where it used to run the unit tests again and nothing else. The image script builds and checks all nine images before it pushes the first. A push or a signature that fails part-way can still leave earlier images published. The same script's build half runs on every pull request.
- **CI fails when a test it relies on is skipped.** Tests that need `jq`, `curl` or `bash` fail in CI when the tool is missing; they still skip on a person's machine. The Jenkins job fails unless its one test reports a pass. Shell scripts are linted. `go.mod` names Go 1.25, the version the images are built with, so tests and static analysis use the compiler that ships.
- **The real-model workflow keeps a run's output only when the search for secrets in it ran and found none.**
- **The docs are checked in CI.** A test fails on a link or anchor that leads nowhere, a figure whose source changed without a new render, and a Go version stated differently in `go.mod`, the Dockerfiles and the README.
- **New pages and figures**: a page for app teams ([docs/app-teams.md](docs/app-teams.md)), a table of what each plugin tests, the values that must agree across the level 2 files, and a figure of the AWS network.
- **The README says what a pass does not cover.**
- **The two longest plugin files are split by concern**, with no change in behaviour: persona-swap into discovery, ownership, checks and evidence, and the agent into its loop, its tools and its judging of reports.
- **The Jenkins step is tested on a real Jenkins.** CI builds a Jenkins LTS with pinned plugins, loads the shared library and runs `seamlineScan`: starting a scan, waiting for a decision, failing the build on a refusal, and refusing an argument that tries to run a command. The step itself did not need changing.
- **The end-to-end check scans over intercepted TLS.** The demo API also serves HTTPS with a test certificate, and a new `tls` stage runs the whole release scan against it through the proxy. Before this, interception was unit-tested only, which is how the Schemathesis defect above went unnoticed.
- **Opt-in tests against AWS** for the S3 and SQS sinks, for presigned URLs, and for `openapi_source` against GitHub. Each is skipped unless its environment variables are set.

## 0.1.1

**Security fixes.** Each closes a way to break a rule the README states.

- **A declaration could take an operation out of authorization testing.** An operation declared open to nobody (an empty `x-seamline-allowed-personas` list, a list naming only unknown personas, or a value of the wrong type) was skipped by persona-swap and passed by the gate. The gate now holds such a release for `review` until security approves the document, and refuses a declaration that is not a list of persona names. Run records gain an `untestable` list under `gate.intent`. A release whose document already has such an operation will need an approval.
- **A pipeline could choose its plugins.** A scan request could name any of the app's profiles, and a profile is a list of plugins. A pipeline now gets `release-fast`, or a profile its binding lists under `profiles`; any other name is refused with 403.
- **Plugin output was trusted.** A symbolic link left as `out/summary.json` copied one of the harness's own files into the run record, a named pipe hung the run, and a summary of `null` counted as a summary. Output files are now opened without following links or waiting on a pipe, must be plain files, and are capped in size. A summary must be a JSON object.
- **A respelled ticket got a new request budget.** `ticket.Verify` accepted more than one spelling of the same signature, and the proxy keeps a job's budget under the ticket's text. Only the spelling `Sign` writes is now accepted.
- **Sessions lost during a scan went unnoticed.** The sign-in check ran once, before the plugins. It now runs again after the last one, recorded as `canary_after`, and a failure makes the run an error.
- **A run that became an error could leave a pass behind.** A failed scan stored its OpenAPI document as the baseline; a sink that had taken the result kept `pass` when another sink then failed; a failed final write left the gate decision at `pass`. The baseline now moves last and only for a good run, a run that turns into an error is sent to every sink again (recorded under `corrections`), the decision always follows the status, and the Action honours `pass` only for a completed scan.
- **A missing baseline looked like a first scan.** A first OpenAPI document now needs security's approval in `intent_approvals`, so an install that loses its state directory stops at `review` where it used to pass. A new app needs one approval before its first pass.
- **A session could return to the plugin in a response header.** Any response header that echoes the session or service key the proxy attached is now removed.
- **Marker text could switch redaction off.** A secret that contained `[redacted:` text went to the model service unredacted. Redaction is now detected by comparing the document before and after.
- **`allow_partial` is removed.** This undocumented gate setting let a scan that stopped early pass. A registry that still sets it will not load.
- **A deny rule could be stepped around.** `/logout;x=1`, `/logout\x` and `/logout.json` were not treated as `/logout`. The matcher now cuts each path segment at a semicolon, treats a backslash as a separator and ignores a format suffix on the last segment.
- **The gate and the validator read a finding two ways.** A line with `severity_id` 4 and `Severity_ID` 1 validated at 4 and was judged at 1. The gate now reads fields by exact name, and a finding with two fields that differ only in case is refused.
- **A ticket was visible in ECS task overrides**, which CloudTrail records and `DescribeTasks` shows. The plugin's proxy address now reaches the task as a file. The harness and `seamline-io` images must be upgraded together.
- **The AWS sandbox could resolve public names and use endpoints for any account.** The Terraform adds a DNS firewall, endpoint policies limited to this account, and a narrower endpoint group for plugins. Names the proxy must resolve go in `resolvable_domains`, and images must be named by digest.
- **Smaller gaps.** A proxied connection ends when its ticket expires; a pipeline's signing keys are fetched again hourly; a webhook redirect is a failed delivery; a suppression can no longer outrun its 180-day cap by half a day.

**Reliability.**

- **A run survives a restart as an error, not as nothing.** A run is on disk as `running` from its start. `seamline serve` stops its runs on SIGTERM or SIGINT and records each; a run cut off without warning is recorded as an error at the next start and sent to the sinks. A panic in one run no longer ends the others.
- **Every wait has a limit.** `docker kill`, each ECS status poll, the request body read, and every `curl` in the Action and the Jenkins script. A failed ECS poll is retried, and a task the runner gives up on is stopped first.
- **One slow identity provider no longer fails other apps' sign-in checks.** The broker locks per app and persona.
- **The run record names what produced it:** `harness_version`, and each plugin's `image` or `task_definition`.
- **A used workload token stays used across a restart.** The list is kept in the state directory as well as in memory. If it cannot be read or written, no run starts.
- **A plugin's own credentials are dropped in every header.** The proxy removed a plugin's own value only from the header the app's sessions use, so a cookie or API key went through. It now drops `Authorization`, `Cookie`, `X-Api-Key` and `Api-Key` from every plugin request. An app that needs one sent can list it under `pass_headers` in its ticket scope.
- **The harness can read the OpenAPI document itself.** With `openapi_source` in a pipeline binding, the document is fetched at the proven commit and the pipeline's copy is ignored. The run record's `release.openapi_from` says who supplied it.

**The GitHub Action.**

- **Tokens are no longer on curl's command line**, where another process on a shared runner could read them, and the minted token is masked in the job log.
- **`harness-url` must be `https://`.** Plain HTTP is accepted only for a loopback address.

**Checks that could not fail.**

- **The end-to-end check** kept `tee`'s exit status, not the plugin's, and matched results as text. It now keeps the plugin's status and reads the result as JSON.
- **The smoke test's dropped-credential check** passed whether or not the proxy dropped anything. The demo API now reports whether a credential reached it.
- **The pin checker** missed several ways of naming an image or action by a movable name. It has its own test now.
- **Four security checks had no test**: one run per token after the first finishes, the cap on concurrent runs, a token's not-before time, and the broker discarding another issuer's token.

**Docs.** Nineteen places where a doc and the code disagreed are corrected, and the registry's fields, the service's HTTP API and the proxy's block reasons are documented.

## 0.1.0

The first public release. It implements spec 0.1.

**Proven in CI on every change**, against a local stack with a real identity provider and real scanners:

- **Scope proxy.** The only route from a plugin to a target. Enforces host, method, path and request budget per job; attaches persona sessions so plugins never hold them; verifies signed, short-lived job tickets; intercepts TLS for in-scope hosts.
- **Identity broker.** Signs test identities in through the identity provider's real login flow, for non-production issuers only, with a policy check before every sign-in and a negative test against a production stand-in.
- **Orchestrator and CLI.** `seamline run` turns a release into a run: a sign-in check for every persona, then each plugin with its own job and ticket, then validated findings.
- **Release gate.** Pass, review, fail or error from the harness's own policy: blocking severity, suppressions that expire, floor rules, and detection of widened access in an app's declared authorization intent.
- **Harness service and GitHub Action.** `seamline serve` takes scan requests from pipelines that prove their identity with a workload token. An alternative binding reads the commit from a release record, for CI systems that cannot issue per-job tokens.
- **Sinks.** Every finished run goes to S3, a signed webhook or SQS; a run that cannot be recorded is an error. The webhook runs in the end-to-end check; S3 and SQS are tested against a stand-in for the AWS CLI.
- **Plugins.** A sign-in check, persona-swap (authorization flaws), adapters for Schemathesis and Nuclei, and an AI agent with two tools whose claims are confirmed by replay.
- **Demo API** with four seeded, documented flaws, all found by the plugins.

**Written and validated, not yet run on AWS:**

- **AWS target.** An ECS Fargate runner and Terraform for a VPC with no internet route. CI validates the Terraform and exercises the task layout under Docker. An opt-in workflow applies it to AWS's local emulator. Nobody has applied it to an account.

**Not yet exercised:**

- The Jenkins shared-library step in `examples/jenkins`. The script it wraps is tested.

The nine container images for this release, with their digests, are listed in [docs/supply-chain.md](docs/supply-chain.md#published-images).

Known limits are listed in the [README](README.md#what-is-not-done) and on each component's page under `docs/`.
