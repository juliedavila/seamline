# Release gate

An app's gate policy lives in the registry, so the scanned repository cannot set the mode, suppress a finding, approve its own change or relax a rule.

```json
"gate": {
  "mode": "enforce",
  "block_severity": 4,
  "floor": [
    { "path_prefix": "/admin", "only": ["admin"] },
    { "path_prefix": "/", "require_declared": true }
  ],
  "suppressions": [
    { "fingerprint": "<finding uid>", "reason": "fix ships in 2.4", "approved_by": "security-lead", "expires": "2027-01-31" }
  ],
  "intent_approvals": [
    { "document_sha256": "<sha256 of the OpenAPI document>", "approved_by": "security-lead", "reason": "support console" }
  ]
}
```

| Decision | Caused by | Cleared by | Exit code, `enforce` |
| --- | --- | --- | --- |
| `error` | The scan cannot be trusted: it failed or stopped early, a persona could not sign in before or after the plugins, a required sink failed, or a declaration is not a list of persona names | Fix the cause and scan again | 1 |
| `fail` | A confirmed flaw at or above `block_severity`, or a broken floor rule | Fix the flaw and scan again, or suppress that fingerprint with a reason, an approver and an expiry. Nothing approves a floor violation | 3 |
| `review` | The release widens who may reach something, declares an operation that no test persona may call, or is the first document seen for this app and environment (or the stored baseline was lost) | Security adds the document's hash to `intent_approvals`, then the run is judged again | 4 |
| `review` | A plugin finished having tested nothing | No approval clears it. Give the plugin something to judge (declare who may call what), or take it out of the profile, and scan again | 4 |
| `pass` | None of the above | | 0 |

The rows are in the order the gate applies them: an error outranks a fail, and a fail outranks a review. [Acting on a decision](#acting-on-a-decision) has the steps.

In `warn` mode the same decision is reported and the gate blocks nothing. The exit code then says only whether the scan can be trusted: 0 complete, 2 partial, 1 error.

`block_severity` is on the findings' scale of 1 (informational) to 5 (critical). The default is 4.

**Findings.** One flaw reported by several plugins counts once. Flaws below the threshold, and unconfirmed ones, are warnings.

**Suppressions** need a reason, an approver and an expiry date, apply to one fingerprint, and stop applying after the date. One that runs more than 180 days is ignored.

**Widened access.** The harness keeps the last accepted OpenAPI document for each app and environment and compares each release with it. Adding a persona to an allowed list, opening an operation to `*`, removing a declaration, removing sign-in, or adding a privileged persona makes the decision `review`. Security approves by adding the new document's hash to `intent_approvals`, then `seamline gate -registry <file> -run <dir>` judges the same run again without rescanning. Narrowing needs nobody. This is what stops a team from silencing an authorization finding by editing the declaration the finding was measured against.

**Operations nobody can test.** A signed-in operation whose allowed list is empty, or names only personas the app does not have in the registry, cannot be tested: no persona can show that it works, so the plugins cannot judge who else gets in and they skip it. The gate lists such operations under `untestable` and makes the decision `review`, on a first document as well as a later one. Security approves the document's hash in `intent_approvals`, as for widening. A declaration that is not a list of persona names is refused, and the decision is `error`. One exception: `null` is read as an empty list, so it is untestable and goes to `review`.

**A plugin that tested nothing.** A plugin's summary may say how many operations it tested, in `operations_tested` (persona-swap and the agent do). When a plugin finishes and that is an empty list or zero, the decision is `review` at best, and `untested_plugins` names it. A scan that exercised nothing is not a pass. No approval clears it: give the plugin something to test (for persona-swap, declare who may call what), or take it out of the profile.

**New or known.** Each flaw under `blocking` and `warnings` carries `first_seen` (`run_id`, `commit`, and `at`, the time that run started) for the run that first reported it for this app and environment, and `new`, true when that run is this one. The harness keeps the first sightings in its state directory, in `<app>/<env>/flaws-first-seen.json`, and adds to them after every scan that did not end as an error. If the file cannot be written the scan still finishes, a warning is logged, and the next scan marks those flaws new again. The gate still blocks on every confirmed flaw at or above the threshold, known or new; the marker is there so a reader can tell a regression from the backlog.

**Floor rules** are the harness's own: an operation under `/admin` may only ever allow `admin`, whatever the app declares. An approval does not cover a floor violation.

**A first document** has nothing to be compared with, so the decision is `review` until security approves its hash in `intent_approvals`. The same happens if the stored baseline is lost, for example when the service starts with an empty state directory: every app's next release stops at `review`, where it used to pass.

**When a run turns into an error.** A document becomes the baseline only after a scan that completed, was recorded at every required sink and was accepted by the gate. If a required sink fails after another has taken the result, the run is rewritten as an error and sent to every sink again, so a stored record or event that said `pass` is followed by one that says `error`. The record lists those second deliveries under `corrections`. A receiver should act on the latest event for a run.

Current limits: a new operation is reported but not flagged, so sensitive paths need a floor rule; and the state directory (`-state`, default `seamline-state`, where the gate keeps what it remembers between runs), the run directory (`-out`) and the registry must be writable only by the harness. `seamline gate` judges whatever record and findings it reads from the run directory, so someone who can edit them can change the decision.

## Acting on a decision

Suppressions and approvals live in the registry, so every way of clearing a decision is a registry change by whoever owns that file, followed by a new judgment. How the new judgment happens depends on how the harness runs.

**With `seamline run` on one host.** Edit the registry, then judge the same run again:

```sh
seamline gate -registry registry.json -run seamline-runs/<run-id> -state seamline-state
```

It reads the stored record and findings, writes `gate.json`, sends the new decision to the sinks, and exits with the same codes as a scan. If a required sink does not take the decision, the command fails and nothing is accepted: the baseline and the first sightings stay as they were, and you run it again. Nothing is rescanned. Use the same `-state` directory the scan used.

**With `seamline serve`.** The service reads the registry when it starts, and again whenever it is sent SIGHUP:

1. Change the registry file and send the service SIGHUP (`kill -HUP <pid>`, or `docker kill -s HUP <container>`). Its log says `reload` with `applied`. A registry that does not load is refused with `reload` and `refused`, and the one in use stays. Scans in progress are not touched; they finish under the registry they started with.
2. Run the pipeline's scan step again. That is a new scan, judged under the new registry.

Judging the stored run again without a rescan is possible only for someone with a shell where the run and state directories are, using the command above. The HTTP API has no call for it.

**On AWS.** The registry is a Secrets Manager secret written by Terraform, and the run and state directories are on EFS. Change the variable, apply, and run the pipeline again. The apply replaces the harness task, since a signal cannot be sent to a Fargate task from outside, so a scan in progress at that moment is recorded as an error and its pipeline is told so. Nothing shipped here runs `seamline gate` against EFS for you.

**The pipeline stays red until it runs again.** A step that failed on `review` or `fail` does not turn green when the registry changes. Someone re-runs it.

**Check the approval took.** After the new judgment, `gate.intent.approved_by` names who approved the document, and a suppressed flaw is listed under `suppressed` with its approver, no longer under `blocking`.
