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

| Decision | Meaning | Exit code (enforce) |
| --- | --- | --- |
| `pass` | Nothing stands in the way | 0 |
| `error` | The scan cannot be trusted: it failed, stopped early, or a persona could not sign in | 1 |
| `fail` | A confirmed flaw at or above `block_severity`, or a broken floor rule | 3 |
| `review` | The release widens who may reach something, or declares an operation that no test persona may call, and security has not approved it | 4 |

In `warn` mode the same decision is reported and nothing is blocked.

**Findings.** One flaw reported by several plugins counts once. Flaws below the threshold, and unconfirmed ones, are warnings.

**Suppressions** need a reason, an approver and an expiry date, apply to one fingerprint, and stop applying after the date. One that runs more than 180 days is ignored.

**Widened access.** The harness keeps the last accepted OpenAPI document for each app and environment and compares each release with it. Adding a persona to an allowed list, opening an operation to `*`, removing a declaration, removing sign-in, or adding a privileged persona makes the decision `review`. Security approves by adding the new document's hash to `intent_approvals`, then `seamline gate -run <dir>` judges the same run again without rescanning. Narrowing needs nobody. This is what stops a team from silencing an authorization finding by editing the declaration the finding was measured against.

**Operations nobody can test.** A signed-in operation whose allowed list is empty, or names only personas the app does not have in the registry, cannot be tested: no persona can show that it works, so the plugins cannot judge who else gets in and they skip it. The gate lists such operations under `untestable` and makes the decision `review`, on a first document as well as a later one. Security approves the document's hash in `intent_approvals`, as for widening. A declaration that is not a list of persona names is refused, and the decision is `error`.

**Floor rules** are the harness's own: an operation under `/admin` may only ever allow `admin`, whatever the app declares. An approval does not cover a floor violation.

Current limits: the first document seen for an app is accepted as the baseline with nothing to compare it with; a new operation is reported but not flagged, so sensitive paths need a floor rule; and the state directory and registry must be writable only by the harness.
