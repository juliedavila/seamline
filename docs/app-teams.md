# For app teams: getting to a first pass

This page is for the team whose app is scanned. Someone else runs the harness; you own the app, its OpenAPI document and its test data. It says what to prepare, what each result means, and what you can change.

## What you prepare

1. **An OpenAPI document in the repository**, at the commit you release. It is the list of what gets tested: an operation that is not in it is not scanned.
2. **Sign-in declared.** Each operation that needs a signed-in caller says so with `security`. An operation with none is treated as public.
3. **Who may call what.** On each signed-in operation, `x-seamline-allowed-personas` lists the test personas that may call it. Without it the authorization plugin has nothing to judge that operation by and reports it as undeclared.
4. **Who owns a resource**, if every signed-in caller can list everything. `x-seamline-owner-field` at the document's root names the field that holds a resource's owner. The harness's operators map each test persona to the value your app puts there.
5. **Test accounts with data.** Each persona needs resources of its own in the environment that is scanned. An account that owns nothing gives the ownership check nothing to swap.
6. **A list of paths that must never be called**, for the operators: logout, account closing, anything that pages a person or costs money.

[Declaring authorization intent](design.md#declaring-authorization-intent) has the detail of each declaration.

## What each result means for you

| You see | It means | What you do |
| --- | --- | --- |
| `pass` | The plugins ran signed in, tested something, and found nothing that blocks. It is not proof of no flaws: see [what a pass does not cover](../README.md#what-a-pass-does-not-cover) | Release |
| `fail`, with flaws under `blocking` | A confirmed flaw at or above the blocking severity. Each has evidence in the run's files: the requests sent and what came back | Fix it and release again. If it is a false alarm or an accepted risk, ask security for a suppression; you cannot add one yourself |
| `review`, widened access | This release lets more personas reach something than the last accepted one, or removes a declaration or sign-in | If you meant it, ask security to approve the document. If not, the declaration or the change is wrong |
| `review`, first document | Nothing to compare with yet | Ask security to approve the first document |
| `review`, untestable operation | A signed-in operation lists no persona the harness has | Add a persona that may call it, or ask the operators for a test account that can |
| `review`, a plugin tested nothing | The authorization plugin had no operation it could judge | Add the declarations in steps 3 and 4, and check the test accounts have data |
| `error` | The scan could not be trusted. Often a test account that cannot sign in | Read `problem` in the record. If it is about sign-in or the harness, it is the operators' to fix |

## What you cannot change

The scan's targets, plugins, budgets, gate mode, suppressions and approvals live in the harness's registry, which your repository does not hold. That is deliberate: a finding cannot be silenced from the repository it was found in. Narrowing who may call an operation needs nobody's approval. Widening it does.

## Before the first scan

- Run your own tests against the declarations: for each operation, is the list of personas what the code enforces?
- Read the run's `operations_skipped` and `operations_undeclared` after the first scan. They are the list of what was not tested and why, and most first scans have a long one.
