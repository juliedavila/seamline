# For app teams: preparing for a scan and reading its result

This page is for the team whose app Seamline scans. Seamline attacks each release of your app in a test environment and decides whether it may ship. It says what to prepare, what each result means, and what is not yours to change.

Two other groups appear on this page. **The operators** run Seamline and its test accounts. **Security** approves exceptions and changes to who may call what. In a small organization they may be the same people. You own the app, its OpenAPI document and its test data.

Seamline signs in to your app as a few test identities, called personas, such as `customer_basic` or `admin`. The operators can tell you which ones your app has.

## What you prepare

1. **Put an OpenAPI document in the repository**, at the commit you release. It is the list of what gets tested: an operation that is not in it is not scanned.
2. **Declare sign-in.** Each operation that needs a signed-in caller says so with `security`. An operation with none is treated as public.
3. **Declare who may call what.** On each signed-in operation, `x-seamline-allowed-personas` lists the personas that may call it. Without it persona-swap, the plugin that tests authorization, has nothing to judge that operation by and reports it as undeclared.
4. **Name the owner field**, if your app lets every signed-in caller list and read every resource and restricts only who may change one. `x-seamline-owner-field` at the document's root names the field that holds a resource's owner. The operators map each persona to the value your app puts there.
5. **Create test accounts with data.** The ownership check has one persona ask for another persona's resource. An account that owns nothing gives it nothing to ask for.
6. **Give the operators a list of paths the scan must never call:** logout, account closing, anything that pages a person or costs money.
7. **Check your declarations against the code** before the first scan: for each operation, is the list of personas what the code enforces?

[Declaring authorization intent](design.md#declaring-authorization-intent) has the detail of each declaration.

## What each result means for you

The result is in the run's record, which your pipeline step prints or links to. If it shows only the decision, ask the operators for the record. The second column says where in the record to look.

| Decision | In the record | It means | What you do |
| --- | --- | --- | --- |
| `pass` | | The plugins ran signed in, none reported that it tested nothing, and none found a flaw that blocks. It is not proof of no flaws: see [what a pass does not cover](../README.md#what-a-pass-does-not-cover) | Release |
| `fail` | Flaws under `gate.blocking` | A confirmed flaw at or above the severity that blocks. Each has evidence in the run's files: the requests sent and what came back | Fix it and release again. If it is a false alarm or an accepted risk, ask security for a suppression; you cannot add one yourself |
| `fail` | `gate.intent.floor_violations` is not empty | Your document allows a persona on a path where Seamline's own rules forbid it, or leaves an operation undeclared where a declaration is required | Change the declaration. No approval or suppression clears this |
| `review` | `gate.intent.widened` is not empty | This release lets more personas reach something than the last document the gate accepted, or removes a declaration or sign-in | If you meant it, ask security to approve the document. If you did not, correct the declaration or undo the change, and release again |
| `review` | `gate.intent.baseline` is `first` | There is nothing to compare with yet | Ask security to approve the first document |
| `review` | Operations under `gate.intent.untestable` | A signed-in operation lists no persona Seamline has | Add a persona to the operation's `x-seamline-allowed-personas`, or ask the operators for a test account that may call it. If the operation has to stay untested, ask security to approve the document |
| `review` | A plugin under `gate.untested_plugins` | The plugin had no operation it could judge | Add the declarations in steps 3 and 4, and check the test accounts have data |
| `error` | `problem` says why | The scan could not be trusted | If `problem` names a declaration, fix it: it must be a list of persona names. If it is about sign-in or Seamline itself, ask the operators |

## After the first scan

Read `operations_skipped` and `operations_undeclared` in persona-swap's summary. They are the list of what was not tested and why, and most first scans have a long one.

## What is not yours to change

The scan's targets, its plugins, how many requests it may send, whether the gate blocks or only warns, suppressions and approvals all live in the registry, Seamline's own configuration, which your repository does not hold. That is deliberate: a finding cannot be silenced from the repository it was found in. Narrowing who may call an operation needs nobody's approval. Widening it does.
