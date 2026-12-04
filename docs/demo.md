# See it run

Five short recordings of Seamline against the demo orders API in the local stack. Every command on screen is typed into a real shell and every line of output is what the harness printed; nothing is canned. To run the same thing yourself, start with [Get started](../README.md#get-started).

## 1. A release with flaws is blocked

Release 1.4.0 is scanned. Every persona signs in, three plugins run, and four flaws are found. The gate decides `fail` and the command exits 3, which stops a pipeline. Each finding carries the requests that prove it.

![Terminal recording: seamline run scans release 1.4.0 and exits 3; the run record shows four findings and a gate decision of fail; the evidence shows one customer reading another customer's order](assets/demo-1-blocked.gif)

## 2. The fix ships and the same scan passes

The team fixes the four flaws and scans 1.4.1. The gate decides `pass` and the command exits 0. A pass counts only when the plugins tested something, and the record shows which operations they tested.

![Terminal recording: seamline run scans release 1.4.1 and exits 0; the run record shows no findings, a gate decision of pass, three completed plugins and the operations that were tested](assets/demo-2-fixed.gif)

## 3. A plugin cannot leave its scope

From inside a plugin's sandbox. The app is reachable through the scope proxy; another host and a method the job was not given are refused with the reason; there is no route around the proxy. A plugin holds no credentials: it names a persona and the proxy attaches that persona's session, and drops any credential the plugin sends itself. More in [docs/proxy.md](proxy.md).

![Terminal recording: curl through the scope proxy reaches the demo app; a request to example.com returns 403 host_not_in_scope; a DELETE returns 403 method_not_allowed; a direct request times out; a request naming the persona customer_basic is answered as alice; a request with its own bearer token is answered as unauthenticated](assets/demo-3-scope.gif)

## 4. A team cannot declare its way past a floor rule

An app's OpenAPI document declares which personas may call each operation. Here a team edits its own document to let customers list users. No flaw is found, and the release is still blocked: a floor rule set in the harness says only `admin` may ever be allowed under `/admin`. More in [docs/gate.md](gate.md#floor-rules).

![Terminal recording: an OpenAPI document is edited to allow customer_basic on GET /admin/users; seamline run exits 3; the gate decision is fail with one floor rule violation naming the operation](assets/demo-4-floor-rule.gif)

## 5. A new app's first scan waits for security

Nothing is found on the first scan, and the gate still decides `review` and exits 4, because nobody has approved who may call what. Security approves that exact document in the registry, and the same run is judged again without scanning again. More in [docs/gate.md](gate.md).

![Terminal recording: a first scan exits 4 with a gate decision of review; an approval for the document's hash is added to the registry; seamline gate judges the same run again and exits 0 with a decision of pass, approved by security-lead](assets/demo-5-first-scan.gif)

## Recording them again

The recordings are made by [VHS](https://github.com/charmbracelet/vhs) from the tapes in [`docs/demo/`](demo/). Each tape sources `setup.sh`, off screen, to build the harness and stage a clean folder, and then types its commands. With the local stack up and the plugin images built:

```sh
deploy/local/check.sh up negative plugins
docs/demo/record.sh
```

`record.sh` also writes `docs/assets/demo-sources.sha256`. A tape changed without recording again fails `go test ./internal/proof`.
