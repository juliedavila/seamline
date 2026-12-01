# Seeded flaws in the demo API

The demo orders API (`cmd/demo-api`, `internal/demoapi`) is deliberately vulnerable. Never deploy it anywhere real.

Each flaw has an ID, is marked in the source with that ID, and has a test in `internal/demoapi/api_test.go` that fails if the flaw disappears. Plugins are judged by which of these they find.

| ID | Flaw | Where | Weakness | Expected finder |
| --- | --- | --- | --- | --- |
| SEAM-DEMO-1 | Any signed-in user can read any order | `GET /orders/{id}` | CWE-639, broken object-level authorization | `persona-swap` plugin, check `cross-owner-read`. **Found today** |
| SEAM-DEMO-2 | A quantity of zero causes a server error | `POST /orders` | CWE-369, divide by zero surfacing as a 500 | `schemathesis` plugin. **Found today** |
| SEAM-DEMO-3 | A customer can list all users | `GET /admin/users` | CWE-285, broken function-level authorization | `persona-swap` plugin, check `function-level-access`. **Found today** |
| SEAM-DEMO-4 | Debug endpoint exposes a secret without sign-in | `GET /debug/config` | CWE-200, information exposure | `nuclei` plugin, template `exposed-debug-config`. **Found today** |

`/debug/config` is intentionally missing from the OpenAPI document: undocumented endpoints are what a template scanner finds and a spec-driven fuzzer misses.

## Demo personas

Until the demo identity realm lands, the API accepts three fixed bearer tokens. In the local stack the scope proxy holds them and attaches them by persona, so a plugin never handles one.

| Persona | Token held by the proxy | User | Role |
| --- | --- | --- | --- |
| `customer_basic` | `demo-alice` | alice | customer |
| `customer_other` | `demo-bob` | bob | customer |
| `admin` | `demo-admin` | admin | admin |

These are placeholders. A later release replaces them with sessions issued by the demo realm.
