# Seeded flaws in the demo API

The demo orders API (`cmd/demo-api`, `internal/demoapi`) is deliberately vulnerable. Never deploy it anywhere real.

Each flaw has an ID, is marked in the source with that ID, and has a test in `internal/demoapi/api_test.go` that fails if the flaw disappears. Plugins are judged by which of these they find.

| ID | Flaw | Where | Weakness | Expected finder |
| --- | --- | --- | --- | --- |
| SEAM-DEMO-1 | Any signed-in user can read any order | `GET /orders/{id}` | CWE-639, broken object-level authorization | `persona-swap` plugin, check `cross-owner-read`. **Found in CI on every change** |
| SEAM-DEMO-2 | A quantity of zero causes a server error | `POST /orders` | CWE-369, divide by zero surfacing as a 500 | `schemathesis` plugin. **Found in CI on every change** |
| SEAM-DEMO-3 | A customer can list all users | `GET /admin/users` | CWE-285, broken function-level authorization | `persona-swap` plugin, check `function-level-access`. **Found in CI on every change** |
| SEAM-DEMO-4 | Debug endpoint exposes a secret without sign-in | `GET /debug/config` | CWE-200, information exposure | `nuclei` plugin, template `exposed-debug-config`. **Found in CI on every change** |

`/debug/config` is intentionally missing from the OpenAPI document: undocumented endpoints are what a template scanner finds and a spec-driven fuzzer misses.

## The fixed mode

Started with `-fixed`, or with `SEAMLINE_DEMO_FIXED=1` in its environment, the demo API closes all four flaws: an order is readable only by its owner or an admin, a zero or missing quantity is a 400, the user list is admin only, and `/debug/config` is a 404. It exists to show a scan that passes. In the local stack:

```sh
SEAMLINE_DEMO_FIXED=1 docker compose -f deploy/local/compose.yaml up -d --no-deps demo-api
```

Run the same command without the variable to put the vulnerable app back. The `fixed` stage of `deploy/local/check.sh` does both and checks that the scan between them passes with exit code 0.

## Demo personas

In the local stack the personas are users in the Keycloak realm `seamline-demo`. The identity broker signs them in, the scope proxy holds their sessions and attaches them by persona, and a plugin never handles one. The demo API accepts tokens from that realm only.

Run without `-issuer` (as the unit tests do), the API instead accepts three fixed bearer tokens:

| Persona | Fixed token (no `-issuer`) | User | Role |
| --- | --- | --- | --- |
| `customer_basic` | `demo-alice` | alice | customer |
| `customer_other` | `demo-bob` | bob | customer |
| `admin` | `demo-admin` | admin | admin |

The realm's passwords are in `deploy/local/keycloak/seamline-demo-realm.json`. They are demo values for a throwaway realm.
