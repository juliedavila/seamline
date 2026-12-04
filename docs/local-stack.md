# The local stack

The local stack is the reference deployment: the scope proxy, the identity broker, Keycloak, OPA and the demo API under Docker Compose. `deploy/local/check.sh` runs every check against it; this page walks through the main ones by hand. The script also scans over intercepted TLS, runs the agent against a scripted model, checks webhook delivery and judges a run a second time; read it for those.

## Run the pieces by hand

```sh
# Skip this line if deploy/local/keys/ticket.key exists: keygen never overwrites a key.
go run ./cmd/seamline keygen -out deploy/local/keys
# Test certificates for the demo API's HTTPS port. Keeps a complete set; if any of the three files is missing it makes all three again.
deploy/local/make-certs.sh
docker compose -f deploy/local/compose.yaml up --build -d
docker compose -f deploy/local/compose.yaml run --rm negative-test
docker compose -f deploy/local/compose.yaml run --rm smoke
docker compose -f deploy/local/compose.yaml run --rm persona-swap
docker compose -f deploy/local/compose.yaml run --rm schemathesis
docker compose -f deploy/local/compose.yaml run --rm nuclei
```

The stack includes Keycloak, so the first commands wait up to a few minutes while it starts. When you are finished, stop it with `docker compose -f deploy/local/compose.yaml down`.

The negative test signs in the identities listed under `negative_tests` in `deploy/local/broker.json` (two of the three personas) to the demo realm, presents the session to a stand-in for a production API that trusts a different realm, and fails unless every session is refused.

The smoke container stands in for a plugin. It sits on a network whose only neighbour is the proxy, and checks that in-scope requests pass, that out-of-scope hosts, denied paths, disallowed methods and metadata addresses are blocked, that personas are attached and swapped by the proxy, and that it has no direct route to the target, the identity broker or the identity provider.

The persona-swap run prints a summary. Against the demo API it reports two findings: an order readable by a user who does not own it, and an admin operation reachable by a customer. The summary also says how many authenticated operations declare who may call them, and lists the ones that do not.

The Schemathesis run reports one finding: a server error on generated input to `POST /orders`.

The Nuclei run reports one finding: a debug endpoint that exposes configuration without sign-in.

## Scan a release the way a pipeline would

The commands above start one plugin at a time against a fixed demo job. This one runs the orchestrator:

```sh
docker compose -f deploy/local/compose.yaml --profile plugins build
go build -o bin/seamline ./cmd/seamline
bin/seamline run \
  -registry deploy/local/registry.json -key deploy/local/keys/ticket.key \
  -app orders-api -version 0.1.0 -commit 0000000 -env local \
  -openapi internal/demoapi/openapi.json
```

It checks that every persona can sign in, runs the three plugins in turn, and prints a run record with four findings and the gate's decision. Output goes to `seamline-runs/<run id>/`. Against the demo API the decision is `fail` and the command exits 3, because the demo's flaws are real.

Between them the three plugins find all four flaws seeded in the demo API ([`demo/FLAWS.md`](../demo/FLAWS.md)), and none of them holds a credential.
