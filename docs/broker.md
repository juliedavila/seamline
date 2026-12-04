# Identity broker

The identity broker signs test identities in through the identity provider's real login flow and hands the resulting sessions to the scope proxy. It works only against issuers on its non-production allowlist. This page covers its configuration and its limits.

```json
{
  "listen": ":8090",
  "caller_token_env": "SEAMLINE_BROKER_CALLER_TOKEN",
  "allowed_issuers": ["https://id.example.test/realms/nonprod"],
  "opa_url": "http://opa:8181/v1/data/seamline/broker/allow",
  "apps": {
    "orders-api": {
      "issuer": "https://id.example.test/realms/nonprod",
      "client_id": "orders-web",
      "redirect_uri": "https://orders.example.test/callback",
      "personas": {
        "customer_basic": { "username": "alice", "password_env": "SEAMLINE_IDENTITY_ALICE" }
      }
    }
  },
  "negative_tests": [
    { "app": "orders-api", "env": "staging", "persona": "customer_basic", "url": "https://orders.example.com/whoami" }
  ]
}
```

**Non-production only.** `allowed_issuers` is required. The broker refuses to start if any app names an issuer outside it, refuses any request for a production environment, and discards a token whose issuer is not the one it asked for. These checks are in code and do not depend on the policy. The proxy repeats the issuer check with its own list.

**Real login path.** The broker loads the identity provider's login page, submits the form and exchanges the code with PKCE, as a browser would. It does not use the password grant. An identity that needs an extra step (a password change, a second factor) fails to sign in; the broker does not work around it.

**Policy.** When `opa_url` is set, before each sign-in the broker asks OPA whether this app, environment, persona and issuer are allowed (`deploy/local/opa/broker.rego`). No answer means no session. With no `opa_url`, the broker's own list of apps and personas, the issuer allowlist and the production check are what decide.

**Callers.** Only a caller with the broker token gets a session. In the reference stack that is the proxy, and plugins have no network route to the broker.

**Negative test.** `seamline-broker -negative-test` signs each listed identity in and presents its session to a URL that must refuse it. It fails if any session is accepted, and also if a check could not be made. Run it on a schedule against production.

Current limits: test identity passwords come from the environment (use a secret store), the login driver handles a username-and-password form only, and the broker authenticates its caller with a shared token rather than a workload identity.
