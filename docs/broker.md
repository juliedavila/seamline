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

**Callers.** Only the scope proxy gets a session, and plugins have no network route to the broker. The proxy proves which workload it is in one of four ways. The broker admits a caller by any one that is set, and at least one must be. Only the first needs a secret both sides hold.

| Way | Broker setting | Proxy setting (under `broker`) | What is checked |
| --- | --- | --- | --- |
| Shared token | `caller_token_env` | `token_env` | The token, at least 16 characters, read from the environment on each side |
| OIDC workload token | `caller_oidc`: a list of `issuer`, `audience` and `match` | `token_file` | The token's signature against the issuer's keys, its expiry and audience, and every claim in `match` |
| AWS role | `caller_aws`: `region`, `audience`, `roles` | `aws`: `region`, `audience` | AWS's own answer about who signed the request, against `roles` |
| Client certificate | `caller_tls`: `names`, with `tls` | `tls`: `ca_file`, `cert_file`, `key_file` | The certificate's chain to `tls.client_ca_file`, and a DNS name, URI or common name in `names` |

- **OIDC workload token.** For platforms that give a workload a signed token in a file: a Kubernetes projected service account token, a SPIFFE JWT, any OIDC issuer. The proxy reads the file at every call, because platforms replace the token as it nears expiry. `match` is required, for example `{"sub": ["system:serviceaccount:seamline:proxy"]}`: without it any workload that issuer knows would be admitted. Ask the platform for a token whose audience is the broker's.

  ```json
  "caller_oidc": [{
    "issuer": "https://cluster.example.test",
    "audience": "seamline-broker",
    "match": { "sub": ["system:serviceaccount:seamline:proxy"] }
  }]
  ```

- **AWS role.** The proxy signs a who-am-I request to AWS (STS `GetCallerIdentity`) with its role's credentials and sends the signed request, never the credentials. The broker sends it to that Region's STS address and reads which role signed it. The role needs no permissions. `audience` is signed into the request and must be the same on both sides, so a request signed for one broker is refused by any other. The broker must be able to reach `sts.<region>.amazonaws.com`. List roles as IAM role ARNs; a role's path is ignored, because AWS does not report it. The [AWS target](../deploy/aws/README.md) sets the proxy's side when `broker_audience` is given.

  ```json
  "caller_aws": {
    "region": "eu-west-1",
    "audience": "seamline-broker.example.test",
    "roles": ["arn:aws:iam::123456789012:role/seamline-proxy"]
  }
  ```

- **Client certificate.** `tls` makes the broker serve HTTPS with `cert_file` and `key_file`, and `client_ca_file` names the authorities that may sign a caller's certificate. When a certificate is the only way in, a connection without one is refused before any request is read. The proxy reads its certificate at every connection, so a rotated one is picked up without a restart; the broker reads its own at start.

  ```json
  "tls": { "cert_file": "/etc/seamline/broker.pem", "key_file": "/etc/seamline/broker.key", "client_ca_file": "/etc/seamline/callers-ca.pem" },
  "caller_tls": { "names": ["spiffe://example.test/seamline/proxy"] }
  ```

The broker's log names the caller on every decision (`token`, `oidc:<sub>`, `aws:<role>`, `tls:<name>`). A refused caller is told only that it is not authorized; the reason is in the log.

**Negative test.** `seamline-broker -negative-test` signs each listed identity in and presents its session to a URL that must refuse it. It fails if any session is accepted, and also if a check could not be made. Run it on a schedule against production.

Current limits: test identity passwords come from the environment (use a secret store), the login driver handles a username-and-password form only, and the broker reads its own TLS certificate once, at start.
