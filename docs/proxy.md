# Scope proxy

The scope proxy is the only route from a plugin to anything. This page covers its configuration and the signed tickets that tell it what each job may do.

## Configuration

```json
{
  "listen": ":8080",
  "upstream_ca_file": "/etc/seamline/preprod-ca.pem",
  "broker": { "url": "http://broker:8090", "token_env": "SEAMLINE_BROKER_TOKEN" },
  "allowed_issuers": ["https://id.example.test/realms/nonprod"],
  "jobs": [
    {
      "job_id": "demo-job",
      "app": "orders-api",
      "env": "staging",
      "token_sha256": "<sha256 of the job token, lowercase hex>",
      "allowed_hosts": ["orders.example.test:443"],
      "methods": ["GET", "HEAD", "OPTIONS", "POST"],
      "deny_paths": ["/logout", "/account/close"],
      "max_requests": 20000,
      "intercept_tls": true,
      "personas": {
        "customer_basic": {
          "header": "Authorization",
          "prefix": "Bearer ",
          "broker": true
        }
      }
    }
  ]
}
```

**Job credentials.** A plugin uses the proxy with its job ID as the username and its job token as the password: `http://<job_id>:<token>@proxy:8080`. The configuration stores only the token's hash.

**HTTPS.** With `intercept_tls`, the proxy terminates TLS so method, path, budget and persona rules apply to HTTPS exactly as they do to HTTP. It still verifies the target's own certificate (add a private CA with `upstream_ca_file`, a file path or `env:NAME` to read the PEM from an environment variable). The interception CA is created in memory at startup, so its key is never on disk, and it is name-constrained to the hosts in scope: it cannot issue a certificate a client would accept for any other name. Plugins fetch its certificate from `http://proxy:8080/.seamline/ca.pem`. **Only plugin containers should trust it.**

Without `intercept_tls`, `CONNECT` is refused unless a job sets `allow_tunnel`, and a tunnel is not inspected.

**Personas.** A plugin adds `X-Seamline-Persona: customer_basic` to a request. The proxy removes that header, attaches the persona's session, and strips any `Set-Cookie` from the response, along with any response header that echoes the session back. With `"broker": true` the proxy fetches the persona's session from the identity broker on first use, keeps it in memory and renews it before it expires. It attaches a session only if the token names an issuer in `allowed_issuers`; if no valid session is available the request is not sent at all. A persona can instead take a fixed value from the proxy's environment with `value_env`, for apps that have no login to drive. A credential the plugin supplies itself for a harness-managed header is dropped. A persona can be bound to specific hosts with `hosts`.

**A plugin's own credentials.** A plugin holds none, so the proxy drops `Authorization`, `Cookie`, `X-Api-Key` and `Api-Key` from every request a plugin sends, with or without a persona. If an app needs a plugin to send one of these itself, such as a cookie the app sets before sign-in, list the header under `pass_headers` in that app's ticket scope. The header a persona's session travels in is dropped whatever the scope says.

**Authentication coverage.** `GET http://proxy:8080/.seamline/stats`, sent with the job's proxy credentials, returns per-persona counts of authenticated and rejected responses. A scan whose personas show no authenticated responses never got past the login.

**Why a request was blocked.** A blocked request gets the status below and the reason in an `X-Seamline-Block-Reason` response header. The same reason is in the proxy's log.

| Check | Reason | Status |
| --- | --- | --- |
| The job's proxy credentials are missing or wrong | (none) | 407 |
| The host is outside the job's scope | `host_not_in_scope` | 403 |
| The address is link-local (which covers cloud metadata services), multicast or unspecified, or is loopback and the job does not allow loopback | `address_blocked` | 403 |
| A tunnel to a host the proxy may not intercept | `tunnel_not_allowed` | 403 |
| The method is not allowed | `method_not_allowed` | 403 |
| The path is on the deny list | `path_denied` | 403 |
| The persona is unknown, or not valid for this host | `persona_unknown`, `persona_not_valid_for_host` | 403 |
| The broker gave no session, or one from an issuer off the allowlist | `session_unavailable`, `session_issuer_not_allowed` | 502 |
| The job's request budget is spent | `budget_exhausted` | 429 |
| A model service call outside its listed paths, or with too large a body | `service_path_not_allowed`, `service_body_too_large` | 403, 413 |

Current limits:

- **Response bodies are not scrubbed.** If an app echoes a token in a response body, the plugin can read it. Keep token and login endpoints on the deny list.
- **Budgets are counted per proxy.** With several proxy replicas, a job must stay on one replica or its budget becomes approximate.

## Job tickets

The proxy keeps no list of jobs. For each job the orchestrator signs a ticket that states the job's hosts, methods, denied paths, budget, personas and expiry, and the plugin presents it as its proxy password. The proxy verifies the signature and enforces the ticket.

```json
"tickets": {
  "public_key_files": ["/etc/seamline/ticket.pub"],
  "max_ttl_seconds": 1800,
  "max_requests": 20000,
  "scopes": [
    { "app": "orders-api", "env": "staging", "hosts": ["orders.example.test:443"],
      "methods": ["GET", "HEAD", "OPTIONS", "POST"], "deny_paths": ["/logout"], "intercept_tls": true }
  ]
}
```

**Every job has a request limit.** `max_requests` is required on each fixed job, as it is in the `tickets` section; a configuration that leaves it out does not load.

**Private addresses are not blocked.** Targets in pre-production usually have private addresses, so the proxy connects to any address an in-scope name resolves to, apart from the ones in the table above. If an in-scope name is pointed at another internal service, the proxy will send the request there; over plain HTTP the persona's session goes with it. What prevents that is the network route you give the proxy: let it reach the targets' addresses and nothing else (on AWS, `target_cidr_blocks`).

**The proxy's scopes are a ceiling.** A ticket is refused if it names a host or method beyond the scope for its app and environment, or a budget or lifetime beyond the proxy-wide `max_requests` and `max_ttl_seconds`, and a production environment cannot be a scope. A stolen signing key therefore cannot aim a job at anything the proxy was not already configured to reach.

**The proxy cannot mint jobs.** It holds only the public key and has no interface for adding jobs.

**Tickets are not secrets from the plugin.** A ticket states scope and carries no credential. It cannot be revoked, so it expires shortly after the plugin's time limit.

**The signing key is the thing to protect.** `seamline keygen` writes it to a file; in a deployment it belongs in a key management service. Fixed `jobs` in the proxy configuration still work alongside tickets.
