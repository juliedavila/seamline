# Scope proxy

The scope proxy is the only route from a plugin to anything. This page covers its configuration and the signed tickets that tell it what each job may do. A plugin is one scanner running in its own container, a job is one plugin's run against one app and environment, and a persona is a test identity whose session the proxy attaches to a request. The [README](../README.md#words-used-here) defines the other terms.

A job reaches the proxy in one of two ways. In a deployment, the orchestrator signs a ticket for each job and the proxy holds no list ([job tickets](#job-tickets)). For local use, a job can be written into the configuration as a fixed job, shown first below. Both can be used at once.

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

| Field | What it is |
| --- | --- |
| `listen` | The address the proxy listens on |
| `upstream_ca_file` | Extra certificate authorities to trust when connecting to targets: a PEM file, or `env:NAME` |
| `broker.url` | The identity broker |
| `broker.token_env`, `broker.token_file`, `broker.aws`, `broker.tls` | How the proxy proves to the broker which workload it is: a shared token, an OIDC workload token in a file, its AWS role, or a client certificate. Set one of the first three, or a certificate alone or with one of them ([the four ways](broker.md)) |
| `allowed_issuers` | The non-production issuers a brokered session may come from |
| `jobs` | Fixed jobs. Optional when `tickets` is set |
| `tickets.public_key_files` | The keys that verify tickets. More than one allows a key to be rotated |
| `tickets.max_ttl_seconds` | The longest a ticket may live. 3600 unless set |
| `tickets.max_requests` | The most requests any ticket may ask for |
| `tickets.scopes` | For each app and environment, the most a ticket may ask for |

**Every job has a request limit.** `max_requests` is required on each fixed job, as it is in the `tickets` section; a configuration that leaves it out does not load.

**Job credentials.** A plugin uses the proxy with its job ID as the username and its job token as the password: `http://<job_id>:<token>@proxy:8080`. The configuration stores only the token's hash.

**HTTPS.** With `intercept_tls`, the proxy terminates TLS so method, path, budget and persona rules apply to HTTPS exactly as they do to HTTP. It still verifies the target's own certificate (add a private CA with `upstream_ca_file`, a file path or `env:NAME` to read the PEM from an environment variable). The interception CA is created in memory at startup, so its key is never on disk, and it is name-constrained to the hosts in scope: it cannot issue a certificate a client would accept for any other name. Plugins fetch its certificate from `http://proxy:8080/.seamline/ca.pem`. Install it only in plugin containers: anything else that trusted it would accept the proxy's certificates for the in-scope hosts.

Without `intercept_tls`, `CONNECT` is refused unless a job sets `allow_tunnel`, and a tunnel is not inspected, so method, path and persona rules do not apply inside it. The host and address checks still apply, and the whole tunnel counts as one request against the budget.

**Personas.** A plugin adds `X-Seamline-Persona: customer_basic` to a request. The proxy removes that header, attaches the persona's session, and strips any `Set-Cookie` from the response, along with any response header that echoes the session back. A credential the plugin supplies itself for the header a persona's session travels in is dropped.

A persona's session comes from one of two places, and can be tied to hosts:

| Persona field | What it does |
| --- | --- |
| `"broker": true` | The proxy fetches the session from the identity broker on first use, keeps it in memory and renews it before it expires. It attaches the session only if the session's token was issued by an issuer in `allowed_issuers`; if no valid session is available the request is not sent at all |
| `value_env` | The session is a fixed value from the proxy's environment, for apps that have no login to drive |
| `hosts` | The persona may be used only for these hosts |

**A plugin's own credentials.** A plugin is not meant to hold any, so the proxy drops `Authorization`, `Cookie`, `X-Api-Key` and `Api-Key` from every request a plugin sends, with or without a persona. If an app needs a plugin to send one of these itself, such as a cookie the app sets before sign-in, list the header under `pass_headers` in that app's ticket scope. The header a persona's session travels in is dropped whatever the scope says.

**Authentication coverage.** `GET http://proxy:8080/.seamline/stats`, sent with the job's proxy credentials, returns per-persona counts of authenticated and rejected responses. A scan whose personas show no authenticated responses never got past the login.

**Why a request was blocked.** A blocked request gets the status below and the reason in an `X-Seamline-Block-Reason` response header. The same reason is in the proxy's log. The proxy checks the job's credentials first, then whether a tunnel is allowed, the host, the method, the path, the persona, the session and the budget, in that order. The address is checked last, when the proxy connects.

The last row is for the AI agent plugin: the proxy also carries its calls to a model service, limited to the paths the service lists, a body size and a separate request budget.

| What was wrong | Reason | Status |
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
| A service call made without TLS, to a service that does not set `plain_http` | `service_needs_tls` | 403 |

## Job tickets

With tickets, the proxy keeps no list of jobs. For each job the orchestrator signs a ticket that states the job's hosts, methods, denied paths, budget, personas and expiry, and the plugin presents it as its proxy password, with the job ID as the username. The proxy verifies the signature and enforces the ticket.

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

**The proxy's scopes are a ceiling.** A ticket is refused if it names a host or method beyond the scope for its app and environment, or a budget or lifetime beyond the proxy-wide `max_requests` and `max_ttl_seconds`, and a production environment cannot be a scope. A stolen signing key therefore cannot aim a job at anything the proxy was not already configured to reach.

**The proxy cannot mint jobs.** It holds only the public key and has no interface for adding jobs.

**The plugin can read its ticket.** A ticket states the job's scope and holds no session or key, so the plugin learns nothing from it that it may not use. Anyone else who obtains the ticket and its job ID, and can reach the proxy, can send requests within that scope until it expires, out of the same budget.

**The signing key is the thing to protect.** Whoever holds it can sign a ticket for any scope the proxy allows. `seamline keygen` writes it to a file; keep that file readable only by the account that runs the harness. On AWS it is held in Secrets Manager; at levels 2 and 3 of the [deployment guide](deploying.md) it stays a file.

## Limits

- **Response bodies are not scrubbed.** If an app echoes a token in a response body, the plugin can read it. Keep token and login endpoints on the deny list.
- **Budgets are counted per proxy.** Run one proxy. Several replicas are not supported: each would count a job's requests separately, so a job could exceed its budget.
- **A ticket cannot be revoked.** It expires shortly after the plugin's time limit.
- **Private addresses are not blocked.** Targets in pre-production usually have private addresses, so the proxy connects to any address an in-scope name resolves to, apart from link-local, multicast and unspecified addresses, and loopback unless the job allows it, which are always blocked. If an in-scope name is pointed at another internal service, the proxy will send the request there; over plain HTTP the persona's session goes with it. What prevents that is the network route you give the proxy: let it reach the targets' addresses and nothing else (on AWS, `target_cidr_blocks`).
