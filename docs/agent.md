# Agent plugin

The agent plugin lets an AI model probe the app. The model is boxed in by the plugin and the proxy, not by its own good behaviour.

> **What the tests prove.** CI runs the agent against a scripted stand-in model. That proves the containment, the replay rule and the reporting. A separate workflow (`.github/workflows/agent-real-model.yml`) runs it with a real model against the demo API. Neither says how well a model finds flaws in a real app.

| Control | How |
| --- | --- |
| Two tools | `http_request` (a path on the target, never a URL) and `report_finding`. A call to any other tool gets an error |
| No credentials | The proxy attaches persona sessions and the model API key. The plugin has neither |
| Scope | Every request goes through the scope proxy: hosts, methods, denied paths and budget as for any plugin. The plugin is read-only by default |
| Data to the model | Response bodies are redacted (tokens, keys, passwords, emails, card and social security numbers, private keys) and capped at 4,000 bytes before the model sees them, and are passed as labelled data. The response's content type is redacted and capped the same way. The proxy then redacts every request to the model again, whatever the plugin did, and counts what it had to remove |
| Findings | The plugin checks each claim itself. `unauthorized_access`, `unauthenticated_access` and `server_error` are confirmed only if a replay reproduces them against the declared intent. `cross_user_read` is confirmed only if the app's own listings show the object belongs to one persona and another persona gets it back unchanged. A claim that fails its check is discarded; anything else is recorded as unconfirmed, which the gate treats as a warning |
| Limits | Tool calls, tokens, target requests, model calls and time |
| No silencing | There is no tool to close, suppress or downgrade a finding |

A run that finds nothing is not evidence of coverage, and the summary says so.

**The model is a proxy service.** A service is a narrow exception to "plugins reach only their target": one host, listed methods and path prefixes, its own budget, and a credential the proxy attaches.

```json
"services": {
  "model": {
    "host": "api.anthropic.com:443",
    "header": "x-api-key",
    "value_env": "SEAMLINE_MODEL_KEY",
    "path_prefixes": ["/v1/messages"]
  }
}
```

**TLS to the service.** The proxy refuses a call to a service that is made without TLS (`service_needs_tls`), because it attaches the service's credential and that would otherwise cross the network in the clear. A stand-in model on a local network, as in the local deployment, sets `"plain_http": true` on the service.

**Redaction at the boundary.** The model service is where data leaves the harness, so the proxy redacts the body of every request to it. It walks the JSON instead of matching on its text, because the data that matters is nested: an app response inside a tool result inside a model request, each escaped inside the one above. A request with nothing to remove passes through byte for byte. The count of what the proxy removed is in the job's proxy statistics and in the agent's summary as `proxy_redactions`; it should be zero, and anything else means the plugin's own redaction missed something. Set `"no_redaction": true` on a service only if its requests must not be altered.

For a gateway that speaks the chat-completions shape, use `"header": "Authorization"`, `"prefix": "Bearer "` and `"path_prefixes": ["/v1/chat/completions"]`.

Three things must all agree before an agent runs against an app: the proxy's ticket scope for the app lists the service, the registry's app entry has `"allow_services": ["model"]`, and a profile includes the plugin. Allowing the service for an app is the decision that a model provider may see that app's redacted responses.

```json
"agent": {
  "image": "seamline-plugin-agent:0.1.0",
  "read_only": true,
  "services": ["model"],
  "service_requests": 60,
  "env": {
    "SEAMLINE_MODEL_API": "anthropic",
    "SEAMLINE_MODEL_URL": "https://api.anthropic.com",
    "SEAMLINE_MODEL": "<model name>"
  }
}
```

`SEAMLINE_MODEL_API` is `anthropic` (the Messages API) or `openai` (the chat-completions shape).

Current limits: redaction is a filter of known shapes, not a guarantee, so use pre-production data; and a cross-user read can be confirmed only where the API has a listing that shows who an object belongs to.
