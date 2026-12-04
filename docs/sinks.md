# Sinks: where results go

A run directory on the harness is not somewhere other systems can look. List sinks in the registry and every finished run is sent to each.

```json
"sinks": [
  { "kind": "s3", "bucket": "security-findings", "prefix": "seamline", "region": "eu-west-1" },
  { "kind": "webhook", "url": "https://hooks.example.test/seamline", "secret_env": "SEAMLINE_SINK_SECRET" },
  { "kind": "sqs", "queue_url": "https://sqs.eu-west-1.amazonaws.com/123456789012/seamline-runs", "region": "eu-west-1", "optional": true }
]
```

| Sink | Receives |
| --- | --- |
| `s3` | `run.json` (which holds the gate's decision), `findings.jsonl` and the OpenAPI document, plus `gate.json` once `seamline gate` has judged the run again, under `PREFIX/app=APP/env=ENV/date=YYYY-MM-DD/run=RUN_ID/`. That layout can be queried by app, environment and date. Evidence files are stored only with `"include_evidence": true`, because they hold requests and responses from the app |
| `webhook` | A JSON event: run ID, release, status, finding count, the gate's decision with its blocking flaws, and where the files were stored |
| `sqs` | The same event, as a message |

**Findings are stable data.** Each finding is an OCSF Vulnerability Finding with a fingerprint (`finding_info.uid`) that is the same every time the same flaw is found, and a correlation key shared by every plugin that finds it. A consumer can upsert on either and track one flaw across releases. Keep the app and environment in your key: a fingerprint includes the app and not the environment, and a correlation key includes neither.

**Webhook events are signed.** `X-Seamline-Signature` is `sha256=` followed by the hex HMAC-SHA256 of `TIMESTAMP.BODY`, using the shared secret, where `TIMESTAMP` is the `X-Seamline-Timestamp` header. Check the signature and reject old timestamps. A server error or a 429 is retried twice; any other refusal is not.

**A pass can be corrected.** If a required sink fails after another has taken the result, the run is sent again as an error ([gate](gate.md)). A receiver that releases on a pass should act on the latest event for a run.

**An unrecorded run is an error.** If a sink fails and is not marked `"optional": true`, the run's status and the gate's decision become `error`, whatever was found. A pass nobody can find later is not a pass.

`seamline gate` sends its new decision to the same sinks as a `seamline.gate.decided` event. The S3 and SQS sinks use the AWS CLI. CI tests them against a stand-in for it, and `TestS3AndSQSSinksAgainstAWS` runs them against a real bucket and queue, in CI on main and on this repository's own pull requests.
