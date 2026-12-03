#!/usr/bin/env bash
# Requests a Seamline scan with this job's GitHub workload token, waits for
# it, writes a job summary and exits with the gate's verdict:
#   0 pass   1 error   3 fail   4 review
# Without a gate, or with the gate in warn mode: 0 complete, 2 partial, 1 error.
set -euo pipefail

if [ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] || [ -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]; then
  echo "::error::No workload token is available. Give the job 'permissions: id-token: write'."
  exit 1
fi
url="${SEAMLINE_URL%/}"

# A fresh token for every call: tokens are short-lived and the harness
# accepts each one for a single scan request.
token() {
  local aud
  aud="$(jq -rn --arg a "$SEAMLINE_AUDIENCE" '$a | @uri')"
  curl -sS --connect-timeout 10 --max-time 60 --fail --retry 3 -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
    "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$aud" | jq -r .value
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

openapi_args=(--arg openapi "")
if [ -n "$SEAMLINE_OPENAPI" ]; then
  if [ ! -f "$SEAMLINE_OPENAPI" ]; then
    echo "::error::OpenAPI document $SEAMLINE_OPENAPI was not found in this checkout."
    exit 1
  fi
  openapi_args=(--rawfile openapi "$SEAMLINE_OPENAPI")
fi
jq -n --arg app "$SEAMLINE_APP" --arg version "$SEAMLINE_VERSION" --arg commit "$GITHUB_SHA" \
  --arg env "$SEAMLINE_ENV" --arg profile "$SEAMLINE_PROFILE" "${openapi_args[@]}" \
  '{app: $app, version: $version, commit: $commit, env: $env, profile: $profile, openapi: $openapi}' > "$work/request.json"

code="$(curl -sS --connect-timeout 10 --max-time 60 -o "$work/submit.json" -w '%{http_code}' -X POST "$url/v1/runs" \
  -H "Authorization: Bearer $(token)" -H 'Content-Type: application/json' --data-binary "@$work/request.json")"
if [ "$code" != "202" ]; then
  echo "::error::The harness refused the scan request (HTTP $code): $(jq -r '.error // "no reason given"' "$work/submit.json" 2>/dev/null)"
  exit 1
fi
run_id="$(jq -r .run_id "$work/submit.json")"
echo "run-id=$run_id" >> "$GITHUB_OUTPUT"
echo "Seamline run $run_id started"

deadline=$(( $(date +%s) + SEAMLINE_TIMEOUT_MINUTES * 60 ))
while :; do
  code="$(curl -sS --connect-timeout 10 --max-time 60 -o "$work/status.json" -w '%{http_code}' "$url/v1/runs/$run_id" -H "Authorization: Bearer $(token)")"
  if [ "$code" != "200" ]; then
    echo "::error::Could not read run $run_id (HTTP $code)."
    exit 1
  fi
  [ "$(jq -r .state "$work/status.json")" = "finished" ] && break
  if [ "$(date +%s)" -ge "$deadline" ]; then
    # No answer is not a pass.
    echo "::error::Run $run_id did not finish within $SEAMLINE_TIMEOUT_MINUTES minutes."
    exit 1
  fi
  sleep 10
done

jq .record "$work/status.json" > "$work/record.json"
status="$(jq -r .status "$work/record.json")"
decision="$(jq -r '.gate.decision // ""' "$work/record.json")"
mode="$(jq -r '.gate.mode // ""' "$work/record.json")"
echo "status=$status" >> "$GITHUB_OUTPUT"
echo "decision=$decision" >> "$GITHUB_OUTPUT"

{
  echo "## Seamline release scan"
  echo
  echo "| | |"
  echo "| --- | --- |"
  echo "| Run | \`$run_id\` |"
  echo "| Scan | $status |"
  echo "| Findings | $(jq -r .findings "$work/record.json") |"
  if [ -n "$decision" ]; then
    echo "| Gate | **$decision** ($mode) |"
    echo
    jq -r '.gate.reasons[]? | "- " + .' "$work/record.json"
    if [ "$(jq '.gate.blocking | length' "$work/record.json")" != "0" ]; then
      echo
      echo "### Blocking"
      echo
      # Finding text comes from the app under test: it is shown as code,
      # never rendered.
      jq -r '.gate.blocking[] | "- `" + (.correlation_key | gsub("`"; "")) + "` severity " + (.severity | tostring)' "$work/record.json"
    fi
    if [ "$(jq '.gate.intent.widened | length' "$work/record.json")" != "0" ]; then
      echo
      echo "### Widened access"
      echo
      jq -r '.gate.intent.widened[] | "- `" + .kind + "` " + ((.operation // "") | gsub("`"; "")) + " " + ((.personas // []) | join(", "))' "$work/record.json"
    fi
  else
    jq -r 'select(.problem != null and .problem != "") | "\nProblem: `" + (.problem | gsub("`"; "")) + "`"' "$work/record.json"
  fi
} >> "$GITHUB_STEP_SUMMARY"

echo "Scan: $status. Gate: ${decision:-none}."
if [ "$mode" = "enforce" ]; then
  case "$decision" in
    pass)
      # A pass counts only for a scan that completed.
      [ "$status" = "complete" ] && exit 0
      echo "::error::The gate says pass but the scan is $status."
      exit 1 ;;
    fail) exit 3 ;;
    review) exit 4 ;;
    *) exit 1 ;;
  esac
fi
case "$status" in
  complete) exit 0 ;;
  partial) exit 2 ;;
  *) exit 1 ;;
esac
