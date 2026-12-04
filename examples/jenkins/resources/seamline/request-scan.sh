#!/bin/sh
# Asks a Seamline harness to scan a release, by release ID.
#
# For pipelines whose CI system gives jobs no identity of their own. The
# harness takes the commit and version from the release record, which it looks
# up itself by the release ID sent here. The app, environment and profile named
# here are checked against its registry; the token only shows which
# application is asking.
#
# It needs curl. With SEAMLINE_WAIT=1 it also needs jq.
#
#   SEAMLINE_URL            base URL of the harness service
#   SEAMLINE_APP            application name, as the harness registry knows it
#   SEAMLINE_ENV            pre-production environment the release went to
#   SEAMLINE_RELEASE_ID     the release's ID in the release record system
#   SEAMLINE_TOKEN          bearer token for the harness, or
#   SEAMLINE_TOKEN_COMMAND  a command that prints one (run for every call)
#   SEAMLINE_PROFILE        scan profile (optional)
#   SEAMLINE_WAIT           1 to wait for the decision (default 0: start the
#                           scan and return; the release gate reads the
#                           decision from the harness's own records)
#   SEAMLINE_TIMEOUT_MINUTES  how long to wait (default 30)
#
# Exit codes. Without waiting: 0 the scan started, 1 it did not.
# Waiting: 0 pass, 1 error, 3 fail, 4 review; with no gate or a gate in
# warn mode: 0 complete, 2 partial, 1 error. 64 means a bad argument.
set -eu

need() {
  eval "value=\${$1:-}"
  # shellcheck disable=SC2154 # set by eval
  [ -n "$value" ] || { echo "seamline: $1 is not set" >&2; exit 64; }
}
# Values go into JSON and a URL as they are, so they are held to characters
# that need no escaping in either.
plain() {
  eval "value=\${$1:-}"
  case "$value" in
    *[!A-Za-z0-9._:-]*) echo "seamline: $1 may hold only letters, digits and . _ : -" >&2; exit 64 ;;
  esac
}
for name in SEAMLINE_URL SEAMLINE_APP SEAMLINE_ENV SEAMLINE_RELEASE_ID; do need "$name"; done
for name in SEAMLINE_APP SEAMLINE_ENV SEAMLINE_RELEASE_ID SEAMLINE_PROFILE; do plain "$name"; done
url="${SEAMLINE_URL%/}"
wait_for_it="${SEAMLINE_WAIT:-0}"
if [ "$wait_for_it" = 1 ] && ! command -v jq > /dev/null; then
  echo "seamline: SEAMLINE_WAIT=1 needs jq" >&2
  exit 64
fi

token() {
  if [ -n "${SEAMLINE_TOKEN_COMMAND:-}" ]; then
    sh -c "$SEAMLINE_TOKEN_COMMAND"
  else
    printf '%s' "${SEAMLINE_TOKEN:-}"
  fi
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

printf '{"app":"%s","env":"%s","release_id":"%s","profile":"%s"}' \
  "$SEAMLINE_APP" "$SEAMLINE_ENV" "$SEAMLINE_RELEASE_ID" "${SEAMLINE_PROFILE:-}" > "$work/request.json"
# The token goes to curl in a file, not on its command line, where other
# processes on the build agent could read it.
printf 'header = "Authorization: Bearer %s"\n' "$(token)" > "$work/auth"
code="$(curl -sS --connect-timeout 10 --max-time 60 -o "$work/submit.json" -w '%{http_code}' -X POST "$url/v1/runs" \
  -K "$work/auth" -H 'Content-Type: application/json' --data-binary "@$work/request.json")" || code=000
if [ "$code" != 202 ]; then
  reason="$(sed -n 's/.*"error":"\([^"]*\)".*/\1/p' "$work/submit.json" 2> /dev/null || true)"
  echo "seamline: the harness did not start a scan (HTTP $code)${reason:+: $reason}" >&2
  exit 1
fi
run_id="$(sed -n 's/.*"run_id":"\([A-Za-z0-9-]*\)".*/\1/p' "$work/submit.json")"
echo "seamline: run $run_id started for release $SEAMLINE_RELEASE_ID"
[ "$wait_for_it" = 1 ] || exit 0

deadline=$(($(date +%s) + ${SEAMLINE_TIMEOUT_MINUTES:-30} * 60))
while :; do
  printf 'header = "Authorization: Bearer %s"\n' "$(token)" > "$work/auth"
  code="$(curl -sS --connect-timeout 10 --max-time 60 -o "$work/status.json" -w '%{http_code}' "$url/v1/runs/$run_id" -K "$work/auth")" || code=000
  if [ "$code" != 200 ]; then
    echo "seamline: could not read run $run_id (HTTP $code)" >&2
    exit 1
  fi
  [ "$(jq -r .state "$work/status.json")" = finished ] && break
  if [ "$(date +%s)" -ge "$deadline" ]; then
    # No answer is not a pass.
    echo "seamline: run $run_id did not finish in time" >&2
    exit 1
  fi
  sleep "${SEAMLINE_POLL_SECONDS:-10}"
done

status="$(jq -r .record.status "$work/status.json")"
decision="$(jq -r '.record.gate.decision // ""' "$work/status.json")"
mode="$(jq -r '.record.gate.mode // ""' "$work/status.json")"
echo "seamline: scan $status, gate ${decision:-none}, findings $(jq -r .record.findings "$work/status.json")"
if [ "$mode" = enforce ]; then
  case "$decision" in
    pass) exit 0 ;;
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
