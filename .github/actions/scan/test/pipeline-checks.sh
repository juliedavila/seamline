#!/bin/sh
# Checks on the pipeline path, run by CI after the scan Action has submitted
# a release to a harness service bound to this repository and ref. It needs
# a GitHub workload token, so unlike deploy/local/check.sh it only runs in
# GitHub Actions.
#
# From the workflow: OUTCOME, DECISION, STATUS, RUN_ID (the Action's results)
# and REPO_ID. From the runner: GITHUB_SHA, RUNNER_TEMP and the ID-token
# request variables.
set -eu
HARNESS="${HARNESS_URL:-http://127.0.0.1:8070}"

guard() {
  what="$1"
  shift
  if "$@" > /dev/null; then echo "guard  ok    $what"; else echo "guard  FAIL  $what"; exit 1; fi
}
token() {
  curl -sS --fail -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
    "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$1" | jq -r .value
}
# post TOKEN BODY: the HTTP status the harness answers with.
post() { curl -s -o /dev/null -w '%{http_code}' -X POST "$HARNESS/v1/runs" -H "Authorization: Bearer $1" -d "$2"; }
release() { printf '{"app":"%s","version":"1","commit":"%s","env":"local"}' "$1" "$2"; }

guard "the gate blocked the job" test "$OUTCOME" = failure -a "$DECISION" = fail -a "$STATUS" = complete
# shellcheck disable=SC2016 # $id and $sha are jq variables
guard "the run is tied to this repository and commit" jq -e --arg id "$REPO_ID" --arg sha "$GITHUB_SHA" \
  '.release.requested_by.repository_id == $id and .release.commit == $sha and .findings == 4' \
  "$RUNNER_TEMP/service-runs/$RUN_ID/run.json"

mine="$(release orders-api "$GITHUB_SHA")"
guard "an app bound to another repository is refused" \
  test "$(post "$(token seamline-ci)" "$(release someone-elses-api "$GITHUB_SHA")")" = 403
guard "a token minted for a different service is refused" \
  test "$(post "$(token some-other-service)" "$mine")" = 401
guard "a commit this job is not running at is refused" \
  test "$(post "$(token seamline-ci)" "$(release orders-api 0000000000000000000000000000000000000000)")" = 403
guard "a request with no token is refused" test "$(post "" "$mine")" = 401
