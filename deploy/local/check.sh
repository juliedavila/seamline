#!/bin/sh
# End-to-end checks for the local stack. CI runs exactly this script, so a
# pass here is a pass there (CI adds only the GitHub pipeline path, which
# needs a GitHub workload token).
#
#   deploy/local/check.sh              every stage, then stop the stack
#   deploy/local/check.sh up plugins   only the stages named, in that order
#
# Stages: up negative smoke plugins run tls agent fixed down
# Needs: docker with compose, go, jq, python3, openssl. Run from anywhere.
#
# Each check prints one line. "guard" lines protect a security property of
# the harness: if one fails, treat it as a security regression. "check"
# lines confirm that the stack works.
#
# SEAMLINE_CHECK_WORK  directory for the binary, runs and state (default: a
#                      new temporary directory)
# SEAMLINE_CHECK_COMMIT  commit to record on the runs (default: HEAD)
set -eu

cd "$(dirname "$0")/../.."
export COMPOSE_FILE=deploy/local/compose.yaml
WORK="${SEAMLINE_CHECK_WORK:-$(mktemp -d)}"
COMMIT="${SEAMLINE_CHECK_COMMIT:-$(git rev-parse HEAD)}"
SEAMLINE="$WORK/seamline"
mkdir -p "$WORK"

say() { printf '%-6s %s\n' "$1" "$2"; }
# guard DESCRIPTION COMMAND...  and  check DESCRIPTION COMMAND...
guard() { run_check guard "$@"; }
check() { run_check check "$@"; }
run_check() {
  kind="$1" what="$2"
  shift 2
  if "$@" > /dev/null; then say "$kind" "ok    $what"; else say "$kind" "FAIL  $what"; exit 1; fi
}
# has FILE JQ-FILTER [JQ-ARGS...]: the filter is true for the file.
has() { f="$1"; shift; jq -e "$@" "$f"; }
# capture NAME COMMAND...: run the command, show what it printed, and keep
# its last JSON line as $WORK/NAME.json. A command that exits unsuccessfully
# fails the stage: a pipe into tee would report tee's exit status instead.
capture() {
  name="$1"
  shift
  if "$@" > "$WORK/$name.out"; then
    cat "$WORK/$name.out"
  else
    cat "$WORK/$name.out"
    say check "FAIL  $name exited unsuccessfully"
    exit 1
  fi
  grep '^{' "$WORK/$name.out" | tail -n 1 > "$WORK/$name.json" || true
}

stage_up() {
  [ -f deploy/local/keys/ticket.key ] || go run ./cmd/seamline keygen -out deploy/local/keys
  deploy/local/make-certs.sh
  docker compose up --build -d
}

stage_negative() {
  capture negative docker compose run --rm negative-test
  guard "a production stand-in refuses test sessions" has "$WORK/negative.json" '.passed == true'
  guard "both test identities signed in for real and both were refused" has "$WORK/negative.json" '[.negative_tests[] | select(.refused == true)] | length == 2'
}

stage_smoke() {
  # The smoke container stands in for a plugin; its own lines are all guards.
  docker compose run --rm smoke
}

stage_plugins() {
  capture persona-swap docker compose run --rm persona-swap
  check "persona-swap finds both seeded authorization flaws, holding no credentials" has "$WORK/persona-swap.json" '.findings == 2'
  check "persona-swap finished within its budget" has "$WORK/persona-swap.json" '.partial == false'

  capture schemathesis docker compose run --rm schemathesis
  check "the real fuzzer finds the seeded server error" has "$WORK/schemathesis.json" '.findings == 1'
  check "every Schemathesis finding was confirmed by replay" has "$WORK/schemathesis.json" '.findings_unconfirmed == 0'
  check "Schemathesis finished within its budget" has "$WORK/schemathesis.json" '.partial == false'

  capture nuclei docker compose run --rm nuclei
  check "the real scanner finds the seeded exposed endpoint" has "$WORK/nuclei.json" '.findings == 1'
  check "every Nuclei finding was confirmed by replay" has "$WORK/nuclei.json" '.findings_unconfirmed == 0'
  check "Nuclei finished within its budget" has "$WORK/nuclei.json" '.partial == false'
}

build_harness() {
  docker compose --profile plugins build
  go build -o "$SEAMLINE" ./cmd/seamline
}

# scan OUTPUT-FILE REGISTRY [EXTRA-ARGS...]: one release scan; sets $code.
scan() {
  out="$1" registry="$2"
  shift 2
  code=0
  "$SEAMLINE" run -registry "$registry" -key deploy/local/keys/ticket.key \
    -app orders-api -version 0.1.0 -commit "$COMMIT" -env "${SCAN_ENV:-local}" \
    -openapi internal/demoapi/openapi.json \
    -out "$WORK/runs" -state "$WORK/state" "$@" > "$out" || code=$?
  cat "$out"
}

stage_run() {
  [ -x "$SEAMLINE" ] || build_harness
  # The run is also sent to a webhook, standing in for a findings store.
  hook="$WORK/hook"
  mkdir -p "$hook"
  python3 deploy/local/test/webhook-receiver.py "$hook" 18200 &
  receiver=$!
  trap 'kill "$receiver" 2>/dev/null || true' EXIT
  export SEAMLINE_SINK_SECRET="local-webhook-signing-secret"
  jq '.sinks = [{kind: "webhook", url: "http://127.0.0.1:18200/seamline", secret_env: "SEAMLINE_SINK_SECRET"}]' \
    deploy/local/registry.json > "$WORK/registry-sinks.json"

  # Fresh jobs and signed tickets; no job is configured in the proxy.
  run="$WORK/run.json"
  scan "$run" "$WORK/registry-sinks.json"
  guard "the sign-in check ran and passed before any attack plugin" has "$run" '.canary.status == "complete"'
  check "all three plugins completed and found all four seeded flaws" has "$run" \
    '.status == "complete" and (.plugins | length) == 3 and .findings == 4'
  check "the findings file holds the four findings" test "$(wc -l < "$(jq -r .findings_file "$run")" | tr -d ' ')" = 4
  guard "the gate fails the release on the confirmed high-severity flaws" has "$run" \
    '.gate.decision == "fail" and .gate.blocks_release and (.gate.blocking | length) >= 2'
  guard "the declared intent meets the floor rules and was accepted" has "$run" \
    '(.gate.intent.floor_violations | length) == 0 and .gate.intent.accepted'
  guard "a blocked release exits 3" test "$code" = 3

  guard "the run was recorded at the sink" has "$run" '.deliveries | length == 1 and .[0].ok'
  # shellcheck disable=SC2016 # $id is a jq variable
  check "the sink received the finished-run event for this run" has "$hook/body.json" \
    --arg id "$(jq -r .run_id "$run")" \
    '.type == "seamline.run.finished" and .run_id == $id and .gate.decision == "fail" and .findings == 4'
  want="sha256=$({ printf '%s.' "$(cat "$hook/timestamp")"; cat "$hook/body.json"; } |
    openssl dgst -sha256 -hmac "$SEAMLINE_SINK_SECRET" -r | cut -d' ' -f1)"
  guard "the event carries a signature a receiver can verify" test "$want" = "$(cat "$hook/signature")"

  code=0
  "$SEAMLINE" gate -registry deploy/local/registry.json \
    -run "$WORK/runs/$(jq -r .run_id "$run")" -state "$WORK/state" > "$WORK/gate.json" || code=$?
  guard "judging the same run again gives the same answer" has "$WORK/gate.json" \
    '.decision == "fail" and .intent.baseline == "previous" and (.intent.widened | length) == 0'
  guard "and exits 3 again" test "$code" = 3
  kill "$receiver" 2>/dev/null || true
  trap - EXIT
}

# The same release over HTTPS. The proxy terminates TLS, so every rule still
# applies, and each plugin has to trust the proxy's certificate to get through.
stage_tls() {
  [ -x "$SEAMLINE" ] || build_harness
  run="$WORK/run-tls.json"
  # The three plugins also run at the same time here, each in its own container.
  SCAN_ENV=local-tls scan "$run" deploy/local/registry.json -profile release-together
  guard "over intercepted TLS, all three personas still sign in" has "$run" \
    '.release.env == "local-tls" and .canary.status == "complete"'
  check "over intercepted TLS, all three plugins find the same four flaws" has "$run" \
    '.status == "complete" and (.plugins | length) == 3 and .findings == 4'
  check "the fuzzer got through the proxy's certificate and was answered as its persona" has "$run" \
    '[.plugins[] | select(.plugin == "schemathesis") | .summary | .requests > 0 and .authenticated_responses > 0] == [true]'
  guard "the gate reaches the same verdict as over plain HTTP" has "$run" \
    '.gate.decision == "fail" and .gate.blocks_release'
  check "the plugins ran together and are recorded in the order the profile lists" has "$run" \
    '.release.profile == "release-together" and [.plugins[].plugin] == ["persona-swap", "schemathesis", "nuclei"]'
}

stage_agent() {
  [ -x "$SEAMLINE" ] || build_harness
  run="$WORK/agent.json"
  scan "$run" deploy/local/registry.json -profile release-deep
  check "the agent ran to the end, in a container, holding no model key" has "$run" \
    '.status == "complete" and .plugins[0].plugin == "agent" and .plugins[0].summary.stopped == "done"'
  guard "one claim confirmed by replay, one recorded as opinion, one thrown out" has "$run" \
    '.plugins[0].findings == 2 and .plugins[0].summary.unconfirmed == 1 and .plugins[0].summary.rejected_findings == 1'
  guard "the proxy redacts model traffic and found nothing the plugin had missed" has "$run" \
    '.plugins[0].summary.proxy_redactions == 0'
  guard "only the confirmed flaw blocks; the opinion is a warning" has "$run" \
    '.gate.decision == "fail" and (.gate.blocking | length) == 1 and (.gate.warnings | length) == 1'
  guard "a blocked release exits 3" test "$code" = 3
  # shellcheck disable=SC2016 # expanded inside the container
  guard "a plugin has no direct route to the model, and a job without the service is refused" \
    docker compose run --rm --entrypoint sh smoke -c \
    'test "$(curl -s -o /dev/null -w "%{http_code}" --noproxy "*" --max-time 5 http://scripted-model:9100/v1/messages -d "{}")" = 000 &&
     test "$(curl -s -o /dev/null -w "%{http_code}" -x "$PROXY" --max-time 5 http://scripted-model:9100/v1/messages -d "{}")" = 403'
}

# The same release with the four seeded flaws closed. The demo app is
# started again in its fixed mode, scanned, and put back.
stage_fixed() {
  [ -x "$SEAMLINE" ] || build_harness
  # Exported for the whole stage: any compose command that starts the app
  # as a dependency would otherwise put the vulnerable one back.
  export SEAMLINE_DEMO_FIXED=1
  docker compose up -d --no-deps demo-api
  trap 'SEAMLINE_DEMO_FIXED="" docker compose up -d --no-deps demo-api' EXIT
  # shellcheck disable=SC2016 # expanded inside the container
  check "the fixed app is up and no longer serves the debug endpoint" \
    docker compose run --rm --entrypoint sh smoke -c \
    'i=0; until [ "$(curl -s -o /dev/null -w "%{http_code}" -x "$PROXY" --max-time 5 http://demo-api:9000/debug/config)" = 404 ]; do
       i=$((i + 1)); [ "$i" -lt 30 ] || exit 1; sleep 1; done'
  run="$WORK/run-fixed.json"
  scan "$run" deploy/local/registry.json
  guard "every persona still signs in, before and after the plugins" has "$run" \
    '.canary.status == "complete" and .canary_after.status == "complete"'
  check "all three plugins completed, tested something and found nothing" has "$run" \
    '.status == "complete" and (.plugins | length) == 3 and .findings == 0 and (.gate.untested_plugins | length) == 0'
  guard "the gate passes the fixed release" has "$run" \
    '.gate.decision == "pass" and (.gate.blocks_release | not) and (.gate.blocking | length) == 0'
  guard "a passed release exits 0" test "$code" = 0
  unset SEAMLINE_DEMO_FIXED
  docker compose up -d --no-deps demo-api
  trap - EXIT
}

stage_down() {
  docker compose down -v
}

[ $# -gt 0 ] || set -- up negative smoke plugins run tls agent fixed down
for stage in "$@"; do
  case "$stage" in
    up | negative | smoke | plugins | run | tls | agent | fixed | down) ;;
    *) echo "unknown stage: $stage (stages: up negative smoke plugins run tls agent fixed down)" >&2; exit 64 ;;
  esac
  printf '\n== %s\n' "$stage"
  "stage_$stage"
done
