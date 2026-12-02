#!/bin/sh
# End-to-end checks for the local stack. CI runs exactly this script, so a
# pass here is a pass there (CI adds only the GitHub pipeline path, which
# needs a GitHub workload token).
#
#   deploy/local/check.sh              every stage, then stop the stack
#   deploy/local/check.sh up plugins   only the stages named, in that order
#
# Stages: up negative smoke plugins run agent down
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
# says FILE TEXT: the file contains the text.
says() { grep -q -- "$2" "$1"; }
count_is() { test "$(grep -o -- "$2" "$1" | wc -l | tr -d ' ')" = "$3"; }

stage_up() {
  [ -f deploy/local/keys/ticket.key ] || go run ./cmd/seamline keygen -out deploy/local/keys
  docker compose up --build -d
}

stage_negative() {
  docker compose run --rm negative-test | tee "$WORK/negative.json"
  guard "a production stand-in refuses test sessions" says "$WORK/negative.json" '"passed":true'
  guard "both test identities signed in for real and both were refused" count_is "$WORK/negative.json" '"refused":true' 2
}

stage_smoke() {
  # The smoke container stands in for a plugin; its own lines are all guards.
  docker compose run --rm smoke
}

stage_plugins() {
  docker compose run --rm persona-swap | tee "$WORK/persona-swap.json"
  check "persona-swap finds both seeded authorization flaws, holding no credentials" says "$WORK/persona-swap.json" '"findings":2'
  check "persona-swap finished within its budget" says "$WORK/persona-swap.json" '"partial":false'

  docker compose run --rm schemathesis | tee "$WORK/schemathesis.json"
  check "the real fuzzer finds the seeded server error" says "$WORK/schemathesis.json" '"findings":1'
  check "every Schemathesis finding was confirmed by replay" says "$WORK/schemathesis.json" '"findings_unconfirmed":0'
  check "Schemathesis finished within its budget" says "$WORK/schemathesis.json" '"partial":false'

  docker compose run --rm nuclei | tee "$WORK/nuclei.json"
  check "the real scanner finds the seeded exposed endpoint" says "$WORK/nuclei.json" '"findings":1'
  check "every Nuclei finding was confirmed by replay" says "$WORK/nuclei.json" '"findings_unconfirmed":0'
  check "Nuclei finished within its budget" says "$WORK/nuclei.json" '"partial":false'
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
    -app orders-api -version 0.1.0 -commit "$COMMIT" -env local \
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

stage_down() {
  docker compose down -v
}

[ $# -gt 0 ] || set -- up negative smoke plugins run agent down
for stage in "$@"; do
  case "$stage" in
    up | negative | smoke | plugins | run | agent | down) ;;
    *) echo "unknown stage: $stage (stages: up negative smoke plugins run agent down)" >&2; exit 64 ;;
  esac
  printf '\n== %s\n' "$stage"
  "stage_$stage"
done
