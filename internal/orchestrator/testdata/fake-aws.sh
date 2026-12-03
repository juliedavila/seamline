#!/usr/bin/env bash
# A stand-in for the AWS CLI, for tests. It keeps "S3" in a directory and
# "runs" an ECS task by doing, in order, what the task's three containers
# would do: fetch, plugin, collect. Only AWS is faked; the helper and the
# presigned URLs are real.
set -euo pipefail
state="$FAKE_AWS_STATE"
mkdir -p "$state"
echo "$*" >> "$state/calls.log"

case "$1 $2" in
"configure export-credentials")
  echo '{"Version":1,"AccessKeyId":"AKIDFAKE","SecretAccessKey":"fakesecret","SessionToken":"faketoken"}'
  ;;
"s3 cp")
  path() { case "$1" in s3://*) echo "$state/s3/${1#s3://}" ;; *) echo "$1" ;; esac; }
  src="$(path "$3")"; dst="$(path "$4")"
  mkdir -p "$(dirname "$dst")"
  cp "$src" "$dst"
  ;;
"ecs run-task")
  overrides=""; taskdef=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --overrides) overrides="${2#file://}"; shift ;;
      --task-definition) taskdef="$2"; shift ;;
    esac
    shift
  done
  cp "$overrides" "$state/overrides.json"
  if [ "$taskdef" = "no-such-task-definition" ]; then
    echo '{"tasks":[],"failures":[{"reason":"MISSING","detail":"task definition"}]}'
    exit 0
  fi
  if [ "${FAKE_AWS_HANG:-}" != "1" ]; then
    task="$state/task"; mkdir -p "$task"
    # The containers see the shared volume at /seamline; here it is $task.
    envfor() { jq -r --arg n "$1" '.containerOverrides[] | select(.name==$n) | .environment[] | "\(.name)=\(.value)"' "$state/overrides.json" | sed "s#=/seamline#=$task#"; }
    rc=0
    # shellcheck disable=SC2046
    env -i PATH="$PATH" SEAMLINE_IO_ALLOW_HTTP=1 $(envfor fetch) "$FAKE_IO" fetch 2>> "$state/task.log" || rc=$?
    echo "$rc" > "$state/exit.fetch"
    if [ "$rc" = 0 ]; then
      rc=0
      # shellcheck disable=SC2046
      env -i PATH="$PATH" $(envfor plugin) "$task/bin/seamline-io" run -- "$FAKE_PLUGIN" 2>> "$state/task.log" || rc=$?
      echo "$rc" > "$state/exit.plugin"
      rc=0
      # shellcheck disable=SC2046
      env -i PATH="$PATH" SEAMLINE_IO_ALLOW_HTTP=1 $(envfor collect) "$FAKE_IO" collect 2>> "$state/task.log" || rc=$?
      echo "$rc" > "$state/exit.collect"
    fi
  fi
  echo '{"tasks":[{"taskArn":"arn:aws:ecs:eu-west-1:000000000000:task/seamline/0123456789abcdef"}],"failures":[]}'
  ;;
"ecs describe-tasks")
  # FAKE_AWS_DESCRIBE_FAIL=N fails the first N polls; "always" fails them all.
  if [ -n "${FAKE_AWS_DESCRIBE_FAIL:-}" ]; then
    n="$(cat "$state/describe.count" 2> /dev/null || echo 0)"
    echo "$((n + 1))" > "$state/describe.count"
    if [ "$FAKE_AWS_DESCRIBE_FAIL" = "always" ] || [ "$n" -lt "$FAKE_AWS_DESCRIBE_FAIL" ]; then
      echo "ThrottlingException: Rate exceeded" >&2
      exit 254
    fi
  fi
  if [ "${FAKE_AWS_HANG:-}" = "1" ]; then
    echo '{"tasks":[{"lastStatus":"RUNNING","containers":[{"name":"fetch","exitCode":0},{"name":"plugin"},{"name":"collect"}]}]}'
    exit 0
  fi
  # Each container reports its own image digest, as ECS does.
  digest() { case "$1" in fetch) c=a ;; plugin) c=1 ;; *) c=b ;; esac; printf 'sha256:'; printf "%064d" 0 | tr 0 "$c"; }
  container() { if [ -f "$state/exit.$1" ]; then echo "{\"name\":\"$1\",\"imageDigest\":\"$(digest "$1")\",\"exitCode\":$(cat "$state/exit.$1")}"; else echo "{\"name\":\"$1\"}"; fi; }
  echo "{\"tasks\":[{\"lastStatus\":\"STOPPED\",\"stoppedReason\":\"Essential container in task exited\",\"containers\":[$(container fetch),$(container plugin),$(container collect)]}]}"
  ;;
"ecs stop-task")
  echo '{}'
  ;;
*)
  echo "fake aws: unexpected call: $*" >&2
  exit 64
  ;;
esac
