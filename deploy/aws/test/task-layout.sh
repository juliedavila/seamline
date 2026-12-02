#!/usr/bin/env bash
# Checks the three-container task layout that deploy/aws/ecs.tf defines,
# using Docker in place of Fargate: one shared volume; "fetch" as root;
# the plugin image unchanged, as its own non-root user, with its command
# started through the helper from the volume; "collect" as root.
#
# It proves the parts that do not depend on AWS: the helper can be executed
# from the shared volume inside a non-root plugin image, the plugin's
# user can write the work directory, and the output comes back.
#
#   deploy/aws/test/task-layout.sh IO_IMAGE PLUGIN_IMAGE
set -euo pipefail
io_image="$1"; plugin_image="$2"

store="$(mktemp -d)"; port=18099
mkdir -p "$store/in"
echo '{"job_id":"layout-check"}' > "$store/in/job.json"
python3 "$(dirname "$0")/objectstore.py" "$store" "$port" &
server=$!
volume="seamline-layout-$$"
docker volume create "$volume" > /dev/null
cleanup() { kill "$server" 2>/dev/null || true; docker volume rm -f "$volume" > /dev/null 2>&1 || true; rm -rf "$store"; }
trap cleanup EXIT
sleep 1

net=(--network host -v "$volume:/seamline")
url="http://127.0.0.1:$port"

echo "fetch"
docker run --rm "${net[@]}" --user 0 -e SEAMLINE_IO_ALLOW_HTTP=1 \
  -e SEAMLINE_IO_JOB_URL="$url/in/job.json" "$io_image" fetch

echo "plugin (expected to fail: there is no proxy here)"
code=0
docker run --rm "${net[@]}" --cap-drop ALL --entrypoint /seamline/bin/seamline-io \
  -e SEAMLINE_JOB=/seamline/in/job.json -e SEAMLINE_WORK=/seamline/work \
  "$plugin_image" run -- /bin/sh -c 'id -u; mkdir -p "$SEAMLINE_WORK/out" && echo "{\"plugin\":\"layout\"}" > "$SEAMLINE_WORK/out/summary.json"; exit 7' \
  > "$store/plugin.out" || code=$?
cat "$store/plugin.out"
test "$code" = 7                              # the helper passes the exit code through
test "$(head -n1 "$store/plugin.out")" != 0   # the plugin did not run as root

echo "collect"
docker run --rm "${net[@]}" --user 0 -e SEAMLINE_IO_ALLOW_HTTP=1 -e SEAMLINE_IO_WAIT_SECONDS=5 \
  -e SEAMLINE_IO_OUT_URL="$url/out.tgz" "$io_image" collect

tar -tzf "$store/out.tgz"
test "$(tar -xzOf "$store/out.tgz" out/summary.json)" = '{"plugin":"layout"}'
# Only out/ travels: not the job file, the helper or the exit marker.
test "$(tar -tzf "$store/out.tgz" | grep -vc '^out/')" = 0
echo "task layout OK"
