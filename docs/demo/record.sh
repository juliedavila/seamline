#!/bin/sh
# Records the demo GIFs in docs/assets from the tapes in this folder, then
# records the hash of every source so a tape edited without recording again
# fails the docs test.
#
# Needs: vhs (https://github.com/charmbracelet/vhs), jq, Go, Docker, and the
# local stack running with its plugin images built:
#   deploy/local/check.sh up negative plugins
# Usage, from the repository root: docs/demo/record.sh [tape ...]
set -eu
cd "$(dirname "$0")/../.."
export SEAMLINE_REPO="${SEAMLINE_REPO:-$PWD}"
[ $# -gt 0 ] || set -- docs/demo/*.tape
for tape in "$@"; do
  echo "recording $tape"
  vhs "$tape" > /dev/null
done
# Leave the vulnerable demo app running, as the stack started.
SEAMLINE_DEMO_FIXED="" docker compose -f "$SEAMLINE_REPO/deploy/local/compose.yaml" up -d --no-deps demo-api > /dev/null 2>&1
(cd docs/demo && shasum -a 256 setup.sh ./*.tape | sed 's|\./||') > docs/assets/demo-sources.sha256
