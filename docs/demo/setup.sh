# shellcheck shell=bash
# Prepares a clean folder for one demo recording and moves the shell into it.
# Sourced, hidden, at the start of each tape: source setup.sh <scene>
# Needs the local stack running (deploy/local/check.sh up negative), with
# the plugin images built. SEAMLINE_REPO is the checkout that stack was
# started from (default: the current directory), since its keys sign the tickets. Everything a tape then types is a
# command an adopter could type; nothing on screen is canned.
scene="$1"
repo="${SEAMLINE_REPO:-$PWD}"
# Docker must be able to mount this folder, so it defaults to one under HOME.
work="${SEAMLINE_DEMO_WORK:-$HOME/.seamline-demo}/$scene"
rm -rf "$work" && mkdir -p "$work/bin" && cd "$work" || return 1
(cd "$repo" && go build -o "$work/bin/seamline" ./cmd/seamline) || return 1
export PATH="$work/bin:$PATH"
export COMPOSE_FILE="$repo/deploy/local/compose.yaml"
COMMIT="$(git -C "$repo" rev-parse --short=12 HEAD)"
export COMMIT
cp "$repo/deploy/local/registry.json" "$repo/deploy/local/keys/ticket.key" \
  "$repo/internal/demoapi/openapi.json" . || return 1
demo_app() { # demo_app fixed | demo_app flawed
  if [ "$1" = fixed ]; then v=1; else v=""; fi
  SEAMLINE_DEMO_FIXED="$v" docker compose up -d --no-deps demo-api > /dev/null 2>&1
  sleep 3
}
case "$scene" in
  blocked) demo_app flawed ;;
  fixed)
    # The baseline and first sightings a real second release would find.
    demo_app flawed
    seamline run -registry registry.json -key ticket.key -app orders-api -version 1.4.0 \
      -commit "$COMMIT" -env local -openapi openapi.json > /dev/null
    demo_app fixed ;;
  floor)
    demo_app fixed
    seamline run -registry registry.json -key ticket.key -app orders-api -version 1.4.1 \
      -commit "$COMMIT" -env local -openapi openapi.json > /dev/null ;;
  first-scan)
    demo_app fixed
    jq '.apps["orders-api"].gate.intent_approvals = []' registry.json > r.json && mv r.json registry.json ;;
  scope) demo_app flawed ;;
  *) echo "unknown scene: $scene" >&2; return 1 ;;
esac
PS1='$ '
clear
