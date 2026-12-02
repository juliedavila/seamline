#!/usr/bin/env bash
# Fails if the repository pulls something by a name that can be moved:
#   - a GitHub Action not pinned to a full commit SHA
#   - a container base image or Compose image not pinned to a sha256 digest
#   - a pip install that does not require hashes
# Run from the repository root.
set -uo pipefail
bad=0
report() { echo "unpinned: $1"; bad=1; }

# Actions: "uses: owner/repo[/path]@<40 hex>". Local actions (./) are fine.
while IFS= read -r line; do
  ref="${line#*uses:}"; ref="${ref%%#*}"; ref="$(echo "$ref" | tr -d ' "'"'"'')"
  case "$ref" in
    ./*) ;;
    *@*) echo "${ref##*@}" | grep -Eq '^[0-9a-f]{40}$' || report "$line" ;;
    *) report "$line" ;;
  esac
done < <(grep -rHnE '^\s*(-\s*)?uses:' .github examples 2>/dev/null)

# Dockerfiles: every FROM names a digest, unless it names an earlier stage.
while IFS= read -r file; do
  stages=""
  while IFS= read -r from; do
    image="$(echo "$from" | awk '{print $2}')"
    stage="$(echo "$from" | awk 'toupper($3)=="AS"{print $4}')"
    case " $stages " in *" $image "*) ;; *)
      [ "$image" = "scratch" ] || echo "$image" | grep -Eq '@sha256:[0-9a-f]{64}$' || report "$file: $from" ;;
    esac
    stages="$stages $stage"
  done < <(grep -E '^FROM ' "$file")
done < <(git ls-files | grep -E '(^|/)Dockerfile[^/]*$')

# Compose: images pulled from a registry name a digest. Images this
# repository builds itself are tagged ":local".
while IFS= read -r line; do
  image="$(echo "${line#*image:}" | awk '{print $1}')"
  case "$image" in
    *:local) ;;
    *) echo "$image" | grep -Eq '@sha256:[0-9a-f]{64}$' || report "$line" ;;
  esac
done < <(git ls-files | grep -E 'compose.*\.ya?ml$' | xargs grep -HnE '^\s*image:' 2>/dev/null)

# pip: hashes required.
while IFS= read -r line; do
  echo "$line" | grep -q -- '--require-hashes' || report "$line"
done < <(git ls-files | grep -E '(^|/)Dockerfile[^/]*$' | xargs grep -HnE 'pip3? install' 2>/dev/null)

[ "$bad" = 0 ] && echo "everything is pinned"
exit "$bad"
