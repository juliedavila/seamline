#!/usr/bin/env bash
# Fails if the repository pulls something by a name that can be moved:
#   - a GitHub Action not pinned to a full commit SHA
#   - a container image not pinned to a sha256 digest, in a Dockerfile
#     (FROM, COPY --from), a Compose file, or Terraform variables
#   - a Dockerfile that downloads with ADD and no checksum, or pipes a
#     download into a shell
#   - a pip install that does not require hashes
# Run from the repository root, or pass the root as the first argument.
# scripts/check-pins-test.sh checks that each of these is caught.
set -uo pipefail
cd "${1:-.}" || exit 2
bad=0
report() { echo "unpinned: $1"; bad=1; }
digest='@sha256:[0-9a-f]{64}$'
# Tracked files in a git checkout; every file otherwise.
files() { git ls-files 2>/dev/null | grep . || find . -type f -not -path './.git/*' | sed 's|^\./||'; }
unquote() { tr -d ' "'"'"; }

# Actions: "uses: owner/repo[/path]@<40 hex>", in block or flow style.
# Local actions (./) are fine.
while IFS= read -r line; do
  ref="${line#*uses:}"; ref="${ref%%#*}"; ref="${ref%%[,\}]*}"; ref="$(echo "$ref" | unquote)"
  case "$ref" in
    ./*) ;;
    *@*) grep -Eq '^[0-9a-f]{40}$' <<<"${ref##*@}" || report "$line" ;;
    *) report "$line" ;;
  esac
done < <(files | grep -E '^(\.github|examples)/.*\.ya?ml$' | xargs grep -HnE '(^|[[:space:]{,-])uses:' 2>/dev/null)

# Dockerfiles.
while IFS= read -r file; do
  stages=""
  # Instructions joined across line continuations.
  while IFS= read -r ins; do
    word="$(echo "$ins" | awk '{print toupper($1)}')"
    case "$word" in
      FROM)
        # The image is the first word that is not a flag.
        image="$(echo "$ins" | awk '{for(i=2;i<=NF;i++) if($i !~ /^--/){print $i; exit}}')"
        stage="$(echo "$ins" | awk '{for(i=2;i<NF;i++) if(toupper($i)=="AS"){print $(i+1); exit}}')"
        case " $stages " in *" $image "*) ;; *)
          [ "$image" = "scratch" ] || grep -Eq "$digest" <<<"$image" || report "$file: $ins" ;;
        esac
        stages="$stages $stage" ;;
      COPY)
        src="$(echo "$ins" | grep -oE -- '--from=[^[:space:]]+' | head -1)"; src="${src#--from=}"
        if [ -n "$src" ]; then
          case " $stages " in *" $src "*) ;; *)
            grep -Eq '^[0-9]+$' <<<"$src" || grep -Eq "$digest" <<<"$src" || report "$file: $ins" ;;
          esac
        fi ;;
      ADD)
        if grep -Eq 'https?://' <<<"$ins" && ! grep -q -- '--checksum=sha256:' <<<"$ins"; then report "$file: $ins"; fi ;;
    esac
    if grep -Eq '(curl|wget)[^|]*\|[[:space:]]*(sudo[[:space:]]+)?(ba|z|da)?sh' <<<"$ins"; then report "$file: $ins"; fi
    if grep -Eq 'pip3?[[:space:]]+install' <<<"$ins" && ! grep -q -- '--require-hashes' <<<"$ins"; then report "$file: $ins"; fi
  done < <(awk '/^[[:space:]]*#/{next} {if(sub(/\\[[:space:]]*$/,"")){buf=buf $0 " "; next} print buf $0; buf=""} END{if(buf!="")print buf}' "$file")
done < <(files | grep -E '(^|/)Dockerfile[^/]*$')

# Compose: images pulled from a registry name a digest. Images this
# repository builds itself are tagged ":local".
while IFS= read -r line; do
  image="$(echo "${line#*image:}" | awk '{print $1}' | unquote)"
  case "$image" in
    *:local) ;;
    *) grep -Eq "$digest" <<<"$image" || report "$line" ;;
  esac
done < <(files | grep -E 'compose.*\.ya?ml$' | xargs grep -HnE '^\s*image:' 2>/dev/null)

# Terraform variables: anything that reads as a registry image names a digest.
while IFS= read -r line; do
  image="$(echo "$line" | grep -oE '"[^"]+"' | tail -1 | unquote)"
  grep -Eq "$digest" <<<"$image" || report "$line"
done < <(files | grep -E '\.tfvars$' | xargs grep -HnE '"[^"/ ]*[A-Za-z][^"/ ]*\.[^"/ ]+/[^" ]+"' 2>/dev/null | grep -vE 'https?://|arn:')

[ "$bad" = 0 ] && echo "everything is pinned"
exit "$bad"
