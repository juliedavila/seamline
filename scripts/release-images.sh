#!/bin/sh
# Builds every image Seamline publishes, and with PUSH=1 pushes each one,
# signs it and records its digest.
#
#   scripts/release-images.sh VERSION            build only (a dry run)
#   PUSH=1 scripts/release-images.sh VERSION     build, push and sign
#
# VERSION is the tag without its "v": 0.1.0 for the tag v0.1.0.
#
# REGISTRY  where images go, e.g. ghcr.io/OWNER/seamline (required with PUSH=1)
# REVISION  commit recorded on the images (default: HEAD)
# DIGESTS   file the published image@digest lines are appended to
#           (default: release-digests.txt)
#
# Pushing needs a "docker login" to the registry beforehand. Signing uses
# cosign with the workflow's own identity (keyless), so it only works where
# an OIDC identity is available, such as a GitHub Actions job.
#
# The demo API and the scripted model are not published. The demo API is
# vulnerable on purpose and should only ever be built from source.
set -eu
cd "$(dirname "$0")/.."

version="${1:?usage: release-images.sh VERSION}"
echo "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$' ||
  { echo "VERSION must look like 0.1.0 or 0.1.0-rc.1, not \"$version\"" >&2; exit 64; }
push="${PUSH:-0}"
registry="${REGISTRY:-seamline.local}"
revision="${REVISION:-$(git rev-parse HEAD)}"
digests="${DIGESTS:-release-digests.txt}"
source_url="${SOURCE_URL:-https://github.com/juliedavila/seamline}"
if [ "$push" = 1 ] && [ "$registry" = seamline.local ]; then
  echo "PUSH=1 needs REGISTRY" >&2
  exit 64
fi

# name | dockerfile | binary for deploy/local/Dockerfile's CMD argument
images='
seamline-proxy|deploy/local/Dockerfile|seamline-proxy
seamline-broker|deploy/local/Dockerfile|seamline-broker
seamline-io|deploy/local/Dockerfile|seamline-io
seamline-harness|deploy/aws/Dockerfile.harness|
seamline-plugin-canary|deploy/local/Dockerfile|plugin-canary
seamline-plugin-persona-swap|deploy/local/Dockerfile|plugin-persona-swap
seamline-plugin-agent|deploy/local/Dockerfile|plugin-agent
seamline-plugin-schemathesis|plugins/schemathesis/Dockerfile|
seamline-plugin-nuclei|plugins/nuclei/Dockerfile|
'

# First pass: build and check every image. Nothing is pushed until all of
# them exist, so a failure here cannot leave a release half published.
echo "$images" | while IFS='|' read -r name dockerfile cmd; do
  [ -n "$name" ] || continue
  ref="$registry/$name:$version"
  echo "== build $ref"
  set -- -f "$dockerfile" -t "$ref" \
    --label "org.opencontainers.image.source=$source_url" \
    --label "org.opencontainers.image.revision=$revision" \
    --label "org.opencontainers.image.version=$version" \
    --label "org.opencontainers.image.licenses=MIT"
  [ -z "$cmd" ] || set -- "$@" --build-arg "CMD=$cmd"
  if [ "$name" = seamline-harness ]; then
    set -- "$@" --build-arg "VERSION=$version" --build-arg "REVISION=$revision"
  fi
  docker build -q "$@" .
  if [ "$name" = seamline-harness ]; then
    # Run records carry this. An image that does not know its version is
    # not published.
    want="$version+$(printf %.12s "$revision")"
    got="$(docker run --rm "$ref" version)"
    [ "$got" = "$want" ] ||
      { echo "$ref reports version \"$got\", expected \"$want\"" >&2; exit 1; }
  fi
done

if [ "$push" != 1 ]; then
  echo "dry run: built every image, pushed nothing"
  exit 0
fi

# Second pass: push and sign.
echo "$images" | while IFS='|' read -r name dockerfile cmd; do
  [ -n "$name" ] || continue
  ref="$registry/$name:$version"
  echo "== push $ref"
  docker push -q "$ref"
  # Sign and record the digest, never the tag: a tag can be moved.
  pinned="$(docker inspect --format '{{index .RepoDigests 0}}' "$ref")"
  cosign sign --yes "$pinned"
  echo "$pinned" >> "$digests"
done

echo "published and signed:"
cat "$digests"
