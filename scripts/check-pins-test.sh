#!/usr/bin/env bash
# Checks the pin checker: each unpinned thing below must be reported, and
# the pinned ones must not be. Run from the repository root.
set -uo pipefail
checker="$(cd "$(dirname "$0")" && pwd)/check-pins.sh"
tmp="$(mktemp -d)"
trap 'rm -r "$tmp"' EXIT
sha=0123456789abcdef0123456789abcdef01234567
dig=sha256:0000000000000000000000000000000000000000000000000000000000000000
failed=0

# try NAME WANT PATH CONTENT: WANT is "caught" or "clean".
try() {
  dir="$tmp/$1"; mkdir -p "$dir/$(dirname "$3")"
  printf '%b\n' "$4" > "$dir/$3"
  if "$checker" "$dir" > /dev/null 2>&1; then got=clean; else got=caught; fi
  if [ "$got" = "$2" ]; then echo "ok    $1"; else echo "FAIL  $1: $got, want $2"; failed=1; fi
}

try action-by-tag          caught .github/workflows/a.yml "steps:\n  - uses: actions/checkout@v4"
try action-flow-style      caught .github/workflows/a.yml "steps:\n  - {uses: actions/checkout@v4}"
try action-quoted          caught .github/workflows/a.yml "steps:\n  - uses: \"actions/checkout@main\""
try action-by-sha          clean  .github/workflows/a.yml "steps:\n  - uses: actions/checkout@$sha # v4\n  - {uses: ./local}"
try from-by-tag            caught Dockerfile "FROM alpine:3"
try from-lowercase         caught Dockerfile "from alpine:3"
try from-platform-pinned   clean  Dockerfile "FROM --platform=linux/amd64 alpine@$dig AS build\nFROM build"
try from-platform-by-tag   caught Dockerfile "FROM --platform=linux/amd64 alpine:3"
try copy-from-image        caught Dockerfile "FROM scratch\nCOPY --from=evil/img:latest /a /a"
try copy-from-stage        clean  Dockerfile "FROM alpine@$dig AS build\nFROM scratch\nCOPY --from=build /a /a\nCOPY --from=0 /b /b"
try add-url                caught Dockerfile "FROM scratch\nADD https://example.test/x.tgz /x.tgz"
try add-url-checksum       clean  Dockerfile "FROM scratch\nADD --checksum=$dig https://example.test/x.tgz /x.tgz"
try curl-into-shell        caught Dockerfile "FROM scratch\nRUN curl -fsSL https://example.test/i.sh | sh"
try pip-two-spaces         caught Dockerfile "FROM scratch\nRUN pip  install requests"
try pip-across-lines       clean  Dockerfile "FROM scratch\nRUN pip install --no-cache-dir \\\\\n    --require-hashes -r r.txt"
try compose-by-tag         caught compose.yaml "services:\n  a:\n    image: \"nginx:1\""
try compose-quoted-pinned  clean  compose.yaml "services:\n  a:\n    image: \"nginx@$dig\"\n  b:\n    image: mine:local"
try tfvars-by-tag          caught x.tfvars "images = {\n  proxy = \"ghcr.io/example/proxy:1.0\"\n}"
try tfvars-pinned          clean  x.tfvars "images = {\n  proxy = \"ghcr.io/example/proxy@$dig\"\n}\nurl = \"https://example.test/a\"\ncidrs = [\"10.20.0.0/16\"]"

[ "$failed" = 0 ] && echo "the pin checker catches what it claims to"
exit "$failed"
