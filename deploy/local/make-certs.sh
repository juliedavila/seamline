#!/bin/sh
# Creates the test certificates the local stack's HTTPS target uses: a CA
# the scope proxy trusts, and a certificate for "demo-api" signed by it.
# They exist so the end-to-end check scans a target over intercepted TLS.
# Never overwrites: delete deploy/local/keys/demo-*.pem to make new ones.
#
#   deploy/local/make-certs.sh
set -eu
cd "$(dirname "$0")/keys" 2>/dev/null || { mkdir -p "$(dirname "$0")/keys" && cd "$(dirname "$0")/keys"; }
[ -f demo-ca.pem ] && [ -f demo-tls.pem ] && [ -f demo-tls.key ] && exit 0

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$tmp/ca.key" -out demo-ca.pem -days 365 -subj "/CN=Seamline local test CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout demo-tls.key -out "$tmp/leaf.csr" -subj "/CN=demo-api" 2>/dev/null
printf 'subjectAltName=DNS:demo-api\nextendedKeyUsage=serverAuth\n' > "$tmp/ext.cnf"
openssl x509 -req -in "$tmp/leaf.csr" -CA demo-ca.pem -CAkey "$tmp/ca.key" -CAcreateserial \
  -CAserial "$tmp/ca.srl" -out demo-tls.pem -days 365 -extfile "$tmp/ext.cnf" 2>/dev/null
# The demo API runs as a non-root user and reads the key through a mount.
# The CA's own key is thrown away: nothing else can be signed with it.
chmod 644 demo-tls.key demo-tls.pem demo-ca.pem
echo "wrote deploy/local/keys/demo-ca.pem, demo-tls.pem and demo-tls.key"
