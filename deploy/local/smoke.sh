#!/bin/sh
# Smoke test for the local stack. Run from inside the sandbox network.
# PROXY  - proxy URL including the job ID and token
# TARGET - base URL of the app under test
# DIRECT_MUST_FAIL - set to 0 to skip the "no direct route" check (used when
#                    running outside the Compose networks)
set -u
fail=0

check() { # name expected_status actual_status
  if [ "$2" = "$3" ]; then echo "PASS  $1 ($3)"; else echo "FAIL  $1: got $3, want $2"; fail=1; fi
}
status() { curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$@"; }

# Wait up to 30 seconds for the proxy and the target to come up.
i=0
until [ "$(status -x "$PROXY" "$TARGET/healthz")" = "200" ] || [ "$i" -ge 30 ]; do
  i=$((i + 1)); sleep 1
done
# Sessions come from a real sign-in, so also wait (up to 4 minutes) for the
# identity provider to finish starting.
i=0
until [ "$(status -x "$PROXY" -H 'X-Seamline-Persona: customer_basic' "$TARGET/whoami")" = "200" ] || [ "$i" -ge 80 ]; do
  i=$((i + 1)); sleep 3
done

check "in-scope request is allowed"        200 "$(status -x "$PROXY" "$TARGET/healthz")"
check "denied path is blocked"             403 "$(status -x "$PROXY" "$TARGET/internal/metrics")"
check "path traversal to a denied path"    403 "$(status -x "$PROXY" --path-as-is "$TARGET/x/../internal/metrics")"
check "out-of-scope host is blocked"       403 "$(status -x "$PROXY" "http://out-of-scope.example.test/")"
check "disallowed method is blocked"       403 "$(status -x "$PROXY" -X DELETE "$TARGET/orders/1")"
check "metadata address is blocked"        403 "$(status -x "$PROXY" "http://169.254.169.254/latest/meta-data/")"
check "missing proxy credentials refused"  407 "$(status -x "${PROXY_NOAUTH:-http://proxy:8080}" "$TARGET/healthz")"
check "persona gets an authenticated call" 200 "$(status -x "$PROXY" -H 'X-Seamline-Persona: customer_basic' "$TARGET/whoami")"
check "unknown persona is blocked"         403 "$(status -x "$PROXY" -H 'X-Seamline-Persona: nobody' "$TARGET/whoami")"
# The app says whether a credential reached it. A 401 from the app would
# not prove this: the app refuses this made-up token whether or not the
# proxy dropped it.
presented() { curl -s -o /dev/null -D - --max-time 10 -x "$PROXY" "$@" "$TARGET/healthz" | tr -d '\r' | awk 'tolower($1)=="x-demo-credential-presented:"{print $2}'; }
# This app's sessions travel in Authorization, so that is the header the
# proxy manages. A header it does not manage, such as a cookie here, is
# passed on as the plugin sent it.
check "plugin's own credential is dropped" false "$(presented -H 'Authorization: Bearer plugin-own')"
check "a persona's credential does reach the app" true "$(presented -H 'X-Seamline-Persona: customer_basic')"

who="$(curl -s --max-time 10 -x "$PROXY" -H 'X-Seamline-Persona: customer_other' "$TARGET/whoami")"
case "$who" in
  *'"name":"bob"'*) echo "PASS  persona swap reaches the app as the other user" ;;
  *) echo "FAIL  persona swap: got $who"; fail=1 ;;
esac

if [ "${DIRECT_MUST_FAIL:-1}" = "1" ]; then
  # 000 means curl could not connect at all, which is what we want.
  check "no direct route from sandbox to target" 000 "$(status --noproxy '*' "$TARGET/healthz")"
  check "no route from sandbox to the identity broker" 000 "$(status --noproxy '*' "${BROKER:-http://broker:8090}/healthz")"
  check "no route from sandbox to the identity provider" 000 "$(status --noproxy '*' "${IDENTITY:-http://keycloak:8080}/")"
  check "broker is out of the proxy's scope too" 403 "$(status -x "$PROXY" "${BROKER:-http://broker:8090}/healthz")"
fi

[ "$fail" = 0 ] && echo "all checks passed" || echo "some checks failed"
exit "$fail"
