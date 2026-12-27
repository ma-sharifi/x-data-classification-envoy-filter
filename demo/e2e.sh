#!/usr/bin/env bash
# End-to-end check through a real Envoy: nothing sensitive in any log, traffic unchanged, and calls that
# continue with an alert while the filter is down. Run "mvn package" first; needs docker, curl and jq.
set -euo pipefail
cd "$(dirname "$0")/.."
export NO_PROXY=localhost

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok    $*"; }
call() { curl -sS -H 'User-Agent: e2e' "$@"; }

docker compose up -d --build --force-recreate --quiet-pull >/dev/null 2>&1
trap 'docker compose down 2>/dev/null' EXIT
for _ in $(seq 60); do
  # The log line shows that the app, Envoy and the filter are all up.
  call -o /dev/null localhost:10000/customers/warm-up 2>/dev/null || true
  docker compose logs filter 2>/dev/null | grep -q '"complete":true' && ready=1 && break
  sleep 0.5
done
[ "${ready:-}" ] || fail "the stack did not start"

# Every sensitive value contains the word LEAK, wherever it is sent.
body='{"id":"c-1","email":"LEAK1@example.com","cardNumber":"LEAK2-0000-1234","ssn":"LEAK3","password":"LEAK4",
  "phoneNumbers":["LEAK5"],"deviceId":"LEAK6","fullName":"LEAK7","address":{"street":"LEAK8","city":"Amsterdam"},
  "LEAK9":"LEAK9"}'
json='Content-Type: application/json'
reply=$(call localhost:10000/customers -H "$json" -H 'X-Caller-Email: LEAK@example.com' \
  -H 'Authorization: Bearer LEAK' -H 'X-LEAK: LEAK' -H 'Cookie: session=LEAK; LEAK=LEAK' -d "$body")
[ "$reply" = "$body" ] || fail "the traffic was changed"
pass "request and response pass through unchanged"

call -o /dev/null "localhost:10000/customers?email=LEAK@example.com&LEAK=LEAK&limit=5"
call -o /dev/null "localhost:10000/LEAK/LEAK?LEAK"
call -o /dev/null localhost:10000/customers -H "$json" -d '{"ssn":"LEAK'
call -o /dev/null localhost:10000/customers -H 'Content-Type: text/LEAK' -d 'LEAK'
call -o /dev/null localhost:10000/customers -d 'ssn=LEAK&LEAK=LEAK'
echo "$body" | gzip | call -o /dev/null localhost:10000/customers -H "$json" -H 'Content-Encoding: gzip' --data-binary @-
big=$(head -c 600000 /dev/zero | tr '\0' x)
size=$(echo "{\"ssn\":\"LEAK$big\"}" | call -o /dev/null -w '%{size_download}' localhost:10000/customers -H "$json" --data-binary @-)
[ "$size" -gt 600000 ] || fail "a large body did not pass through"
pass "a body over the buffer limit passes through"

sleep 1
lines=$(docker compose logs filter --no-log-prefix 2>/dev/null | grep '^{')
[ "$(grep -vc warm-up <<<"$lines")" = 8 ] || fail "expected 8 log lines, got: $lines"
jq -e . <<<"$lines" >/dev/null || fail "a log line is not JSON"
pass "one JSON line per call"
everything=$(docker compose logs 2>/dev/null; curl -sS localhost:9901/stats)
if grep LEAK <<<"$everything"; then fail "a sensitive value reached a log or the metrics"; fi
pass "no sensitive value in any container log or in Envoy's metrics"

docker compose stop filter 2>/dev/null
[ "$(call -o /dev/null -w '%{http_code}' localhost:10000/customers/c-1)" = 200 ] || fail "calls stop without the filter"
pass "calls continue while the filter is down"
for _ in $(seq 60); do
  # Keep calling: Prometheus needs one sample from before an increase to see it.
  call -o /dev/null localhost:10000/customers/c-1
  curl -sS localhost:9090/api/v1/alerts | grep -q '"state":"firing"' && firing=1 && break
  sleep 0.5
done
[ "${firing:-}" ] || fail "no alert"
pass "the ExchangesNotLogged alert fires"
echo "PASS"
