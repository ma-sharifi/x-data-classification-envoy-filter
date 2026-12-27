#!/usr/bin/env bash
# End-to-end check through a real Envoy: nothing sensitive in any log, traffic unchanged, and calls that
# continue with an alert while the filter is down. Needs docker, curl and jq.
set -euo pipefail
cd "$(dirname "$0")/.."
export NO_PROXY=localhost

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok    $*"; }
call() { curl -sS -H 'User-Agent: e2e' "$@"; }

trap 'docker compose down 2>/dev/null' EXIT
docker compose up -d --build --wait --force-recreate >/dev/null 2>&1 || fail "the stack did not start"

# Every sensitive value contains the word LEAK, wherever it is sent.
person='{"fullName":"LEAK","email":"LEAK@example.com","phoneNumbers":["LEAK"],"dateOfBirth":"LEAK","nationalId":"LEAK",
  "address":{"street":"LEAK","postalCode":"1012LEAK","city":"Amsterdam","country":"NL"}}'
body='{"channel":"EMAIL","priority":"HIGH","subject":"LEAK","text":"LEAK","sender":'$person',"recipient":'$person',
  "payment":{"iban":"LEAK0000001234","cardNumber":"LEAK000000001234","cvv":"LEAK","amount":"LEAK","currency":"EUR"},
  "medicalNote":"LEAK","accessToken":"LEAK","deviceId":"LEAK","ipAddress":"LEAK","LEAK":"LEAK"}'
url=localhost:10000/v1/messages
json='Content-Type: application/json'
id=$(call "$url?LEAK=LEAK" -H "$json" -H 'X-Caller-Id: LEAK' -H 'Authorization: Bearer LEAK' -H 'X-LEAK: LEAK' \
  -H 'Cookie: LEAK=LEAK' -d "$body" | jq -r .id)
[ "${#id}" = 36 ] || fail "no message id returned"
pass "POST /v1/messages returns id $id"
if curl -s -m 2 -o /dev/null localhost:8080 || curl -s -m 2 -o /dev/null localhost:9000; then
  fail "the service or the filter can be reached without Envoy"
fi
pass "the service can only be reached through Envoy"

call -o /dev/null "localhost:10000/LEAK/LEAK?LEAK"
call -o /dev/null $url -H "$json" -d '{"text":"LEAK'
call -o /dev/null $url -H 'Content-Type: text/LEAK' -d 'LEAK'
call -o /dev/null $url -d 'text=LEAK&LEAK=LEAK'
echo "$body" | gzip | call -o /dev/null $url -H "$json" -H 'Content-Encoding: gzip' --data-binary @-
status=$( (echo '{"text":"LEAK'; head -c 600000 /dev/zero | tr '\0' x; echo '"}') |
  call -o /dev/null -w '%{http_code}' $url -H "$json" --data-binary @-)
[ "$status" = 201 ] || fail "a large body did not pass through"
pass "a large body passes through"

sleep 1
lines=$(docker compose logs filter --no-log-prefix 2>/dev/null | grep '^{')
[ "$(wc -l <<<"$lines")" = 7 ] || fail "expected 7 log lines, got: $lines"
jq -e . <<<"$lines" >/dev/null || fail "a log line is not JSON"
pass "one JSON line per call"
jq -es --arg id "$id" 'any(.response.body.id == $id)' <<<"$lines" >/dev/null || fail "the message id is not in the log"
pass "the message id can be found in the log"
everything=$(docker compose logs 2>/dev/null; curl -sS localhost:9901/stats)
if grep LEAK <<<"$everything"; then fail "a sensitive value reached a log or the metrics"; fi
pass "no sensitive value in any container log or in Envoy's metrics"

docker compose stop filter 2>/dev/null
[ "$(call -o /dev/null -w '%{http_code}' $url -H "$json" -d "$body")" = 201 ] || fail "calls stop without the filter"
pass "calls continue while the filter is down"
for _ in $(seq 60); do
  # Keep calling: Prometheus needs one sample from before an increase to see it.
  call -o /dev/null $url -H "$json" -d "$body"
  curl -sS localhost:9090/api/v1/alerts | grep -q '"state":"firing"' && firing=1 && break
  sleep 0.5
done
[ "${firing:-}" ] || fail "no alert"
pass "the ExchangesNotLogged alert fires"

before=$(docker inspect -f '{{.State.StartedAt}}' "$(docker compose ps -q envoy)")
docker compose up -d --no-deps --no-recreate --wait filter >/dev/null 2>&1 || fail "the filter does not start again"
logged=""
for _ in $(seq 20); do
  id=$(call $url -H "$json" -d "$body" | jq -r .id)
  sleep 0.5
  docker compose logs filter 2>/dev/null | grep -q "$id" && logged=1 && break
done
[ "$logged" ] || fail "calls are not logged after the filter came back"
[ "$(docker inspect -f '{{.State.StartedAt}}' "$(docker compose ps -q envoy)")" = "$before" ] || fail "Envoy restarted"
pass "the filter comes back on its own and logging resumes, without touching Envoy"
echo "PASS"
