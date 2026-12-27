#!/usr/bin/env bash
# Latency through Envoy with and without the filter, at a fixed rate.
# Needs docker, jq and the running stack: docker compose up -d --build
set -euo pipefail
cd "$(dirname "$0")/.."
network=$(docker compose ps envoy --format '{{.Networks}}')
measure() {
  docker run --rm --network "$network" fortio/fortio load -quiet -json - -qps "${RATE:-500}" -c 8 -t 12s -p 50,99 \
    -H 'Content-Type: application/json' -payload '{"id":"c-1","email":"ada@example.com","ssn":"123-45-6789"}' \
    "http://envoy:$1/customers" 2>/dev/null |
    jq -r --arg name "$2" '.DurationHistogram as $d | "\($name)  \($d.Count) calls  codes \(.RetCodes | tostring)" +
      ([{Percentile: "avg", Value: $d.Avg}] + $d.Percentiles | map("  \(.Percentile): \(.Value * 1e6 | round / 1000) ms") | add)'
}
measure 10000 "warm-up" >/dev/null
measure 10001 "without filter"
measure 10000 "with filter   "
