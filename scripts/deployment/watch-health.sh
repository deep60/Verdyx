#!/usr/bin/env bash
#
# Poll a health URL on a fixed interval and report every response that is not
# a 200, plus slow ones. Use it to check that a deploy causes no downtime:
# start it, trigger the deploy, stop it (Ctrl-C) once the deploy has finished.
#
#   scripts/deployment/watch-health.sh                      # production, every 1s
#   scripts/deployment/watch-health.sh http://localhost:8088/api/v1/health 0.2
#
# Prints a running count every 60 requests and a summary on exit. Exits 1 if
# any request failed (non-200, or no response within 10s). See
# docs/deployment/zero-downtime-deploys.md.
set -uo pipefail

URL="${1:-https://api.verdyx.dev/api/v1/health}"
INTERVAL="${2:-1}"
SLOW_SECS="${SLOW_SECS:-2}"

total=0
failed=0
slow=0

summary() {
  echo
  echo "requests=$total failed=$failed slow(>${SLOW_SECS}s)=$slow url=$URL"
  if [ "$failed" -eq 0 ]; then exit 0; else exit 1; fi
}
trap summary INT TERM

echo "polling $URL every ${INTERVAL}s; Ctrl-C to stop"
while :; do
  # %{http_code} is 000 when there was no response at all.
  out="$(curl -s -o /dev/null -w '%{http_code} %{time_total}' --max-time 10 "$URL")"
  code="${out%% *}"
  secs="${out##* }"
  total=$((total + 1))
  now="$(date -u +%H:%M:%S)"
  if [ "$code" != "200" ]; then
    failed=$((failed + 1))
    echo "$now FAIL $code after ${secs}s"
  elif awk -v s="$secs" -v l="$SLOW_SECS" 'BEGIN { exit !(s > l) }'; then
    slow=$((slow + 1))
    echo "$now slow 200 after ${secs}s"
  fi
  if [ $((total % 60)) -eq 0 ]; then
    echo "$now ok so far: requests=$total failed=$failed slow=$slow"
  fi
  sleep "$INTERVAL"
done
