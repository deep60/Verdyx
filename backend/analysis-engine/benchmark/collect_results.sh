#!/usr/bin/env bash
# Pick up a benchmark run that run_on_server.sh started, after the ssh session
# dropped. The run keeps going on the server; this waits for it to finish
# (showing progress), then copies the report back. Safe to run again if this
# session drops too: it never restarts or stops the run.
#
#   backend/analysis-engine/benchmark/collect_results.sh ubuntu@<server> [ssh options...]
set -euo pipefail

target="${1:?usage: collect_results.sh user@host [ssh options...]}"
shift
set -- -o ServerAliveInterval=30 -o ServerAliveCountMax=10 "$@"
here="$(cd "$(dirname "$0")" && pwd)"
remote=/opt/verdyx-benchmark

ssh "$@" "$target" bash -s -- "$remote" <<'REMOTE'
set -euo pipefail
remote="$1"
if docker inspect verdyx-benchmark >/dev/null 2>&1; then
  if [ "$(docker inspect -f '{{.State.Running}}' verdyx-benchmark)" = "true" ]; then
    echo "== Still running; latest progress:"
    docker logs --tail 3 verdyx-benchmark 2>&1
    while [ "$(docker inspect -f '{{.State.Running}}' verdyx-benchmark 2>/dev/null)" = "true" ]; do
      sleep 60
      docker logs --tail 1 verdyx-benchmark 2>&1 | tail -n 1
    done
  fi
  code="$(docker inspect -f '{{.State.ExitCode}} {{.State.OOMKilled}}' verdyx-benchmark)"
  docker logs --tail 5 verdyx-benchmark 2>&1
  docker rm verdyx-benchmark >/dev/null
  case "$code" in
    "0 false") ;;
    *" true") echo "== The benchmark ran out of memory. Re-run with BENCHMARK_MEMORY=1500m." >&2; exit 1 ;;
    *) echo "== The benchmark failed (exit ${code%% *})." >&2; exit 1 ;;
  esac
fi
for f in report.md report.json run.json; do
  [ -s "$remote/out/$f" ] || { echo "== No $f on the server: start a run with run_on_server.sh" >&2; exit 1; }
done
REMOTE

mkdir -p "$here/results"
scp "$@" "$target:$remote/out/report.md" "$target:$remote/out/report.json" "$target:$remote/out/run.json" "$here/results/"
echo "Report: $here/results/report.md"
echo "To update the public page: python3 $here/publish.py"
