#!/usr/bin/env bash
# Print a text profile of each malicious script (or Android app) in the
# benchmark set, to see how the ones the engines miss are hidden. See
# describe_scripts.py and describe_apks.py.
#
#   backend/analysis-engine/benchmark/describe_on_server.sh ubuntu@<server> [ssh options...]
#
# DESCRIBE=apks profiles the Android apps instead of the scripts.
# DESCRIBE_ONLY="sha-prefix sha-prefix" limits it to some samples.
#
# Runs on the server after run_on_server.sh has fetched the samples, in a
# container with no network and the samples mounted read-only. Only the text
# profile comes back.
set -euo pipefail

target="${1:?usage: describe_on_server.sh user@host [ssh options...]}"
shift
here="$(cd "$(dirname "$0")" && pwd)"
remote=/opt/verdyx-benchmark
case "${DESCRIBE:-scripts}" in
  scripts) script=describe_scripts.py ;;
  apks) script=describe_apks.py ;;
  *) echo "DESCRIBE must be scripts or apks" >&2; exit 2 ;;
esac

scp "${@}" "$here/$script" "$here/manifest.json" "$target:$remote/" >/dev/null
# shellcheck disable=SC2086
ssh "$@" "$target" "docker run --rm --network none --read-only \
  -v $remote/$script:/d.py:ro -v $remote/manifest.json:/m.json:ro \
  -v $remote/samples/malicious:/s:ro python:3.13-slim \
  python3 -I /d.py /m.json /s ${DESCRIBE_ONLY:-}"
