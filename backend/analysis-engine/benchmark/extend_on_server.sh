#!/usr/bin/env bash
# Grow manifest.json on the server, with the MalwareBazaar key production
# already has, so the key never has to be on a workstation.
#
#   backend/analysis-engine/benchmark/extend_on_server.sh ubuntu@<server> [ssh options...]
#
# Runs `build_manifest.py --extend` there (metadata only, no samples are
# downloaded), copies the result back over manifest.json, and prints how many
# samples of each kind it now has. Review the diff and commit it with the run.
set -euo pipefail

target="${1:?usage: extend_on_server.sh user@host [ssh options...]}"
shift
here="$(cd "$(dirname "$0")" && pwd)"
remote="$(ssh "$@" "$target" mktemp -d)"

scp -q "$@" "$here/build_manifest.py" "$here/manifest.json" "$target:$remote/"

ssh "$@" "$target" bash -s -- "$remote" <<'REMOTE'
set -euo pipefail
cd "$1"
export ABUSE_CH_API_KEY="$(sudo grep -E '^ABUSE_CH_API_KEY=' /opt/verdyx/.env | cut -d= -f2- | tr -d "\"'")"
python3 build_manifest.py --extend manifest.json > manifest.new.json
REMOTE

scp -q "$@" "$target:$remote/manifest.new.json" "$here/manifest.json"
ssh "$@" "$target" rm -rf "$remote"

python3 - "$here/manifest.json" <<'PY'
import collections, json, sys
m = json.load(open(sys.argv[1]))
counts = collections.Counter(s["category"] for s in m["malicious"])
print(f"{len(m['malicious'])} malicious samples:", dict(sorted(counts.items())))
PY
