#!/usr/bin/env bash
#
# End-to-end check that replacing the gateway replicas one at a time, the way
# Watchtower does in production, never returns an error through Caddy.
#
# Runs the real edge config (infrastructure/caddy/Caddyfile.api) in front of
# two stub gateways named like the compose services (api-gateway,
# api-gateway-2). The stubs, like the real gateway, only start listening after
# a startup delay (the gateway runs its migrations first) and drain on
# SIGTERM. Then, for each replica in turn, it does what Watchtower does with
# WATCHTOWER_ROLLING_RESTART and WATCHTOWER_LIFECYCLE_HOOKS:
#   run the pre-update hook in the old container (must succeed),
#   stop it (30s grace), start a new one,
#   run the post-update hook in the new container (blocks until healthy).
# The hook commands are read from docker-compose.gcp.yml, so a broken hook
# fails this test. Meanwhile scripts/deployment/watch-health.sh polls through
# Caddy every 0.2s; any non-200 fails the test. It also checks that the
# pre-update hook refuses while the other replica is down.
#
# Needs Docker (with compose) and python3. Used by .github/workflows/edge-failover.yml.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

NET=zdd-test
PORT="${PORT:-8088}"
STARTUP_DELAY="${STARTUP_DELAY:-20}"
WORK="$(mktemp -d)"
POLL_PID=""

cleanup() {
  [ -n "$POLL_PID" ] && kill "$POLL_PID" 2>/dev/null || true
  docker rm -f zdd-caddy zdd-api-gateway zdd-api-gateway-2 >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

log() { echo "==> $*"; }

# ── Hook commands, from the compose file ──────────────────────────────────
# Compose needs the services' env_file (.env) to exist to render the file.
CREATED_ENV=""
if [ ! -f .env ]; then touch .env; CREATED_ENV=1; fi
python3 - "$WORK/hooks" <<'PY'
import json, os, subprocess, sys
env = dict(os.environ)
# Compose refuses to render without these; their values don't matter here.
for k in ("POSTGRES_PASSWORD", "REDIS_PASSWORD", "JWT_SECRET"):
    env.setdefault(k, "x")
out = subprocess.run(
    ["docker", "compose", "-f", "docker-compose.gcp.yml", "config", "--format", "json"],
    check=True, capture_output=True, text=True, env=env,
).stdout
services = json.loads(out)["services"]
os.makedirs(sys.argv[1], exist_ok=True)
for svc in ("api-gateway", "api-gateway-2"):
    labels = services[svc]["labels"]
    for hook in ("pre-update", "post-update"):
        cmd = labels[f"com.centurylinklabs.watchtower.lifecycle.{hook}"]
        open(os.path.join(sys.argv[1], f"{svc}.{hook}"), "w").write(cmd)
PY
[ -n "$CREATED_ENV" ] && rm -f .env

# ── Stub gateway ──────────────────────────────────────────────────────────
mkdir -p "$WORK/stub"
cat > "$WORK/stub/stub.py" <<'PY'
import json, os, signal, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

time.sleep(float(os.environ.get("STARTUP_DELAY", "0")))  # "migrations"

draining = threading.Event()

class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 5  # close idle keep-alive connections
    def do_GET(self):
        body = json.dumps({"status": "healthy", "replica": os.environ.get("REPLICA")}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if draining.is_set():
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

srv = ThreadingHTTPServer(("0.0.0.0", 8080), H)
srv.daemon_threads = False
# Like axum's graceful shutdown: stop accepting, let in-flight requests finish.
def stop(*_):
    draining.set()
    threading.Thread(target=srv.shutdown).start()
signal.signal(signal.SIGTERM, stop)
srv.serve_forever()
srv.server_close()
PY
cat > "$WORK/stub/Dockerfile" <<'DOCKERFILE'
FROM python:3.12-alpine
# The hooks use curl, sh and timeout, as in the real (Debian) gateway image.
RUN apk add --no-cache curl coreutils
COPY stub.py /stub.py
CMD ["python3", "-u", "/stub.py"]
DOCKERFILE
log "building the stub gateway"
docker build -q -t zdd-stub-gateway "$WORK/stub" >/dev/null

docker network create "$NET" >/dev/null

start_replica() { # service-name generation delay
  docker run -d --name "zdd-$1" --network "$NET" --network-alias "$1" \
    -e REPLICA="$1#$2" -e STARTUP_DELAY="$3" zdd-stub-gateway >/dev/null
}

run_hook() { # container hook-file
  docker exec "$1" sh -c "$(cat "$2")"
}

log "starting both replicas and Caddy"
start_replica api-gateway 1 0
start_replica api-gateway-2 1 0
docker run -d --name zdd-caddy --network "$NET" -p "$PORT:8088" \
  -e DOMAIN="http://:8088" -e ACME_EMAIL=ops@example.com \
  -v "$ROOT/infrastructure/caddy/Caddyfile.api:/etc/caddy/Caddyfile:ro" \
  caddy:2.9-alpine >/dev/null

URL="http://localhost:$PORT/api/v1/health"
for _ in $(seq 1 60); do
  curl -fs -o /dev/null "$URL" && break
  sleep 1
done
curl -fsS "$URL" >/dev/null || { docker logs zdd-caddy; exit 1; }
# Let the first active health checks mark both replicas up.
sleep 5

log "polling $URL every 0.2s"
bash scripts/deployment/watch-health.sh "$URL" 0.2 > "$WORK/poll.log" 2>&1 &
POLL_PID=$!
sleep 3

# ── The rolling replace ───────────────────────────────────────────────────
for svc in api-gateway-2 api-gateway; do
  log "$svc: pre-update hook (the other replica must be healthy)"
  run_hook "zdd-$svc" "$WORK/hooks/$svc.pre-update"
  log "$svc: stopping (30s grace) and starting generation 2 (${STARTUP_DELAY}s startup)"
  docker stop -t 30 "zdd-$svc" >/dev/null
  docker rm "zdd-$svc" >/dev/null
  start_replica "$svc" 2 "$STARTUP_DELAY"
  log "$svc: post-update hook (waits until healthy)"
  start=$(date +%s)
  run_hook "zdd-$svc" "$WORK/hooks/$svc.post-update"
  log "$svc: healthy after $(( $(date +%s) - start ))s"
done
sleep 3

# ── The pre-update hook refuses while the other replica is down ───────────
log "pre-update must refuse while the other replica is down"
docker stop -t 30 zdd-api-gateway-2 >/dev/null
if run_hook zdd-api-gateway "$WORK/hooks/api-gateway.pre-update" 2>/dev/null; then
  echo "FAIL: api-gateway's pre-update hook allowed a stop while api-gateway-2 was down"
  exit 1
fi
log "refused, as it should"
# Still serving through the remaining replica.
sleep 4

# TERM, not INT: background jobs of a script ignore SIGINT.
kill -TERM "$POLL_PID"
set +e
wait "$POLL_PID"
rc=$?
set -e
POLL_PID=""
cat "$WORK/poll.log"

served="$(docker exec zdd-api-gateway curl -fs http://localhost:8080/ || true)"
case "$served" in
  *'#2'*) ;;
  *) echo "FAIL: api-gateway is not the new generation ($served)"; exit 1 ;;
esac

if [ "$rc" -ne 0 ]; then
  echo "FAIL: requests failed during the rolling replace"
  docker logs zdd-caddy 2>&1 | tail -50
  exit 1
fi
log "PASS: no failed requests while both replicas were replaced"
