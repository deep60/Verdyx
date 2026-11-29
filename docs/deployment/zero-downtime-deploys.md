# Zero-downtime deploys

How production (`docker-compose.gcp.yml` on the VM, behind Caddy) deploys a
new gateway without the API going down, how to roll the setup out, and how to
check it.

## Why

Before this, a deploy stopped the one `api-gateway` container and then started
the new one. The gateway connects to Postgres and runs its migrations before it
listens, so after the deploy of `c416e2f` on 2026-11-28,
`https://api.verdyx.dev/api/v1/health` returned 502 for about 1.5 minutes.

That is downtime on the [status page](../status-page.md), which counts a
minute with no check as down, and it comes out of the 99.9% monthly budget the
Enterprise SLA promises (verdyx.dev/sla), about 43 minutes a month.

## How a deploy works now

Deploys are pulled, not pushed. `deploy.yml` builds the images and pushes
`:latest` to GHCR. Watchtower, running on the VM, polls every 5 minutes and
replaces any container whose image changed. The workflow's "Deploy to Server"
SSH step only runs if the `SSH_*` deploy settings are configured, and they
aren't (the run logs "SSH deploy secrets not configured").

```
Cloudflare Pages ──► Caddy ──┬──► api-gateway    ──┐
                             └──► api-gateway-2  ──┴──► user-service, analysis-engine, …
```

Four pieces work together:

1. **Two gateway replicas.** `api-gateway` and `api-gateway-2` are the same
   image and configuration with different names.
2. **Caddy balances across both with health checks**
   (`infrastructure/caddy/Caddyfile.api`). It checks
   `/api/v1/health/live` on each replica every 3s and sends traffic only to
   replicas that pass. When a connection is refused (a replica just stopped,
   or one is still starting), Caddy retries the request on the other replica
   for up to 30s (`lb_try_duration`) instead of returning a 502.
3. **Watchtower replaces one container at a time**
   (`WATCHTOWER_ROLLING_RESTART=true`) and runs the lifecycle hooks set as
   labels on each service (`WATCHTOWER_LIFECYCLE_HOOKS=true`):
   - `pre-update` runs in the old gateway before it is stopped. It fails, so
     Watchtower skips that replica, unless the *other* replica is healthy. The
     two are never down at once, even if a new image never comes up.
   - `post-update` runs in the new container. It holds Watchtower until the
     container is healthy, plus 8s for Caddy's next health check to see it,
     before the next container is touched. The services behind the gateway
     have the same wait, so a deploy also no longer restarts every service at
     once on a small VM.
   - A stopped container gets 30s (`WATCHTOWER_TIMEOUT`) to finish in-flight
     requests. The gateway shuts down gracefully on SIGTERM.
4. **The gateway's background jobs tolerate two copies.** Webhook deliveries
   and storage scans are claimed with `FOR UPDATE SKIP LOCKED`, and the chain
   indexer upserts. Both replicas run the status checks, but a component's
   check is recorded only if neither recorded one in the last 45 seconds
   (`services/status.rs`, `record`). So the page still gets one check a
   minute, and while one replica restarts the other keeps checking.

So for a new gateway image, a deploy goes: check that `api-gateway` is
healthy → stop `api-gateway-2` (Caddy routes everything to `api-gateway`) →
start the new `api-gateway-2` and wait until it is healthy → check that
`api-gateway-2` is healthy → stop `api-gateway` → start the new one and wait
→ the services behind them, one at a time.

### Memory

The second replica costs one more idle gateway, roughly 30-50 MB, capped at
192 MB like the first. Because Watchtower now restarts one container at a
time, a deploy no longer has nine services starting at once, which was the
biggest memory and CPU spike on the box.

### What is not covered

- **The services behind the gateway still have a short gap.** Each runs as a
  single container, so while one restarts (usually seconds), requests that need
  it fail. `/api/v1/health` doesn't depend on them, and the status page needs
  two failed checks in a row (two minutes) before it counts a service as down,
  so a normal restart doesn't count against uptime. Replicating them too would
  roughly double the app's memory.
- **Caddy itself and Postgres/Redis** aren't watched by Watchtower. Changing
  `Caddyfile.api` means restarting Caddy, which drops connections for a second
  or two (the admin API is off, so `caddy reload` isn't available).
- **A schema migration that breaks the old code.** The new replica runs its
  migrations while the old one is still serving, and the two run side by side
  for a minute or two, so migrations must stay backward compatible with the
  previous release (add columns; don't rename or drop them in the same
  release).

## Rolling it out (one time, on the VM)

Run this on the VM after the PR that adds the second replica is merged, and
before the gateway image it builds is published (about 15 minutes). If
Watchtower picks the new image up first, it restarts the single gateway the
old way, which causes one last short outage but breaks nothing.

```sh
cd /opt/verdyx && git pull
C="sudo docker compose -f docker-compose.gcp.yml"

# 1. Start the second replica while the first keeps serving.
$C up -d --no-deps api-gateway-2
$C ps api-gateway-2            # wait for "(healthy)", about a minute

# 2. Restart Caddy with the two-upstream config (a 1-2s blip).
$C up -d --no-deps caddy

# 3. Recreate the first replica with its hook labels. Replica 2 serves meanwhile.
$C up -d --no-deps api-gateway
$C ps api-gateway              # wait for "(healthy)"

# 4. Everything else: Watchtower's new settings and the other services' labels.
$C up -d
$C ps
```

## Checking a deploy

Poll the health endpoint once a second during a deploy:

```sh
scripts/deployment/watch-health.sh                 # https://api.verdyx.dev/api/v1/health, every 1s
```

Then trigger a deploy of a new gateway image: Actions → Deploy to Production →
Run workflow (rebuilds and publishes every image). Watchtower picks it up
within 5 minutes of the images being published. (If Watchtower reports no
update, the rebuilt image came out identical; merge any change under
`backend/api-gateway/` instead.) Follow it on the VM with:

```sh
sudo docker logs -f verdyx-watchtower
```

When Watchtower has replaced both gateways, stop the poller with Ctrl-C. It
prints `requests=… failed=0` when nothing failed and exits 1 otherwise, listing
every non-200 and every response slower than 2s.

CI runs the same sequence on every change to the Caddy config, the compose
file or these scripts (`.github/workflows/edge-failover.yml`, which runs
`scripts/deployment/test-gateway-failover.sh`): it validates the Caddyfiles,
then replaces two stub gateways, which take 20s to start, behind the real
`Caddyfile.api`, using the hook commands from `docker-compose.gcp.yml`, while
polling every 0.2s. It fails on any failed request.

## Troubleshooting

- **A replica is never updated.** Its `pre-update` hook found the other replica
  unhealthy, so Watchtower skipped it on purpose. `docker logs verdyx-watchtower`
  says "Skipping container as the pre-update command failed". Fix the other
  replica first (`docker compose -f docker-compose.gcp.yml ps`, `logs`).
- **The two replicas run different versions.** Same cause: the new image
  didn't become healthy in the `post-update` hook's 170s, so the second replica
  was left on the old one, which is serving. Check the new replica's logs, fix
  or roll back the image, and the next Watchtower run finishes the job.
- **Both replicas are down.** Caddy holds requests for up to 30s, then returns
  502/503. This is an outage; see
  [incident response](../operations/incident-response.md).
