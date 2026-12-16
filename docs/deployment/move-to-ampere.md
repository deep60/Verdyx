# Moving the main VM to an Ampere A1 VM

The main VM (`68.233.97.210`, 1 GB of memory) runs 15 containers. They don't
fit, so most of their memory has been moved out to swap. Once the server has
been idle, a request has to wait while the services are read back from disk.
Web scans then hang for about 20 seconds and come back with most cards empty.
This runbook moves the whole main stack to an Oracle **Always Free Ampere A1**
VM with 12 GB of memory, keeping the same domain, data and secrets.

- **Cost:** $0. Always Free covers 4 OCPUs and 24 GB on A1 in total. The worker
  VM (`deploy/worker`) uses 2 OCPUs and 12 GB, so the new main VM takes the
  other 2 OCPUs and 12 GB.
- **Downtime:** about 15 to 30 minutes, during the cutover in step 7 only.
  Everything before that runs alongside the live server.
- **Rollback:** the old VM is only stopped, not deleted, until step 10.

Throughout, `OLD` is the current main VM, `NEW` is the A1 VM, and `$C` is:

```bash
C="sudo docker compose -f docker-compose.gcp.yml"
```

---

## 1. Create the VM

Same steps as the worker ([deploy/worker/README.md](../../deploy/worker/README.md), section 1), with these values:

| Setting | Value |
|---|---|
| Name | `verdyx-main` |
| Image | Canonical Ubuntu 24.04 (aarch64) |
| Shape | VM.Standard.A1.Flex, **2 OCPUs, 12 GB** |
| Network | **the same VCN and subnet** as OLD and the worker |
| Public IPv4 | on |
| SSH key | `~/.ssh/verdyx-oracle.pub` |
| Boot volume | 100 GB |

If you see **Out of capacity**, try another availability domain, try again
later, or upgrade the account to Pay As You Go (Always Free resources stay
free; add a $1 budget alert).

Then **reserve the public IP**, so it survives a stop and start: Networking →
IP management → Reserved public IPs → reserve, then attach it to the instance's
VNIC in place of the ephemeral one.

Write down:
- `NEW_PUBLIC_IP`, for SSH and DNS;
- `NEW_PRIVATE_IP`, for the worker's firewall;
- `WORKER_PRIVATE_IP`, which is already in OLD's `.env` as `CLAMAV_HOST`.

## 2. Open ports 80 and 443

Caddy needs both: 443 for the API, and 80 for Let's Encrypt renewals.

**Cloud firewall.** If OLD's subnet already allows 80 and 443 from `0.0.0.0/0`,
NEW shares that rule and there's nothing to do. Otherwise, under Networking →
your VCN → Security Lists → Default Security List → Add Ingress Rules, add
source `0.0.0.0/0`, TCP, ports `80,443`.

**Host firewall.** The Oracle Ubuntu image drops everything except SSH:

```bash
ssh -i ~/.ssh/verdyx-oracle ubuntu@NEW_PUBLIC_IP
sudo iptables -I INPUT 6 -m state --state NEW -p tcp --dport 80  -j ACCEPT
sudo iptables -I INPUT 6 -m state --state NEW -p tcp --dport 443 -j ACCEPT
sudo apt-get update && sudo apt-get install -y iptables-persistent
sudo netfilter-persistent save
```

## 3. Install Docker and the repository

On NEW:

```bash
sudo apt-get install -y ca-certificates curl git
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker ubuntu
sudo git clone https://github.com/deep60/Verdyx.git /opt/verdyx
sudo chown -R ubuntu:ubuntu /opt/verdyx

# A little swap for spikes; with 12 GB it should stay almost unused.
sudo fallocate -l 4G /swapfile && sudo chmod 600 /swapfile
sudo mkswap /swapfile && sudo swapon /swapfile
echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
```

Log out and back in, so the `docker` group applies.

## 4. Copy the secrets

`.env` holds every password and key. Copy it from OLD to NEW through your Mac
without printing it, then delete the local copy:

```bash
scp -i ~/.ssh/verdyx-oracle ubuntu@68.233.97.210:/opt/verdyx/.env /tmp/verdyx.env
scp -i ~/.ssh/verdyx-oracle /tmp/verdyx.env ubuntu@NEW_PUBLIC_IP:/opt/verdyx/.env
rm /tmp/verdyx.env
ssh -i ~/.ssh/verdyx-oracle ubuntu@NEW_PUBLIC_IP 'chmod 600 /opt/verdyx/.env'
```

If OLD's `.env` is only readable by root, run
`ssh … 'sudo cat /opt/verdyx/.env' > /tmp/verdyx.env` for the first line instead.

Check for any other local files OLD uses that aren't in git:

```bash
ssh -i ~/.ssh/verdyx-oracle ubuntu@68.233.97.210 'cd /opt/verdyx && git status --short --ignored | grep -v node_modules'
```

Copy anything listed there that the stack reads (for example a
`docker-compose.override.yml`) the same way.

## 5. Let NEW reach the worker

The worker only accepts ClamAV and model traffic from OLD's private address.
Allow NEW **as well**, so both work until the cutover.

**Cloud firewall:** in the same security list, add an ingress rule with source
`NEW_PRIVATE_IP/32`, TCP, ports `3310,8090`, described "Verdyx new main VM to
worker". Leave OLD's rule in place for now.

**Worker host firewall:**

```bash
ssh -i ~/.ssh/verdyx-oracle ubuntu@WORKER_PUBLIC_IP \
  'sudo iptables -I DOCKER-USER 1 -p tcp -s NEW_PRIVATE_IP -m multiport --dports 3310,8090 -m comment --comment verdyx-worker-allow -j ACCEPT && sudo netfilter-persistent save'
```

Don't re-run `deploy/worker/setup.sh` for this step. It replaces the allow
rules with a single address, which would cut OLD off immediately.

Check from NEW:

```bash
nc -zv WORKER_PRIVATE_IP 3310 && nc -zv WORKER_PRIVATE_IP 8090
```

## 6. Rehearse on NEW

This proves the restore and the images work before anything changes for users.
Nothing here is reachable from the internet yet, because DNS still points at OLD.

```bash
cd /opt/verdyx
$C pull
$C up -d postgres
$C ps postgres                    # wait for "healthy"
$C run --rm pg-backup list        # the newest day should be last night
$C run --rm pg-backup restore <newest-day>
```

The restore should end with `restore of <day> complete` and list tables for
all nine databases. Then start everything except Caddy, which can't get a
certificate until DNS moves:

```bash
$C up -d --scale caddy=0
$C ps                             # everything healthy after ~1-2 minutes
$C exec api-gateway curl -fsS http://localhost:8080/api/v1/health/live
```

Run one web scan from inside the gateway to confirm the slowness is gone. It
should take a few seconds, not 20:

```bash
$C exec api-gateway curl -sS -o /dev/null -w '%{http_code} %{time_total}s\n' \
  'http://localhost:8080/api/v1/analysis/web-intel?url=https://example.com'
```

Then stop it all and throw the rehearsal data away. The real copy is taken at
cutover:

```bash
$C down
sudo docker volume rm verdyx_pg_data
```

**Lower the DNS TTL now.** In Cloudflare → DNS, find the record for
`api.verdyx.dev`. If it's **proxied** (orange cloud), changes apply in seconds
and there's nothing to do. If it's **DNS only**, set its TTL to 1 minute and
wait at least an hour, so old caches expire before the cutover.

## 7. Cutover (15-30 minutes of downtime)

Choose a quiet time. The order matters: stop writes on OLD, back up, restore
on NEW, then move DNS.

**a. Stop the services on OLD and back up.** Keep Postgres running for the dump:

```bash
ssh -i ~/.ssh/verdyx-oracle ubuntu@68.233.97.210
cd /opt/verdyx
$C stop watchtower caddy api-gateway api-gateway-2 user-service analysis-engine \
  bounty-manager submission-service consensus-service payment-service \
  reputation-service notification-service
$C run --rm pg-backup now         # ends with "backup <day> complete"
```

The API is down from here. The frontend on Cloudflare Pages stays up and shows
its "can't reach the API" state.

**b. Restore on NEW:**

```bash
ssh -i ~/.ssh/verdyx-oracle ubuntu@NEW_PUBLIC_IP
cd /opt/verdyx
$C up -d postgres && $C ps postgres          # wait for "healthy"
$C run --rm pg-backup restore <today>
$C up -d --scale caddy=0
$C ps                                        # all healthy
```

**c. Move DNS.** In Cloudflare, change the `api.verdyx.dev` A record to
`NEW_PUBLIC_IP`. Then start Caddy on NEW:

```bash
$C up -d caddy
$C logs -f caddy      # wait for "certificate obtained successfully"
```

If DNS is proxied, Cloudflare connects to NEW straight away. If it's DNS only,
Caddy gets its certificate as soon as Let's Encrypt sees the new address.

**d. Check from your Mac:**

```bash
curl -fsS https://api.verdyx.dev/api/v1/health/live
```

Then sign in on the site, open the dashboard, and run one URL scan and one
file scan. The file scan's results should include ClamAV and the PE model,
which confirms the worker link.

### If the backup in 7a fails

Copy the databases directly instead:

```bash
ssh -i ~/.ssh/verdyx-oracle ubuntu@68.233.97.210 \
  'cd /opt/verdyx && sudo docker compose -f docker-compose.gcp.yml exec -T postgres pg_dumpall -U verdyx_user' \
| ssh -i ~/.ssh/verdyx-oracle ubuntu@NEW_PUBLIC_IP \
  'cd /opt/verdyx && sudo docker compose -f docker-compose.gcp.yml exec -T postgres psql -U verdyx_user -d postgres'
```

Run it with an empty `pg_data` volume on NEW and only Postgres started. Errors
saying roles or databases "already exist" are expected.

## 8. Point the tooling at NEW

- **GitHub:** Settings → Secrets and variables → Actions → set `SSH_HOST` to
  `NEW_PUBLIC_IP`. The deploy workflow uses it.
- **Repository:** replace `68.233.97.210` with `NEW_PUBLIC_IP` in
  `infrastructure/ansible/inventories/production.ini` and in the usage comment
  in `backend/analysis-engine/benchmark/run_on_server.sh`.
- **Benchmarks:** from now on, pass `ubuntu@NEW_PUBLIC_IP` to `run_on_server.sh`
  and `collect_results.sh`.
- **Watchtower** already runs on NEW (step 7b), so merges to `main` deploy there.

Watch it for a day: the next morning, check that the nightly backup ran on NEW
and that GitHub's **Database backup** workflow verified it.

```bash
$C logs --tail 20 pg-backup
```

## 9. Rolling back

While OLD is still stopped but not deleted, you can go back:

1. Stop the services on NEW (`$C stop`).
2. On OLD: `$C up -d`.
3. Point the Cloudflare record back to `68.233.97.210`.

Data written on NEW after the cutover would be lost. If NEW ran for a while
first, back it up (`$C run --rm pg-backup now` on NEW) and restore that onto OLD
with an empty volume, as in step 7b.

## 10. Clean up, after a week without problems

- **Worker:** remove OLD's allow rule from the security list, and its iptables
  rule on the worker. Find it with
  `sudo iptables -S DOCKER-USER | grep verdyx-worker-allow`, delete the line
  that names OLD's private IP (same rule with `-D` in place of `-A`), then
  `sudo netfilter-persistent save`. Also set `MAIN_PRIVATE_IP` in
  `/opt/verdyx-worker/.env` to `NEW_PRIVATE_IP`, so a later `setup.sh` run keeps
  the right address.
- **OLD:** terminate the instance in the Oracle console, together with its boot
  volume.

## Later, optional

With 12 GB, the 1 GB tuning in `docker-compose.gcp.yml` no longer applies.
Postgres could use `shared_buffers=512MB` and `effective_cache_size=4GB`, and the
`mem_limit` caps could be raised. Do this as its own change after the move, so
any problem during the move isn't confused with tuning.
