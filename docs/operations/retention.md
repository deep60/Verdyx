# Data retention and deletion

What Verdyx deletes on its own, what people can delete, and how to check it works.

## Rules

The gateway runs a retention job a minute after start-up (`RETENTION_FIRST_RUN_SECS`), then daily. Each run works oldest first, in batches.

| What | When | Setting |
|---|---|---|
| A scan's uploaded file (the scan and results stay; the report says the file was deleted) | 30 days after the scan | `SAMPLE_RETENTION_DAYS` (0 = keep) |
| A scan made while signed out | after 90 days | `GUEST_SCAN_RETENTION_DAYS` (0 = keep) |
| A team's scans | 30, 90, 180 or 365 days, or never | Teams → Plan and settings (owners and admins) |
| Someone's own scans | the same choices | Profile → Data |
| Audit log entries | after 365 days | `AUDIT_RETENTION_DAYS` (minimum 30) |
| Database backups | after 30 days | `scripts/backup/verify-backup.sh` |

Notes:
- **Scans with a bounty** are never deleted by retention or by hand, because the bounty, votes and payouts depend on them. This counts an open bounty posted by the uploader or a member of the scan's team, from the wallet linked to their account, until a month after its deadline. Someone else's bounty on the same file or link doesn't stop you deleting your scan.
- **Scans still being analysed** keep their file until they finish.
- **Each deletion run is logged:** for a team or a person, one `scan.expired` event records how many scans went (`via: system`).

## Deleting by hand

- **One scan:** `DELETE /submissions/{id}` (the Delete button on a report). Allowed for the person who made it, and for owners and admins of the team it's saved to. Not allowed for scans with a bounty. API keys need the `write` scope.
- **An account** (Profile → Settings) removes:
  - in user-service: the identity;
  - in the gateway: the copy of the account (renamed `deleted_<id>`), personal scans and their files, personal API keys, webhooks and their deliveries, and sessions. The person also leaves their teams, and a team they alone owned passes to its next admin;
  - in notification-service: preferences (email address, webhook) and history.

  Scans saved to teams stay with the teams, unless nobody else is in the team. Audit entries stay until they expire, showing a deleted account.

- **A team:** an owner deletes it under Teams → Plan and settings. Its scans, results and files go with it, at once and for good. Scans with a bounty are kept and go back to whoever uploaded them. The same happens when a team's only member deletes their account; if that's interrupted, the daily run finishes it.

## Export

`GET /users/me/export` (Profile → Data → Download) returns a JSON file with:
- the account;
- every scan the person made, with engine results;
- API keys (name, prefix, scopes; never the key);
- teams, webhooks (without their signing values), and up to 10,000 activity-log entries.

`GET /orgs/{id}/export` (Teams → Plan and settings → Download team data) does the same for a team, for its owners and admins.
It's written a page at a time; if something fails part-way the download breaks off instead of ending early as a
complete-looking file.

Uploaded files aren't included; their hashes are. API keys can't call either.

## Files

Uploads are stored on the gateway's upload volume (`UPLOAD_DIR`, shared with the analysis engine). The gateway deletes them directly. Anything that isn't a file under that folder is treated as a storage key: the gateway queues it on `artifact_deletions`, and the engine deletes it.

Before this, account deletion queued files under the wrong Redis key, and the engine passed local paths to the S3 client, so uploads of deleted accounts stayed on disk. To find files left over from that, list the upload folder on the server:

```bash
sudo docker exec verdyx-api-gateway sh -c 'ls /app/uploads'
```

Compare the list with `SELECT id FROM submissions WHERE file_path IS NOT NULL`, review it, and only then delete the files that no scan refers to. The first retention run also deletes every upload older than 30 days.

## Checking it

`scripts/test/retention-smoke.sh` checks deletion rights, settings, export and API-key rules through the API. The daily job needs time to pass, so it is checked by backdating rows in a throwaway database: `created_at` is set 40 or 100 days back, then the gateway is restarted with `RETENTION_FIRST_RUN_SECS=1`. Never do this on production.
