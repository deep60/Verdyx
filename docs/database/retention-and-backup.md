# Retention, backup, and restore

## Retention

The gateway deletes old data every day: uploaded files after 30 days, scans made
while signed out after 90 days, activity-log entries after 12 months, and other
scans after the period their owner chose. The rules, settings and what deleting
an account or a scan removes are in
[operations/retention.md](../operations/retention.md), and the
[privacy policy](https://verdyx.dev/privacy) promises the same figures.

Production's encrypted database backups are kept for 30 days
([postgres-on-vm.md](../operations/postgres-on-vm.md)). Dumps the two scripts
below leave on a disk are kept for 7 days (`BACKUP_RETENTION_DAYS`).

Logs are not purged by application code. If a log shipper is added later, it must not delete live tables.

## Backups

Two scripts exist. Use both only if you mean to. They do not share a lock.

| Script | What it dumps | Schedule |
| --- | --- | --- |
| `scripts/maintenance/backup.sh` | One `pg_dump` per service database, Redis RDB, optional MinIO mirror, `manifest.json` | Manual, or before a migration. |
| `scripts/backup/pg-backup.sh` | `pg_dumpall`, gzip, optional S3/MinIO upload | Loop, default every 86400 seconds. Verifies gzip before keeping the file. |

Databases covered, matching `database/init/01-init-databases.sql`:

`verdyx`, `verdyx_gateway`, `verdyx_users`, `verdyx_analysis`, `verdyx_bounty`, `verdyx_submissions`, `verdyx_consensus`, `verdyx_payments`, `verdyx_reputation`, `verdyx_notifications`.

A backup that only dumps `verdyx` is not a full backup.

## Restore

Preferred recovery is restore-from-backup, then start the service so `sqlx::migrate!` applies only migrations newer than the dump. Do not edit an applied migration file. Do not delete `_sqlx_migrations` rows unless the migration failed mid-flight and you have confirmed the schema matches the failure note in `docs/database/migrations.md`.

```bash
# Stop writers for the database you are restoring.
docker compose stop api-gateway analysis-engine

# Restore one timestamped backup produced by scripts/maintenance/backup.sh.
./scripts/maintenance/restore.sh --backup backups/<TIMESTAMP> --yes

# Start services. Each one migrates only its own database.
docker compose up -d api-gateway analysis-engine
```

Forward-fix when the bad migration only added objects and live writes must be kept: add a new migration, do not rewrite the old file. See `docs/database/rollback-strategy.md`.

## Restore practice

A restore was not run in this change. Connecting to Postgres was deferred until you approve a specific database. Recovery time is therefore not recorded. When you approve a disposable database, the practice steps are:

1. Note the start time.
2. Run `scripts/maintenance/backup.sh` against that database.
3. Drop one service database.
4. Run `restore.sh` for that backup.
5. Start the service and confirm `/health/ready` and `_sqlx_migrations.success = true`.
6. Record elapsed time in this file.

## Migration procedure

Supported path, and the only one:

1. Empty Postgres volume runs `database/init/01-init-databases.sql` once. That creates databases and extensions. It does not create tables.
2. Each service, on startup, runs `sqlx::migrate!("./migrations")` against its own `DATABASE_URL`. A failed migration returns an error and the process exits. Deployments must treat a non-zero service exit as a failed deploy and must not mark the instance healthy.
3. Do not apply `database/postgres/migrations/*.sql` or `database/schema.sql`. Those are the old single-database design. See `database/postgres/migrations/README.LEGACY.md`.

Clean environment: new volume, init script, then start services. Existing environment: start the new service binary; sqlx applies only pending versions. Never change a file whose version is already in `_sqlx_migrations`.

This session did not execute that procedure against a database.
