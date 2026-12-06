# 30 — Upgrade & Rollback Runbook

**Document ID:** `FERQORA-P5-30`  
**Migration Policy:** Strictly forward-only (`MigrationRunner` with SHA-256 checksum verification; `.down.sql` is NEVER executed automatically in production)  
**Date:** `2026-11-20`

---

## 1. Pre-Upgrade Checklist

1. **Verify Release Artifacts:** Run `scripts/verify-release-artifacts.sh` against the target release (`docs/25-release-verification.md`) and record exact target image digests (`@sha256:...`).
2. **Record Current Retained Image Digests (for Application Rollback):**
   ```bash
   docker compose --env-file deploy/pilot/.env \
     -f deploy/compose/docker-compose.yml -f deploy/pilot/docker-compose.pilot.yml \
     -p ferqora-pilot images --digests
   ```
3. **Run Pre-Upgrade Health Check:**
   ```bash
   bash deploy/pilot/scripts/verify-deployment.sh deploy/pilot/.env ferqora-pilot
   ```
4. **Take Mandatory Verified Pre-Upgrade Backup:**
   ```bash
   bash deploy/pilot/scripts/scheduled-backup.sh deploy/pilot/.env /var/backups/ferqora-pilot ferqora-pilot
   bash deploy/pilot/scripts/backup-check.sh /var/backups/ferqora-pilot 1
   ```
5. **Inspect Release Notes & Schema Compatibility:** Check `release-manifest.json` → `compatibility.database_schema_version` and `supported_upgrade_from`.

---

## 2. Safe Forward Upgrade Procedure

```bash
# 1. Stop API and worker cleanly (prevents mixed-version writes during schema migration)
docker compose --env-file deploy/pilot/.env \
  -f deploy/compose/docker-compose.yml -f deploy/pilot/docker-compose.pilot.yml \
  -p ferqora-pilot stop ferqora-api ferqora-worker

# 2. Execute one-shot forward migration (`ferqora migrate`)
docker compose --env-file deploy/pilot/.env \
  -f deploy/compose/docker-compose.yml -f deploy/pilot/docker-compose.pilot.yml \
  -p ferqora-pilot run --rm migrate

# 3. Start updated API, worker, admin, storefront, and proxy together (no mixed API/worker versions)
docker compose --env-file deploy/pilot/.env \
  -f deploy/compose/docker-compose.yml -f deploy/pilot/docker-compose.pilot.yml \
  -p ferqora-pilot up -d --wait

# 4. Run post-upgrade verification
bash deploy/pilot/scripts/verify-deployment.sh deploy/pilot/.env ferqora-pilot
```

---

## 3. Application Rollback vs. Database Recovery

### Case A — Same Schema Version (Schema-Compatible Application Rollback)
If no new database migration was applied (or the new migration is purely additive and verified backward-compatible):
1. Stop `ferqora-api` and `ferqora-worker` together (prevent mixed API/worker versions).
2. Pin the previously retained `@sha256:...` image digests for `ferqora-api`, `ferqora-worker`, `admin`, and `storefront`.
3. Recreate containers (`docker compose ... up -d --force-recreate --wait`).
4. Verify `/readyz` (`200`), `ferqora doctor`, and representative Storefront/Admin reads.

### Case B — Incompatible Schema Change Already Applied (Database Recovery)
FERQORA **never** executes destructive `.down.sql` scripts on a live database. If an upgrade applied an incompatible schema change and cannot be fixed forward cleanly:
1. Enter maintenance mode: stop `proxy`, `ferqora-api`, and `ferqora-worker` immediately so no further orders are accepted.
2. Restore the verified pre-upgrade backup taken in Step 1 into a clean database using `ferqora restore --input <pre_upgrade.dump> --confirm-restore <db_name>`.
3. Start the previously retained compatible application image digests against the restored database.
4. Run `verify-deployment.sh` and reconcile any transactions during the maintenance window.

> **Fail-Closed Protection:** Both `ferqora-api` and `ferqora-worker` verify `current_version == LATEST_SCHEMA_VERSION` on startup when `FERQORA_RUN_MIGRATIONS_ON_STARTUP=false`, preventing an incompatible binary from silently operating on a mismatched database schema.
