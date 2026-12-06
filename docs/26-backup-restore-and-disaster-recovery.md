# 26 — Backup, Restore & Disaster Recovery Guide

**Document ID:** `FERQORA-P5-26`  
**Tools:** `ferqora backup`, `ferqora restore`, `deploy/pilot/scripts/scheduled-backup.sh`, `deploy/pilot/scripts/backup-check.sh`  
**Date:** `2026-11-20`

---

## 1. Backup Policy

| Control | Standard Policy |
|---|---|
| **Format** | PostgreSQL custom archive (`pg_dump --format=custom`) generated exclusively by `ferqora backup` |
| **Integrity** | Immediate `pg_restore --list` TOC verification + `.sha256` sidecar generated atomically |
| **Permissions** | Host backup directory `chmod 700`; dump & `.sha256` files `chmod 600` |
| **Frequency** | Daily automated backup (e.g., `02:15 UTC`) + mandatory pre-upgrade manual backup |
| **Retention** | Keep `14` daily backups by default (`RETENTION_KEEP=14`); **never** delete the last known-good backup |
| **Naming** | `ferqora_pilot_YYYYMMDD_HHMMSS.dump` + `.dump.sha256` |
| **Off-Host Storage** | Copy verified archives to a separate host/region object store (e.g., encrypted S3/B2 bucket with versioning/Object Lock) |
| **Encryption at Rest** | Use audited external tooling (`age` or `gpg` + encrypted volume/SSE-KMS) before off-host upload; never implement custom cryptography. Note: local `.dump` files written by `ferqora backup` are **unencrypted** on disk unless encrypted by host storage or an explicit `age`/`gpg` wrapper. |
| **Restore Authorization** | `ferqora restore` requires explicit `--confirm-restore <exact_target_db_name>` and fails closed on mismatch or checksum drift |

---

## 2. Scheduled Backup Automation

Install a host cron entry or systemd timer running `deploy/pilot/scripts/scheduled-backup.sh`:

```cron
15 2 * * * /opt/ferqora/deploy/pilot/scripts/scheduled-backup.sh /opt/ferqora/deploy/pilot/.env /var/backups/ferqora-pilot ferqora-pilot >> /var/log/ferqora-backup.log 2>&1
30 3 * * * /opt/ferqora/deploy/pilot/scripts/backup-check.sh /var/backups/ferqora-pilot 26 >> /var/log/ferqora-backup.log 2>&1
```

Safety features built into `scheduled-backup.sh`:
- Atomic `mkdir` lock prevents overlapping backup runs.
- Free disk check (`MIN_FREE_KIB=524288` / 512 MiB minimum) fails fast before filling root storage.
- Verifies `.sha256` checksum on the host after extracting from the container; removes corrupt artifacts on mismatch and exits non-zero.
- Prunes old dumps only after the new backup is verified and never deletes the sole remaining backup.

---

## 3. Isolated Disaster Recovery Restore Drill Procedure

Never assume a backup is usable until restored into an isolated database and validated through a live API instance:

1. **Create an isolated target database:**
   ```bash
   docker compose --env-file deploy/pilot/.env \
     -f deploy/compose/docker-compose.yml -f deploy/pilot/docker-compose.pilot.yml \
     -p ferqora-pilot exec -T postgres createdb -U ferqora_pilot ferqora_pilot_dr_verify
   ```
2. **Restore with checksum verification & confirmation guard:**
   ```bash
   docker compose --env-file deploy/pilot/.env \
     -f deploy/compose/docker-compose.yml -f deploy/pilot/docker-compose.pilot.yml \
     -p ferqora-pilot exec -T \
     -e "DATABASE_URL=postgres://ferqora_pilot:${POSTGRES_PASSWORD}@postgres:5432/ferqora_pilot_dr_verify" \
     ferqora-api /usr/local/bin/ferqora restore \
       --input /tmp/restore.dump \
       --confirm-restore ferqora_pilot_dr_verify --json
   ```
3. **Boot an isolated `ferqora-api` container connected ONLY to `ferqora_pilot_dr_verify`**, confirm `/readyz` returns `200` (`schema_version=10`), and verify representative products, orders, and financial statuses match the pre-backup snapshot.
4. **Drop the temporary verification container and database** once the drill record is captured.

---

## 4. RPO & RTO Guidance

- **RPO (Recovery Point Objective):** Bounded by backup cadence (e.g., `<= 24h` for daily `pg_dump`, or `<= 1h` for hourly `pg_dump`; continuous WAL archiving/PITR is optional for stricter RPO).
- **RTO (Recovery Time Objective):** Sum of host/DB provisioning + archive download + `ferqora restore` + container startup + `/readyz` verification.
- See `reports/phase-5/P5-03-disaster-recovery-drill.md` for actual measured test-environment timings (not a production SLA).
