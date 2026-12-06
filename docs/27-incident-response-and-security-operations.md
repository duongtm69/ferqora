# 27 — Incident Response & Security Operations Runbooks

**Document ID:** `FERQORA-P5-27`  
**Scope:** 15 Production & Pilot Operational / Security Incident Runbooks  
**Authorization Policy:** Operators MUST explicitly authorize destructive recovery actions, credential rotations, or user revocations; no automated script performs unapproved destructive actions.  
**Date:** `2026-11-20`

---

## Common Response Phases (All Incidents)

1. **Detect & Triage:** Confirm alert via `/healthz`, `/readyz`, `ferqora doctor`, container logs, and PostgreSQL `audit_events`.
2. **Contain:** Isolate impacted credentials/services without destroying forensic evidence.
3. **Preserve Evidence:** Capture `docker compose logs`, `audit_events` rows, proxy access logs, and timestamps before rotating/restarting.
4. **Recover & Verify:** Restore service, rotate affected secrets, verify data integrity (`ferqora doctor`, financial conservation checks).
5. **Communicate & Escalate:** Notify store owner/pilot lead immediately on data/payment incidents; notify affected customers if PII or order integrity is impacted.
6. **Post-Incident Review (PIR):** Document root cause, timeline, detection gap, and preventive action within 5 business days.

---

## 1. API Outage
- **Detection:** `/healthz` or `/readyz` non-200; proxy `502`/`504`.
- **Containment & Evidence:** Capture `docker compose logs --tail=500 ferqora-api proxy`; check OOM kills (`docker inspect`).
- **Recovery:** Check `ferqora doctor`, verify PostgreSQL availability & schema `v10`, restart `ferqora-api`, or roll back to the previous compatible image digest (`docs/30-upgrade-and-rollback.md`).
- **Escalation:** Escalate if outage exceeds 15 minutes or indicates database corruption.

## 2. PostgreSQL Outage
- **Detection:** `/readyz` returns `503 DATABASE_UNAVAILABLE`; `pg_isready` fails.
- **Containment & Evidence:** Preserve `docker compose logs postgres`; check host disk space (`df -h`) and OOM logs before restarting.
- **Recovery:** Resolve disk/memory pressure; restart `postgres`; verify `ferqora doctor`; if data files are corrupted, restore latest verified backup (`docs/26-backup-restore-and-disaster-recovery.md`).
- **Data Integrity:** Verify `SELECT MAX(version) FROM schema_version;` and recent order/payment counts.

## 3. Worker / Queue Outage
- **Detection:** `ferqora doctor` reports `queue.outbox_backlog` growing (`pending >= 100` or `dead_lettered > 0`); expired inventory reservations not releasing.
- **Containment & Evidence:** Capture `docker compose logs ferqora-worker`; inspect `outbox_events WHERE dead_lettered_at IS NOT NULL`.
- **Recovery:** Restart `ferqora-worker`; replay dead-lettered events only after fixing root cause.

## 4. Webhook Outage or Delivery Backlog
- **Detection:** `ferqora doctor` reports `queue.webhook_deliveries` (`dead_lettered > 0` or `stale_processing > 0`); subscriptions auto-suspended after 10 failures.
- **Containment & Evidence:** Inspect `GET /api/v1/admin/webhooks/deliveries` (status codes, redacted error excerpts).
- **Recovery:** Confirm downstream extension endpoint HTTPS :443 availability; re-enable subscription if suspended; trigger `POST /api/v1/admin/webhooks/deliveries/{delivery_id}/redrive`.

## 5. Suspected Staff Account Compromise
- **Detection:** Unexpected logins or actions in `audit_events`; repeated `auth.login_failed` spikes.
- **Containment & Evidence:** Export `audit_events` for the user ID; revoke active staff sessions in Admin API / database (`sessions.revoked_at = now()`) with operator approval.
- **Recovery & Rotation:** Reset staff password, re-enroll TOTP MFA factor, invalidate recovery codes, audit all orders/refunds/apps touched during the compromise window.

## 6. Admin / Owner Account Compromise
- **Detection:** Unauthorized `apps.manage`, `refunds.approve`, `staff.manage`, or theme publish events in `audit_events`.
- **Containment & Evidence:** Immediately revoke all Owner sessions, freeze compromised apps (`PATCH /api/v1/admin/apps/{id}/status` → `revoked`), preserve full `audit_events` & proxy logs.
- **Recovery & Rotation:** Rotate `FERQORA_SESSION_SECRET` (invalidates all active sessions), reset Owner password + TOTP MFA, review all staff roles, API keys, webhook endpoints, and published themes.
- **Escalation:** Mandatory executive/legal notification if customer PII or financial state was exposed.

## 7. API-Key Compromise (`int_app_...` or `pk_live_...`)
- **Detection:** Unexpected `/api/v1/integrations/*` mutations or unknown caller IPs.
- **Containment & Evidence:** Revoke compromised extension app (`PATCH /api/v1/admin/apps/{id}/status` → `revoked`) or set `api_keys.revoked_at = now()`; preserve access logs.
- **Recovery & Rotation:** Re-install or mint a replacement scoped key with strict least privilege; audit inventory balances and fulfillments created since compromise.

## 8. Webhook-Secret Compromise (`whsec_...`)
- **Detection:** Secret exposure in logs/repos or spoofed deliveries accepted by extension.
- **Containment & Evidence:** Identify impacted subscription ID and extension app logs.
- **Recovery & Rotation:** Trigger `POST /api/v1/admin/webhooks/subscriptions/{id}/rotate-secret`, deploy new secret to extension, remove previous secret immediately once confirmed, and verify `401` on old signatures.

## 9. Stripe Credential Compromise
- **Detection:** Exposed `whsec_` webhook secret or Stripe API key.
- **Containment & Evidence:** Immediately roll the webhook signing secret / API key in Stripe Dashboard; preserve `provider_webhook_events` and `payment_transactions`.
- **Recovery & Rotation:** Update `FERQORA_STRIPE_WEBHOOK_SECRET` (mode-`0600` `.env` or secret mount), restart `ferqora-api`, reconcile every `payment_intents` & `payment_refunds` row against Stripe Dashboard.
- **Escalation:** Mandatory security & finance escalation.

## 10. Suspected Data Breach
- **Detection:** Unauthorized DB query, exposed backup, or confirmed exfiltration.
- **Containment & Evidence:** Isolate affected host/credentials immediately; preserve disk snapshots, PostgreSQL logs, `audit_events`, and proxy logs without overwriting.
- **Recovery & Escalation:** Engage incident lead and legal counsel immediately for statutory breach notification timelines (GDPR/CCPA/local law); rotate ALL cryptographic secrets (`POSTGRES_PASSWORD`, `FERQORA_MASTER_KEY` re-encryption plan, `FERQORA_SESSION_SECRET`, webhook & Stripe secrets).

## 11. Failed or Corrupted Backup
- **Detection:** `scheduled-backup.sh` exits non-zero or `backup-check.sh` reports `CHECKSUM_MISMATCH` / stale age (`> 26h`).
- **Containment & Evidence:** Retain last known-good backup (never delete); inspect disk space and PostgreSQL logs.
- **Recovery:** Resolve storage/connectivity fault, run `scheduled-backup.sh` manually, verify with `backup-check.sh` and `pg_restore --list`.

## 12. Failed Migration
- **Detection:** One-shot `migrate` service exits non-zero (`MIGRATION_CHECKSUM_MISMATCH` or SQL error); `ferqora-api` fails closed (`SCHEMA_VERSION_MISMATCH`).
- **Containment & Evidence:** Keep application stopped (do NOT bypass `FERQORA_RUN_MIGRATIONS_ON_STARTUP`); preserve `migrate` stdout/stderr and `schema_version` contents.
- **Recovery:** Because each migration runs inside a transaction, failed migrations roll back cleanly. Keep previous compatible application image running or restore pre-upgrade verified backup (`docs/30-upgrade-and-rollback.md`).

## 13. Disk Exhaustion
- **Detection:** `preflight.sh` / host monitoring `< 2 GiB` free or PostgreSQL `ENOSPC`.
- **Containment & Evidence:** Stop non-essential writes; check `docker system df`, container logs, and `/var/backups`.
- **Recovery:** Expand volume or prune obsolete Docker build caches/rotated logs (never delete the sole known-good DB backup); verify PostgreSQL health & `ferqora doctor`.

## 14. TLS Certificate Expiration
- **Detection:** Certificate expiry `< 14 days` or browser/client TLS errors.
- **Containment & Evidence:** Inspect cert chain (`openssl s_client -connect host:443`).
- **Recovery:** Renew certificate via ACME/CA, mount updated `fullchain.pem`/`privkey.pem`, reload reverse proxy (`nginx -s reload`), verify TLS 1.2/1.3 & HSTS.

## 15. Container Image Vulnerability
- **Detection:** Scheduled CI Trivy scan (`ci.yml`) or security advisory reports HIGH/CRITICAL CVE in base image or dependency.
- **Containment & Evidence:** Identify affected pinned image digest from `release-manifest.json` and `sbom-cyclonedx-1.5.json`.
- **Recovery:** Rebuild with patched pinned base-image digest / updated lockfile, run full CI + verification, deploy via safe upgrade runbook (`docs/30-upgrade-and-rollback.md`).
