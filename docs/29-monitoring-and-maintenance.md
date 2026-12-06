# 29 — Operational Monitoring, Logging & Maintenance Guide

**Document ID:** `FERQORA-P5-29`  
**Model:** Low-cost, zero-paid-dependency self-hosted observability  
**Date:** `2026-11-20`

---

## 1. Health & Readiness Endpoints

| Endpoint | Exposure | Behavior | Security Guarantee |
|---|---|---|---|
| `GET /healthz` | Public (via `proxy`) | Returns `200 {"status":"ok","service":"ferqora-api","version":"0.1.0"}` (process liveness) | Zero secrets, zero DB info |
| `GET /readyz` | Public (via `proxy`) | Executes `SELECT 1` + checks `schema_version >= 10`; returns `200 {"status":"ready","schema_version":10}` or `503` | Fails closed on DB outage or schema behind; zero credentials leaked |
| `ferqora doctor --json` | **Host operator CLI only** (never public HTTP) | Checks config, PG16 connectivity, schema `v10`, migration SHA-256 checksums, `queue.outbox_backlog`, `queue.webhook_deliveries`, and `/readyz` | Redacts all secrets via `RedactedSecret` |

---

## 2. Structured Logging & Secret Redaction Policy

- Services log to `stdout`/`stderr` (captured by Docker JSON-file log driver with rotation recommended in host `/etc/docker/daemon.json`).
- Every HTTP request carries `X-Request-Id` and `X-Correlation-Id` in responses and `audit_events`.
- **Forbidden in logs:** passwords, bearer/session tokens, `int_app_` API keys, `whsec_` webhook secrets, `FERQORA_MASTER_KEY`, `DATABASE_URL` passwords, card numbers/CVV, raw guest lookup tokens.
- Verified by unit & E2E tests: `RedactedSecret` (`crates/ferqora-observability`), `api_config_validates_secrets_cors_and_production_guards`, `cli_parses_postgres_urls_and_validates_production_secrets_and_file_mounts`, `FerqoraExtensionClient` redaction, and `developer_ecosystem_e2e.py` (`D08`).

---

## 3. Operational Measurements & Initial Thresholds

> **Baseline Disclosure:** Measured latencies come from the local private pilot test harness (`reports/phase-5/pilot-e2e-metrics.json`); operators MUST recalibrate thresholds after observing real pilot host CPU/storage characteristics.

| Signal | How Operator Measures It | Initial Warning / Critical Threshold |
|---|---|---|
| API Availability | `curl -fsS http://127.0.0.1:18080/readyz` (every 30s) | Critical: 2 consecutive non-200 checks |
| Database Connectivity & Pool | `/readyz` + `SELECT count(*) FROM pg_stat_activity WHERE datname='ferqora_pilot'` | Warning: > 75% of `FERQORA_DB_MAX_CONNECTIONS` (15/20) |
| Worker Outbox Queue | `ferqora doctor --json` → `queue.outbox_backlog` | Warning: `pending >= 100` or `dead_lettered > 0` |
| Webhook Deliveries | `ferqora doctor --json` → `queue.webhook_deliveries` | Warning: `dead_lettered > 0` or `stale_processing > 0` |
| Checkout / 5xx Error Rate | Reverse proxy `access_log` HTTP `5xx` count | Warning: > 1% 5xx over 5 minutes |
| Auth Brute-Force Spikes | Nginx `429` on `/api/v1/admin/auth/` + `audit_events` `auth.login_failed` | Warning: > 20 failed logins in 10 minutes |
| Disk Capacity | `df -Pk` on PostgreSQL & backup volumes | Warning: < 20% free; Critical: < 10% free (`< 2 GiB`) |
| Backup Freshness & Integrity | `deploy/pilot/scripts/backup-check.sh /var/backups/ferqora-pilot 26` | Critical: non-zero exit (stale > 26h or checksum mismatch) |
| TLS Certificate Expiry | `openssl x509 -enddate` on mounted cert (when TLS enabled) | Warning: < 30 days; Critical: < 14 days |

**Automated Alert Delivery Status:** `NOT CONFIGURED` by default in Community Edition. Operators integrate `verify-deployment.sh`, `ferqora doctor --json`, and `backup-check.sh` exit codes with their preferred monitoring stack (cron mail, Uptime Kuma, Prometheus blackbox exporter, or Healthchecks.io).

---

## 4. Routine Maintenance Schedule

- **Daily:** Automated `scheduled-backup.sh` + `backup-check.sh` + `ferqora doctor --json`.
- **Weekly:** Inspect `audit_events` for privileged actions, check `dead_lettered` outbox/webhook queues, review Trivy/CI security scans.
- **Monthly:** Execute an isolated DR restore drill (`docs/26-backup-restore-and-disaster-recovery.md`) and verify TLS cert renewal.
