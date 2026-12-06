# FERQORA Self-Hosted Community Edition — Installation, Mirror, Operations & DR Guide

- **Applies to:** FERQORA Self-Hosted Apache-2.0 Community Edition (`v0.5.14` engineering candidate)
- **Operating Model:** Merchant-operated self-hosted commerce; merchant remains sole Seller of Record and brings their own payment processor (BYO Stripe or manual payments).
- **Supported Architectures:** `linux/amd64` (`x86_64`) and `linux/arm64` (`aarch64`).

---

## 1. Prerequisites

| Tool | Minimum Version | Purpose |
|---|---|---|
| Rust toolchain (`cargo`, `rustc`) | `1.89.0` (`MSRV`) | Native API/worker/CLI build & tests |
| PostgreSQL | `16.x` | Primary relational database (Schema `v18`) |
| Node.js & npm | `20.x+` (`24.x` for native TS SDK test runner) | Admin SPA, Storefront SPA & SDK builds |
| Docker Engine + Buildx + Compose v2 | Docker `24+` | Reproducible container builds & Compose stack |
| Python + OpenSSL | Python `3.11+`, OpenSSL `3.x` | Portable immutable APK mirror bootstrap & verification |

---

## 2. Portable Immutable Alpine APK Mirror (Required for Container Builds)

All five production Dockerfiles (`Dockerfile.{api,worker,admin,storefront,proxy}`) intentionally enforce **zero rolling Alpine CDN fallback** (`dl-cdn.alpinelinux.org` is rejected) and verify installed packages against official Alpine RSA keys (`/etc/apk/keys/*.rsa.pub`) and `deploy/compose/apk-mirror-manifest.json`.

### Option A — Merchant-Operated Local Immutable Mirror (Recommended for Self-Hosters)

Bootstrap and serve a verified local snapshot with zero dependency on any private FERQORA infrastructure:

```bash
# 1. Fetch all 84 pinned dual-arch artifacts & verify every SHA-256 + Alpine RSA signature
python3 scripts/bootstrap_local_apk_mirror.py fetch-and-verify \
  --out-dir ./local-apk-mirror \
  --upstream-base https://dl-cdn.alpinelinux.org/alpine \
  --report-out ./local-apk-mirror/bootstrap-report.json

# 2. Serve the verified snapshot read-only (manifest-allowlisted, fail-closed on tamper)
python3 scripts/bootstrap_local_apk_mirror.py serve \
  --mirror-dir ./local-apk-mirror \
  --host 127.0.0.1 --port 18080
```

> **Note on Optional Local TLS:** Pass `--tls-cert <cert.pem> --tls-key <key.pem>` to `serve` to expose the local mirror over TLS 1.2+. Even over loopback HTTP during local Docker builds, `apk` cryptographically verifies every `APKINDEX.tar.gz` and `.apk` against official Alpine RSA public keys inside the pinned base image (`--allow-untrusted` is strictly forbidden).

When running `docker compose build` or `docker buildx build`, pass:
```bash
export APK_REPOSITORY_BASE="http://host.docker.internal:18080"
```

### Option B — Operator-Supplied Immutable HTTPS Mirror (Recommended for Production / CI)

Host your verified `./local-apk-mirror` directory on immutable object storage (e.g., S3/R2/MinIO with Object Lock) behind HTTPS TLS 1.2+ preserving this exact directory layout:

```text
<APK_REPOSITORY_BASE>/
  apk-mirror-manifest.json
  v3.20/{main,community}/{x86_64,aarch64}/{APKINDEX.tar.gz,*.apk}
  v3.24/{main,community}/{x86_64,aarch64}/{APKINDEX.tar.gz,*.apk}
```

Verify your hosted HTTPS mirror round-trip before building:
```bash
python3 scripts/verify_apk_mirror.py verify-https-mirror \
  --base-url "https://your-mirror.example.com/snapshots/<id>" \
  --manifest deploy/compose/apk-mirror-manifest.json \
  --alpine-keys-dir ./alpine-keys
```

---

## 3. Configuration Reference (Required Environment Variables)

Create an operator-local `.env` (mode `0600`, NEVER commit to Git):

| Variable | Required | Description |
|---|---|---|
| `DATABASE_URL` | Yes | PostgreSQL 16 connection string (derived in Compose from `POSTGRES_*`) |
| `POSTGRES_PASSWORD` | Yes (Compose) | Strong database admin password (`>= 16` chars) |
| `POSTGRES_RUNTIME_USER` / `POSTGRES_RUNTIME_PASSWORD` | Yes (Compose) | Least-privilege runtime DB role credentials |
| `FERQORA_ENV` | Yes | `development`, `staging`, or `production` |
| `FERQORA_MASTER_KEY` | Yes | High-entropy 32-byte key (`openssl rand -hex 32`) for sensitive field encryption |
| `FERQORA_SESSION_SECRET` | Yes | High-entropy 32-byte session signing secret (`openssl rand -hex 32`) |
| `FERQORA_STRIPE_WEBHOOK_SECRET` | Yes (Compose) | Operator's own Stripe webhook endpoint signing secret (placeholder allowed only when Stripe is disabled) |
| `APK_REPOSITORY_BASE` | Yes (Docker build) | Local bootstrapped mirror or operator immutable HTTPS mirror |
| `STRIPE_SECRET_KEY` | Optional (BYO Stripe) | Operator's own Stripe Test (`sk_test_`) or Live (`rk_live_`) credentials stored outside Git/CI |

---

## 4. Database Initialization, Migrations & Initial Store Bootstrap

```bash
# Apply all deterministic up migrations (v1..v18)
cargo run --locked --bin ferqora -- migrate

# Verify health and readiness once API is running
curl -sf http://127.0.0.1:8080/healthz
curl -sf http://127.0.0.1:8080/readyz
```

- All 249 ISO markets initialize in fail-closed `pending_review` state (`0` activated automatically); operators explicitly configure their store's currency, shipping, and tax rules via the Admin API/UI.

---

## 5. Encrypted Backup, Verification & Clean-Database Restore

FERQORA provides AEAD encrypted backups (`ferqora.backup.envelope.v2`) via `deploy/pilot/scripts/`:

```bash
# 1. Create a mode-0600 backup encryption key (>= 32 bytes, stored outside Git)
openssl rand -hex 32 > /tmp/ferqora-backup.key && chmod 0600 /tmp/ferqora-backup.key

# 2. Create a PostgreSQL dump and seal it with ferqora.backup.envelope.v2 (Encrypt-then-MAC)
pg_dump --format=custom --no-owner --no-privileges "$DATABASE_URL" > /tmp/ferqora.dump
bash deploy/pilot/scripts/encrypt-and-verify-backup.sh seal /tmp/ferqora.dump /tmp/ferqora-backup.key /tmp/sealed-backups

# 3. Verify encrypted envelope & unseal for clean-database restore rehearsal
bash deploy/pilot/scripts/encrypt-and-verify-backup.sh verify /tmp/sealed-backups/ferqora.dump.enc /tmp/ferqora-backup.key
bash deploy/pilot/scripts/encrypt-and-verify-backup.sh unseal /tmp/sealed-backups/ferqora.dump.enc /tmp/ferqora-backup.key /tmp/ferqora-restored.dump
createdb ferqora_restore_verify
pg_restore --no-owner --no-privileges --dbname=ferqora_restore_verify /tmp/ferqora-restored.dump
psql ferqora_restore_verify -c "SELECT MAX(version) FROM schema_version;"
```

For production Tier B reliability targets (`RPO <= 15m`, `RTO <= 60m`), enable PostgreSQL 16 continuous WAL archiving (`wal_level=replica`, `archive_mode=on`, `archive_timeout=300`) with encrypted offsite WAL storage (see `docs/05-security-operations.md`).

---

## 6. Upgrade & Rollback Procedure

1. **Before upgrading:** Take and verify a fresh encrypted backup + record current `schema_version` and running container image digests.
2. **Upgrade:** Pull/build the new verified release, run `ferqora migrate`, roll `ferqora-api` and `ferqora-worker`, verify `/readyz` and synthetic checkout.
3. **Rollback:** Stop writes via reverse proxy maintenance page, roll containers back to prior immutable digest, and if a schema rollback is required, restore from the pre-upgrade encrypted backup (or run verified down migration `db/migrations/NNNN_*.down.sql` in non-destructive cases) and verify `/readyz`.

---

## 7. Troubleshooting & FAQ

- **`FAIL: explicit APK_REPOSITORY_BASE build-arg is required`:** Run `scripts/bootstrap_local_apk_mirror.py` (Section 2) and export `APK_REPOSITORY_BASE`.
- **`SHA256_MISMATCH` during mirror bootstrap:** Upstream Alpine may have rotated a rolling package version; check `deploy/compose/apk-mirror-manifest.json` or supply an archived snapshot mirror containing the exact pinned version.
- **Node test runner fails on `@ferqora/sdk`:** `@ferqora/sdk` tests use Node 24's native TypeScript stripping (`node@24+`). Use Node 24 for `@ferqora/sdk` tests; `tsc --noEmit` and Admin/Storefront Vite builds work on Node 20+.
