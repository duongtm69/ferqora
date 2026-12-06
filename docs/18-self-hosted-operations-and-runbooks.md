# 18 — FERQORA Self-Hosted Community Edition Operations, Installation & Disaster Recovery Runbook

**Document ID:** `FERQORA-P5-18`  
**Scope:** Self-Hosted Community Edition (`deploy/compose/docker-compose.yml` + `ferqora` CLI)  
**Database:** PostgreSQL 16 (Schema `v10`, forward-only `MigrationRunner`)  
**Runtime Stack:** `postgres` + `migrate` + `ferqora-api` + `ferqora-worker` + `admin` + `storefront` + `proxy`

---

## 1. Deployment Architecture & Network Topology

```mermaid
flowchart LR
  Client["Customer / Merchant Browser (HTTPS/HTTP)"] --> Proxy["proxy (nginx:alpine, non-root, port 8080)"]
  subgraph Private["ferqora_internal (internal: true)"]
    Proxy -->|"/api/*, /healthz, /readyz"| API["ferqora-api (non-root 10001)"]
    Proxy -->|"/admin/*"| Admin["admin (static SPA, non-root 101)"]
    Proxy -->|"/* + /storefront-config.json"| SF["storefront (static SPA + atomic config, non-root 101)"]
    Migrate["migrate (one-shot ferqora migrate)"] --> PG["postgres:16-alpine (pgdata volume)"]
    API --> PG
    Worker["ferqora-worker (non-root 10001)"] --> PG
  end
  Worker -->|"ferqora_egress (SSRF-pinned webhooks)"| Ext["External Webhook Endpoints"]
```

- **PostgreSQL (`postgres`)** is bound strictly to `ferqora_internal` and NEVER exposed to the host by default.
- **`proxy`** is the sole externally published service (`${FERQORA_HTTP_BIND:-0.0.0.0}:${FERQORA_HTTP_PORT:-8080}`).
- For local developer inspection only, pass `-f deploy/compose/docker-compose.dev.yml` to bind Postgres/API on `127.0.0.1`.

---

## 2. Clean-Room Self-Hosted Installation Workflow

### Option A — Interactive or Non-Interactive Installer
```bash
# Interactive setup (generates chmod 600 .env with OpenSSL secrets, builds & starts stack)
./scripts/install-self-hosted.sh

# Non-interactive automation
./scripts/install-self-hosted.sh --non-interactive --domain=shop.example.com --port=8080 --store-name="My Store" --currency=USD
```

### Option B — Manual Reproducible Steps
1. Copy `.env.example` to `.env` (`umask 077 && cp .env.example .env && chmod 600 .env`).
2. Populate strong random values for `POSTGRES_PASSWORD`, `FERQORA_MASTER_KEY` (`openssl rand -hex 32`), `FERQORA_SESSION_SECRET` (`openssl rand -hex 32`), and `FERQORA_STRIPE_WEBHOOK_SECRET`.
3. Validate Compose config: `docker compose -f deploy/compose/docker-compose.yml config --quiet`.
4. Build and start the stack: `docker compose -f deploy/compose/docker-compose.yml up -d --build`.
   - `postgres` becomes healthy -> one-shot `migrate` runs `ferqora migrate` (`v1 -> v10`) and exits `0` -> `ferqora-api` and `ferqora-worker` verify `schema_version == 10` before serving -> `admin`, `storefront`, and `proxy` start.
5. Run readiness doctor:
   ```bash
   docker compose -f deploy/compose/docker-compose.yml exec -T ferqora-api \
     ferqora doctor --api-url http://127.0.0.1:8080/readyz
   ```
6. Bootstrap initial Owner Admin + Storefront Publishable Key (NEVER pass password on CLI args):
   ```bash
   FERQORA_BOOTSTRAP_ADMIN_PASSWORD='<strong-owner-password>' \
     docker compose -f deploy/compose/docker-compose.yml exec -T \
     -e FERQORA_BOOTSTRAP_ADMIN_PASSWORD ferqora-api \
     ferqora bootstrap-admin \
       --store-slug my-store \
       --store-name "My Store" \
       --email owner@example.com \
       --full-name "Store Owner" \
       --currency USD \
       --create-publishable-key
   ```
7. Store the returned `storefront_publishable_key` in `FERQORA_PUBLIC_PUBLISHABLE_KEY` in `.env`, then recreate `storefront`:
   ```bash
   docker compose -f deploy/compose/docker-compose.yml up -d storefront
   ```
8. Enroll the returned `totp_secret_base32` into an RFC 6238 authenticator app, save the 8 one-time recovery codes offline, sign in at `/admin/`, publish a theme (e.g. `themes/starter`), and create your first active product.

---

## 3. Store Domain, TLS & Reverse Proxy Policy

- FERQORA resolves the storefront tenant via `X-Ferqora-Publishable-Key` configured in `FERQORA_PUBLIC_PUBLISHABLE_KEY` and served cleanly via `/storefront-config.json` (`Cache-Control: no-cache, no-store, must-revalidate`).
- Multi-domain custom-host auto-provisioning is NOT claimed in Community Edition; each self-hosted deployment binds its primary public domain in `FERQORA_PUBLIC_DOMAIN` and `FERQORA_CORS_ALLOWED_ORIGINS`.
- For public production HTTPS, terminate TLS 1.2/1.3 using `deploy/compose/nginx/proxy-tls.conf.example` (or an upstream Caddy/load balancer) with HSTS enabled (`max-age=63072000; includeSubDomains; preload`).

---

## 4. Backup, Restore & Disaster Recovery Runbook

### 4.1 Backup (`ferqora backup`)
- Backups use custom-format `pg_dump --format=custom --no-owner`, pass credentials via `PGPASSWORD` env (never CLI args), verify archive TOC via `pg_restore --list`, enforce `0600` file permissions, and emit a `.sha256` checksum sidecar.
- **Secret Exclusion Policy:** Never store `.env`, `FERQORA_MASTER_KEY`, or `FERQORA_SESSION_SECRET` inside the same backup bucket as PostgreSQL dumps. Store encryption keys in a separate offline/KMS vault!

```bash
docker compose -f deploy/compose/docker-compose.yml exec -T ferqora-api \
  ferqora backup --output /tmp/ferqora_backup_$(date +%Y%m%d).dump --json
```

### 4.2 Restore (`ferqora restore`)
- Restores require explicit `--confirm-restore <target_db_name>` matching the `DATABASE_URL` target database, automatically verify the `.sha256` sidecar, run `pg_restore --clean --if-exists --no-owner`, and verify post-restore `schema_version` + `stores`/`products`/`orders` row counts.
- Always test restore into a disposable database first before restoring production.

```bash
ferqora restore --input /path/to/backup.dump --confirm-restore ferqora_restore_test --json
```

---

## 5. Upgrade & Forward-Fix Policy

1. **Always take a verified `ferqora backup` before upgrading.**
2. Pull the new release tag / source commit and rebuild images (`docker compose -f deploy/compose/docker-compose.yml build`).
3. Run `docker compose -f deploy/compose/docker-compose.yml up -d`: the `migrate` service applies any pending `.up.sql` migrations transactionally and verifies SHA-256 checksums of all previously applied migrations.
4. **Interrupted Upgrade Recovery:** Because every migration executes inside a single PostgreSQL transaction together with its `schema_version` insert, an interrupted migration rolls back atomically and retries cleanly on the next `ferqora migrate`.
5. **No Destructive Rollback in Production:** `.down.sql` scripts exist strictly for CI/dev smoke testing and can drop data. Production recovery from a faulty release MUST use a verified pre-upgrade backup restore OR a forward-fix `.up.sql` migration.

---

## 6. Secret Rotation Policy

- **Webhook Subscription Secrets:** Rotate with zero downtime via `POST /api/v1/admin/webhooks/subscriptions/{id}/rotate-secret` (dual-signature grace period).
- **Session Secret (`FERQORA_SESSION_SECRET`):** Updating invalidates active staff sessions cleanly (staff re-authenticates with password + TOTP MFA).
- **Master Key (`FERQORA_MASTER_KEY`):** Protects `FQMF2` ChaCha20-Poly1305 encrypted MFA secrets and webhook secrets; back up prior key versions before key-version rotation.
