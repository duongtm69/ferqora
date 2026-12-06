# 28 — Private Pilot Deployment & Operator Onboarding Guide

**Document ID:** `FERQORA-P5-28`  
**Deployment Overlay:** `deploy/pilot/docker-compose.pilot.yml` (extends `deploy/compose/docker-compose.yml`)  
**Date:** `2026-11-20`

---

## 1. 15-Step Private Pilot Onboarding Workflow

1. **Verify Host Prerequisites:** Linux/macOS host, Docker Engine `>= 24`, Docker Compose `v2`, `>= 2 vCPU`, `>= 4 GiB RAM`, `>= 20 GiB` SSD storage, dedicated backup storage.
2. **Prepare Isolated Pilot Configuration:**
   ```bash
   cp deploy/pilot/pilot.env.example deploy/pilot/.env
   chmod 600 deploy/pilot/.env
   # Populate high-entropy POSTGRES_PASSWORD, FERQORA_MASTER_KEY, FERQORA_SESSION_SECRET,
   # and Stripe TEST-MODE FERQORA_STRIPE_WEBHOOK_SECRET. Never commit deploy/pilot/.env.
   ```
3. **Run Preflight Validation:**
   ```bash
   bash deploy/pilot/scripts/preflight.sh deploy/pilot/.env
   ```
4. **Start the 7-Service Isolated Pilot Stack:**
   ```bash
   docker compose --env-file deploy/pilot/.env \
     -f deploy/compose/docker-compose.yml \
     -f deploy/pilot/docker-compose.pilot.yml \
     -p ferqora-pilot up -d --build --wait
   ```
5. **Confirm Forward Migrations (`v1 -> v10`):** Verify `migrate` container exited `0` before `ferqora-api` and `ferqora-worker` started.
6. **Bootstrap Initial Owner & Storefront Key (One-Time):**
   ```bash
   FERQORA_BOOTSTRAP_ADMIN_PASSWORD="<STRONG_OWNER_PASSWORD>" \
   docker compose --env-file deploy/pilot/.env \
     -f deploy/compose/docker-compose.yml -f deploy/pilot/docker-compose.pilot.yml \
     -p ferqora-pilot exec -T -e FERQORA_BOOTSTRAP_ADMIN_PASSWORD ferqora-api \
     /usr/local/bin/ferqora bootstrap-admin \
       --store-slug "<pilot-slug>" --store-name "<Pilot Store Name>" \
       --email "<owner@domain>" --full-name "<Owner Name>" \
       --currency USD --create-publishable-key
   ```
7. **Complete TOTP MFA Enrollment:** Save `totp_secret_base32` and recovery codes in the operator password manager; log into `/admin/` and verify MFA.
8. **Apply Storefront Publishable Key:** Set `FERQORA_PUBLIC_PUBLISHABLE_KEY=pk_live_...` in `deploy/pilot/.env` and run `docker compose ... up -d --force-recreate storefront`.
9. **Configure Real Persisted Store Settings:** Configure store metadata, categories, real pilot products/variants, inventory balances, and publish a validated theme (`themes/starter` or custom theme).
10. **Configure Shipping, Tax & Approved Test Payments:** Create explicit shipping zones/methods/rates, configure tax zones/rules ONLY after independent tax review, and keep payments strictly in Stripe **TEST MODE** or `manual_v1` until `EXT-STRIPE-LIVE-01` closes.
11. **Configure Staff Permissions:** Assign least-privilege roles (`CatalogManager`, `OrderFulfillmentStaff`, `FinanceAuditor`, `SupportAgent`) — never share Owner credentials.
12. **Configure TLS / Private Access (When Staging Host Exists):** Terminate TLS 1.2/1.3 using `deploy/compose/nginx/proxy-tls.conf.example` or an upstream VPN/reverse proxy; keep `X-Robots-Tag: noindex, nofollow`.
13. **Verify Health, Readiness & Security Boundaries:**
    ```bash
    bash deploy/pilot/scripts/verify-deployment.sh deploy/pilot/.env ferqora-pilot
    ```
14. **Run Automated Backup & Restore Verification:**
    ```bash
    bash deploy/pilot/scripts/scheduled-backup.sh deploy/pilot/.env /var/backups/ferqora-pilot ferqora-pilot
    bash deploy/pilot/scripts/backup-check.sh /var/backups/ferqora-pilot 26
    ```
15. **Produce Pilot Handover Record:** Record verified image digests, backup schedule, incident contacts, and explicit external blocker sign-off status.

---

## 2. Pilot Readiness Checklist (Honest Current Status)

| Item | Status | Evidence / Notes |
|---|:---:|---|
| Host OS, Docker & Storage preflight (`preflight.sh`) | **PASS** | Verified in `pilot_readiness_e2e.py` (`P01`) |
| Network isolation & private PostgreSQL (zero host ports) | **PASS** | Verified by `verify-deployment.sh` (`P01`) |
| Database migrations `v1 -> v10` & checksum guard | **PASS** | Verified in `P01`, `P06`, and `self_hosted_installation_e2e.py` |
| Admin bootstrap, TOTP MFA & Step-Up MFA enforcement | **PASS** | Verified in `P02` & `P04` |
| Staff RBAC & cross-store tenant isolation | **PASS** | Verified across `99/99` Rust tests & `P02` |
| Storefront discovery, cart, quote, checkout, fulfill, refund | **PASS** | Verified in isolated test tenant (`P03`, `P04`) |
| Automated locked backup & isolated DR restore drill | **PASS** | Verified in `P05` (`P5-03-disaster-recovery-drill.md`) |
| Upgrade (`v9 -> v10`) & compatible app rollback | **PASS** | Verified in `P06` |
| External TLS certificate provisioning (staging/pilot domain) | **NOT CONFIGURED** | Template ready (`proxy-tls.conf.example`); requires pilot domain & CA |
| Automated external alerting (PagerDuty/Slack/Email) | **NOT CONFIGURED** | Operator hook points documented in `docs/29-monitoring-and-maintenance.md` |
| Transactional customer email / SMTP notifications | **NOT APPLICABLE** | Not implemented in Community Edition core (handled via external extensions) |
| Remote GitHub CI & signed release provenance (`REMOTE-CI-01`) | **BLOCK** | No Git remote configured yet; workflows validated locally only |
| Live Stripe merchant credentials (`EXT-STRIPE-LIVE-01`) | **BLOCK** | Private pilot restricted to non-live/test mode only |
| Independent jurisdictional tax compliance (`EXT-TAX-COMPLIANCE-01`) | **BLOCK** | Requires qualified external tax review before real merchant launch |
| Legal, trademark & customer terms approval (`EXT-LEGAL-01`) | **BLOCK** | Requires external legal counsel sign-off |
