# 23 — FERQORA Developer Security Model

**Document ID:** `FERQORA-P5-23`  
**Scope:** Themes (`@ferqora/theme-sdk`), Extensions (`@ferqora/extension-sdk`), Developer CLI (`ferqora`), and Self-Hosted Integration Boundaries  
**Date:** `2026-11-20`

---

## 1. Core Isolation Principles

1. **Zero In-Process Third-Party Execution:** Neither themes nor extensions execute arbitrary code inside `ferqora-api`, `ferqora-worker`, or the PostgreSQL server.
2. **Defense-in-Depth Validation:** Every constraint enforced by `@ferqora/theme-sdk`, `@ferqora/extension-sdk`, and `ferqora` CLI is independently re-enforced server-side by `crates/ferqora-content`, `crates/ferqora-extension`, and `crates/ferqora-identity`.
3. **Zero Secret Leakage:** Credentials are never embedded in scaffolded templates, never returned after one-time creation, never logged by SDK clients (`#apiKey` private field + `toJSON`/`util.inspect` redaction + `redactSensitiveFields`), and never exposed in `/storefront-config.json`.

---

## 2. Theme Security Boundaries

| Threat | Control |
|---|---|
| Stored XSS / Script Injection | Declarative JSON only; `<script`, `<iframe`, `<svg`, `<style`, `javascript:`, `vbscript:`, `data:text/html`, `expression(`, `eval(`, `new Function(`, and `on*` event handler keys are rejected in SDK, CLI, server (`ferqora-content`), and storefront (`themeTokens.ts`). |
| Prototype Pollution | `__proto__`, `constructor`, and `prototype` keys are strictly rejected anywhere in the JSON tree. |
| CSS Injection | Storefront `themeTokens.ts` strictly validates colors (`#RGB`/`#RRGGBB`), font stacks (`^[a-zA-Z0-9 ,'"_-]{1,120}$`), and radii (`^(\d{1,3}(px|rem)|9999px|0)$`), falling back to safe defaults on malformed values. |
| Path Traversal & Unsafe Assets | Asset URLs must start with `https://` or `/assets/` without `..` or `\`. Only `image/png`, `image/jpeg`, `image/webp`, `image/avif`, and `font/woff2` are permitted (`image/svg+xml` and scripts are blocked). |
| Resource Exhaustion (DoS) | Theme configurations are capped at `262,144` bytes (256 KiB) and nesting depth `8`. |

---

## 3. Extension Security Boundaries

| Threat | Control |
|---|---|
| Privilege Escalation | Extension manifests may only request the 9 `allowed_for_extension_app()` scopes. All 13 staff/admin/financial scopes (e.g., `apps.manage`, `refunds.approve`, `staff.manage`, `payments.manage`) are rejected at validation AND at `POST /api/v1/admin/apps` (`403 SCOPE_FORBIDDEN_FOR_EXTENSION_APP`). |
| Unscoped Admin Access | `FerqoraExtensionClient` exposes exclusively `/api/v1/integrations/*` endpoints; admin endpoints reject `int_app_...` keys at the API authorization middleware. |
| Cross-Store Access | Every integration key is bound to a single `store_id` in `api_keys` and enforced by `StoreScopeGuard` and composite `(store_id, id)` PostgreSQL foreign keys. |
| Webhook Spoofing & Tampering | `X-Ferqora-Signature` signs `HMAC-SHA256(secret, "<unix_secs>.<raw_body_bytes>")`. Receivers MUST verify the exact raw bytes using `timingSafeEqual` BEFORE parsing JSON. |
| Webhook Replay Attacks | Default `300`-second timestamp skew window (`TIMESTAMP_OUTSIDE_TOLERANCE`) plus mandatory `X-Ferqora-Event-Id` idempotent deduplication. |
| SSRF & DNS Rebinding | `ferqora-worker` allows only `https://` port `443`, rejects loopback/private/link-local/cloud-metadata hosts and IPs, resolves DNS once at delivery time, validates ALL A/AAAA records, and pins the TCP connection to the validated IP. |
| Sensitive Payload Exfiltration | `build_sanitized_webhook_envelope` strips password hashes, TOTP secrets, API keys, guest lookup tokens, card numbers, and signing secrets before enqueueing/delivering webhooks. |
| Non-Idempotent Double Writes | `FerqoraExtensionClient` requires an `8..=255`-char `Idempotency-Key` on all write endpoints and NEVER automatically retries non-idempotent requests or `4xx` errors. |

---

## 4. Operator & Developer Checklist

- Store `FERQORA_API_KEY` and `FERQORA_WEBHOOK_SECRET` only in a secret manager or mode-`0600` `.env` excluded from Git.
- Run extensions in non-root, `read_only`, `cap_drop: [ALL]` containers (see `templates/extension-starter/Dockerfile` and `docker-compose.local.yml`).
- Back webhook idempotency with PostgreSQL or Redis in production.
- Rotate webhook signing secrets periodically using `POST /api/v1/admin/webhooks/subscriptions/{id}/rotate-secret`.
