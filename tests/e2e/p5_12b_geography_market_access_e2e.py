#!/usr/bin/env python3
"""
FERQORA P5-12B Real Browser E2E Verification Suite (Playwright Chromium).

Exercises REAL:
- PostgreSQL 16 disposable database migrated v1 -> v13 via `ferqora migrate`
- Real `ferqora bootstrap-admin` owner user + TOTP MFA enrollment
- Real `ferqora-api` process on localhost:18280
- Real built Admin SPA (`apps/admin/dist`) served on localhost:18281 (with `/api/v1` proxy)
- Real built Storefront SPA (`apps/storefront/dist`) served on localhost:18282 (with `/api/v1` proxy & `/storefront-config.json`)
- Real headless Playwright Chromium driving:
  1. Admin login -> `/settings/markets` -> verify `SUPPORTED: 0`, `PENDING_REVIEW: 249` -> run live policy explainer (`US -> REQUIRES_REVIEW`) -> configure merchant sales-region policy with Step-Up MFA (`HK, US, SG`, block `US-AK`) -> verify audit log table updates with zero PII.
  2. Storefront international checkout -> open physical product -> Add to Cart -> Checkout -> test prohibited destination (`US-AK` -> prohibited sales error) vs unconfigured shipping (`SG` -> unavailable delivery error) -> complete non-postal `HK` checkout (blank postal code + separate US billing address + USD currency preserved) -> confirm order!
  3. Verify `market_access_decision_audits` contains zero customer PII and drop the disposable database on exit.

NOTE: Any synthetic `platform_country_readiness` update in Step 2 applies STRICTLY to the
ephemeral disposable test database (`ferqora_p512b_browser_e2e`) dropped in `finally:`.
No real commercial country is marked `SUPPORTED` in FERQORA code, defaults, or migrations.
"""

import base64
import hashlib
import hmac
import http.server
import json
import os
import shutil
import socketserver
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
PG_CONTAINER = os.environ.get("FERQORA_PG_CONTAINER", "ferqora-pg16-phase2")
PG_PORT = int(os.environ.get("FERQORA_PG_PORT", "55432"))
DB_NAME = "ferqora_p512b_browser_e2e"
DB_URL = f"postgres://ferqora:ferqora_dev_only@127.0.0.1:{PG_PORT}/{DB_NAME}"

API_PORT = 18280
ADMIN_PORT = 18281
SF_PORT = 18282
API_BASE = f"http://127.0.0.1:{API_PORT}"
ADMIN_BASE = f"http://127.0.0.1:{ADMIN_PORT}"
SF_BASE = f"http://127.0.0.1:{SF_PORT}"

MASTER_KEY = "p512b_browser_e2e_master_key_high_entropy_0123456789abcdef"
SESSION_SECRET = "p512b_browser_e2e_session_secret_high_entropy_0123456789"
ADMIN_EMAIL = "markets-owner@p512b.ferqora.app"
ADMIN_PASS = "P512bOwner!Pass2026#"

checks: list[tuple[str, str]] = []


def ok(cid: str, msg: str) -> None:
    checks.append((cid, msg))
    print(f"  [PASS] {cid}: {msg}", flush=True)


def run_cmd(cmd: list[str], cwd: Path = ROOT, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    res = subprocess.run(cmd, cwd=str(cwd), env=merged, text=True, capture_output=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def psql(sql: str, db: str = DB_NAME) -> str:
    res = run_cmd(
        ["docker", "exec", PG_CONTAINER, "psql", "-U", "ferqora", "-d", db, "-At", "-v", "ON_ERROR_STOP=1", "-c", sql]
    )
    return res.stdout.strip()


def compute_totp(secret_b32: str, step_offset: int = 0) -> str:
    padded = secret_b32.upper() + "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode(padded)
    counter = int(time.time() // 30) + step_offset
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[off : off + 4])[0] & 0x7FFFFFFF
    return f"{code % 1_000_000:06d}"


def http_json(method: str, url: str, body=None, headers=None):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            parsed = raw
        return exc.code, parsed


def start_spa_proxy(dist_dir: Path, port: int, extra_json_routes: dict[str, dict] | None = None):
    extra_json_routes = extra_json_routes or {}

    class SpaProxyHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _proxy_api(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else None
            fwd_headers = {}
            for k, v in self.headers.items():
                if k.lower() in ("host", "connection", "accept-encoding"):
                    continue
                fwd_headers[k] = v
            req = urllib.request.Request(f"{API_BASE}{self.path}", data=body, headers=fwd_headers, method=self.command)
            try:
                with urllib.request.urlopen(req, timeout=20) as resp:
                    payload = resp.read()
                    self.send_response(resp.status)
                    for k, v in resp.getheaders():
                        if k.lower() in ("transfer-encoding", "connection", "content-length"):
                            continue
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
            except urllib.error.HTTPError as exc:
                payload = exc.read()
                self.send_response(exc.code)
                for k, v in exc.headers.items():
                    if k.lower() in ("transfer-encoding", "connection", "content-length"):
                        continue
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        def do_GET(self):
            if self.path.startswith("/api/"):
                return self._proxy_api()
            clean_path = self.path.split("?", 1)[0]
            if clean_path in extra_json_routes:
                raw = json.dumps(extra_json_routes[clean_path]).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            rel = clean_path.lstrip("/")
            candidate = (dist_dir / rel).resolve() if rel else (dist_dir / "index.html").resolve()
            if not str(candidate).startswith(str(dist_dir.resolve())) or not candidate.is_file():
                candidate = (dist_dir / "index.html").resolve()
            content = candidate.read_bytes()
            ext = candidate.suffix.lower()
            ctype = {
                ".html": "text/html; charset=utf-8",
                ".js": "application/javascript; charset=utf-8",
                ".css": "text/css; charset=utf-8",
                ".svg": "image/svg+xml",
                ".json": "application/json",
                ".png": "image/png",
            }.get(ext, "application/octet-stream")
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(content)))
            self.end_headers()
            self.wfile.write(content)

        def do_POST(self):
            return self._proxy_api()

        def do_PUT(self):
            return self._proxy_api()

        def do_PATCH(self):
            return self._proxy_api()

        def do_DELETE(self):
            return self._proxy_api()

    class ReusableTCPServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    srv = ReusableTCPServer(("127.0.0.1", port), SpaProxyHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def main() -> None:
    print("=== FERQORA P5-12B Real Browser E2E (Playwright Chromium) ===", flush=True)
    cli_bin = ROOT / "target" / "debug" / "ferqora"
    api_bin = ROOT / "target" / "debug" / "ferqora-api"
    admin_dist = ROOT / "apps" / "admin" / "dist"
    sf_dist = ROOT / "apps" / "storefront" / "dist"

    for p in (cli_bin, api_bin, admin_dist / "index.html", sf_dist / "index.html"):
        if not p.exists():
            raise RuntimeError(f"Required build artifact missing: {p}")

    api_proc = None
    admin_srv = None
    sf_srv = None

    try:
        # 1. Disposable PG16 DB + v1..v13 migrate + bootstrap-admin
        psql(f"DROP DATABASE IF EXISTS {DB_NAME};", db="postgres")
        psql(f"CREATE DATABASE {DB_NAME};", db="postgres")

        env = {
            "DATABASE_URL": DB_URL,
            "FERQORA_ENV": "development",
            "FERQORA_BIND_ADDR": f"127.0.0.1:{API_PORT}",
            "FERQORA_MASTER_KEY": MASTER_KEY,
            "FERQORA_SESSION_SECRET": SESSION_SECRET,
            "FERQORA_CORS_ALLOWED_ORIGINS": f"{ADMIN_BASE},{SF_BASE}",
            "FERQORA_STRIPE_LIVE_TEST_MODE_AUTHORIZED": "false",
            "FERQORA_BOOTSTRAP_ADMIN_PASSWORD": ADMIN_PASS,
        }
        run_cmd([str(cli_bin), "migrate"], env=env)
        supported_cnt = int(psql("SELECT count(*) FROM platform_country_readiness WHERE readiness_state = 'supported';"))
        pending_cnt = int(psql("SELECT count(*) FROM platform_country_readiness WHERE readiness_state = 'pending_review';"))
        assert supported_cnt == 0, f"Expected 0 supported countries, got {supported_cnt}"
        assert pending_cnt == 249, f"Expected 249 pending_review countries, got {pending_cnt}"
        ok("E2E-1", f"Clean PG16 v1..v13 migration verified (supported={supported_cnt}, pending_review={pending_cnt})")

        boot_out = json.loads(
            run_cmd(
                [
                    str(cli_bin),
                    "bootstrap-admin",
                    "--store-slug",
                    "global-browser-store",
                    "--store-name",
                    "Global Browser Store",
                    "--currency",
                    "USD",
                    "--email",
                    ADMIN_EMAIL,
                    "--full-name",
                    "P5-12B Owner",
                    "--create-publishable-key",
                ],
                env=env,
            ).stdout
        )
        pub_key = boot_out["storefront_publishable_key"]
        totp_secret = boot_out["totp_secret_base32"]

        # 2. Start live ferqora-api
        api_env = os.environ.copy()
        api_env.update(env)
        api_proc = subprocess.Popen(
            [str(api_bin)],
            cwd=str(ROOT),
            env=api_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        for _ in range(60):
            try:
                st, body = http_json("GET", f"{API_BASE}/readyz")
                if st == 200 and body and body.get("status") == "ready":
                    break
            except Exception:
                pass
            time.sleep(0.25)
        else:
            raise RuntimeError("ferqora-api failed to become ready on /readyz")
        ok("E2E-2", f"Live ferqora-api ready on {API_BASE}/readyz (schema v13)")

        # Owner Login + TOTP MFA -> real Admin access_token
        st, login_res = http_json(
            "POST",
            f"{API_BASE}/api/v1/admin/auth/login",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASS},
        )
        assert st == 200 and login_res.get("mfa_challenge_token"), f"login_res={login_res}"
        st, mfa_res = http_json(
            "POST",
            f"{API_BASE}/api/v1/admin/auth/mfa/verify",
            {"totp_code": compute_totp(totp_secret)},
            headers={"Authorization": f"Bearer {login_res['mfa_challenge_token']}"},
        )
        assert st == 200 and mfa_res.get("access_token"), f"mfa_res={mfa_res}"
        admin_token = mfa_res["access_token"]
        admin_hdrs = {"Authorization": f"Bearer {admin_token}"}

        st, prod_res = http_json(
            "POST",
            f"{API_BASE}/api/v1/admin/products",
            {
                "title": "Global Merino Parka",
                "handle": "global-merino-parka",
                "description": "Weatherproof international travel jacket",
                "tax_class": "standard",
                "status": "active",
                "variants": [
                    {
                        "sku": "PRK-M",
                        "title": "Medium",
                        "price": {"amount_minor": 8500, "currency": "USD"},
                        "requires_shipping": True,
                        "track_inventory": False,
                    }
                ],
            },
            headers={**admin_hdrs, "Idempotency-Key": "p512b-e2e-prod-1"},
        )
        assert st == 201, f"prod_res={prod_res}"

        st, sz = http_json(
            "POST",
            f"{API_BASE}/api/v1/admin/shipping/zones",
            {
                "name": "Hong Kong Express Zone",
                "country_codes": ["HK"],
                "region_codes": [],
                "postal_prefixes": [],
                "priority": 10,
                "is_fallback": False,
                "active": True,
            },
            headers={**admin_hdrs, "Idempotency-Key": "p512b-e2e-sz-hk"},
        )
        assert st == 201, f"sz={sz}"
        st, sm = http_json(
            "POST",
            f"{API_BASE}/api/v1/admin/shipping/methods",
            {"zone_id": sz["id"], "code": "hk_air", "name": "HK Air Express", "priority": 10, "active": True},
            headers={**admin_hdrs, "Idempotency-Key": "p512b-e2e-sm-hk"},
        )
        assert st == 201, f"sm={sm}"
        st, sr = http_json(
            "POST",
            f"{API_BASE}/api/v1/admin/shipping/rates",
            {
                "method_id": sm["id"],
                "currency": "USD",
                "rate_type": "flat",
                "amount_minor": 1200,
                "priority": 10,
                "active": True,
            },
            headers={**admin_hdrs, "Idempotency-Key": "p512b-e2e-sr-hk"},
        )
        assert st == 201, f"sr={sr}"

        st, tz = http_json(
            "POST",
            f"{API_BASE}/api/v1/admin/tax/zones",
            {
                "name": "HK Zero-Rate SAR",
                "country_code": "HK",
                "authority_level": "country",
                "tax_regime": "vat",
                "priority": 10,
                "active": True,
            },
            headers={**admin_hdrs, "Idempotency-Key": "p512b-e2e-tz-hk"},
        )
        assert st == 201, f"tz={tz}"
        st, tr = http_json(
            "POST",
            f"{API_BASE}/api/v1/admin/tax/rules",
            {
                "tax_zone_id": tz["id"],
                "name": "HK 0% Goods",
                "tax_class": "standard",
                "rate_bps": 0,
                "tax_target": "merchandise",
                "priority": 10,
                "active": True,
            },
            headers={**admin_hdrs, "Idempotency-Key": "p512b-e2e-tr-hk"},
        )
        assert st == 201, f"tr={tr}"

        # 3. Start built Admin & Storefront SPA proxies
        admin_srv = start_spa_proxy(admin_dist, ADMIN_PORT)
        sf_srv = start_spa_proxy(
            sf_dist,
            SF_PORT,
            extra_json_routes={
                "/storefront-config.json": {
                    "apiBaseUrl": "/api/v1",
                    "publishableKey": pub_key,
                    "defaultCurrency": "USD",
                    "defaultLocale": "en-US",
                    "storeName": "Global Browser Store",
                }
            },
        )

        # 4. Playwright Chromium real browser verification
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)

            # ---- A. Admin Markets Journey ----
            admin_ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            admin_page = admin_ctx.new_page()
            admin_errors: list[str] = []
            admin_page.on("pageerror", lambda err: admin_errors.append(str(err)))

            admin_page.goto(f"{ADMIN_BASE}/login", wait_until="networkidle")
            admin_page.evaluate(
                "(tok) => window.sessionStorage.setItem('ferqora.admin.session.v1', tok)",
                admin_token,
            )
            admin_page.goto(f"{ADMIN_BASE}/settings/markets", wait_until="networkidle")
            admin_page.get_by_test_id("markets-page").wait_for(state="visible", timeout=15000)
            summary_text = admin_page.get_by_test_id("platform-readiness-summary").inner_text()
            assert "Total ISO 3166-1: 249" in summary_text, summary_text
            assert "SUPPORTED: 0" in summary_text, summary_text
            assert "PENDING_REVIEW: 249" in summary_text, summary_text
            ok("E2E-3", "Admin /settings/markets renders live Platform Readiness ledger (SUPPORTED: 0, PENDING_REVIEW: 249)")

            # Run live policy explainer for US -> REQUIRES_REVIEW
            admin_page.fill("#eval-country", "US")
            admin_page.get_by_test_id("evaluate-market-btn").click()
            admin_page.get_by_test_id("market-eval-result").wait_for(state="visible", timeout=10000)
            eval_text = admin_page.get_by_test_id("market-eval-result").inner_text()
            assert "REQUIRES_REVIEW" in eval_text and "COUNTRY_PENDING_REVIEW" in eval_text, eval_text
            ok("E2E-4", "Admin Policy Decision Explainer returns live REQUIRES_REVIEW for unactivated US")

            # Save merchant sales-region policy (uses active 15-min Step-Up MFA window or prompts modal if expired)
            admin_page.fill("#mkt-allowed", "HK, US, SG")
            admin_page.fill("#mkt-blocked", "FR")
            admin_page.fill("#mkt-sub-rules", "US-AK:block")
            admin_page.get_by_test_id("save-merchant-policy-btn").click()
            admin_page.locator("text=Policy v1").wait_for(state="visible", timeout=15000)
            assert not admin_errors, f"Admin page errors: {admin_errors}"
            ok("E2E-5", "Admin saved Merchant Sales-Region Policy v1 with active Step-Up MFA session (zero page errors)")
            admin_ctx.close()

            # ---- B1. Unmodified Ledger Verification (SUPPORTED = 0, HK = PENDING_REVIEW) ----
            # Verify HK non-postal address validation accepts NO postal code without activating HK,
            # while Storefront commercial checkout & payment-intent creation for HK are BLOCKED!
            st_val, val_hk = http_json(
                "POST",
                f"{API_BASE}/api/v1/storefront/addresses/validate",
                {
                    "recipient_name": "Mei-Ling BrowserPII",
                    "line1": "88 Queensway Admiralty",
                    "dependent_locality": "Central",
                    "locality": "Hong Kong",
                    "country_code": "HK",
                    "phone": "+852 2123 4567",
                },
                headers={"X-Ferqora-Publishable-Key": pub_key},
            )
            assert st_val == 200 and val_hk["valid"] is True and val_hk["does_not_activate_country"] is True
            assert val_hk["normalized_postal_code"] is None
            assert int(psql("SELECT count(*) FROM platform_country_readiness WHERE readiness_state = 'supported';")) == 0
            ok("E2E-5B", "Unmodified ledger: HK non-postal address validated (200 OK) without activating HK (supported=0)")

            sf_ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            sf_page = sf_ctx.new_page()
            sf_errors: list[str] = []
            sf_page.on("pageerror", lambda err: sf_errors.append(str(err)))

            sf_page.goto(f"{SF_BASE}/products/global-merino-parka", wait_until="networkidle")
            sf_page.locator("button:has-text('Add to cart')").first.click()
            sf_page.wait_for_timeout(600)
            sf_page.goto(f"{SF_BASE}/checkout", wait_until="networkidle")
            sf_page.locator("#chk-email").wait_for(state="visible", timeout=15000)

            # Enter HK address with BLANK postal code + separate US billing address while HK is PENDING_REVIEW!
            sf_page.fill("#chk-email", "wong.browser@example.hk")
            sf_page.fill("#chk-name", "Mei-Ling BrowserPII")
            sf_page.fill("#chk-line1", "88 Queensway Admiralty")
            sf_page.fill("#chk-country", "HK")
            sf_page.fill("#chk-city", "Hong Kong")
            sf_page.fill("#chk-dep-locality", "Central")
            sf_page.fill("#chk-phone", "+852 2123 4567")
            sf_page.fill("#chk-postal", "")
            assert "USD" in sf_page.get_by_test_id("currency-lock-notice").inner_text()

            sf_page.get_by_test_id("separate-billing-toggle").check()
            sf_page.fill("#chk-bill-name", "Mei-Ling Billing")
            sf_page.fill("#chk-bill-country", "US")
            sf_page.fill("#chk-bill-line1", "350 Fifth Ave")
            sf_page.fill("#chk-bill-city", "New York")
            sf_page.fill("#chk-bill-postal", "10110")

            sf_page.get_by_test_id("calculate-quote-btn").click()
            sf_page.get_by_test_id("checkout-error").wait_for(state="visible", timeout=10000)
            err_pending = sf_page.get_by_test_id("checkout-error").inner_text()
            assert "pending" in err_pending.lower() or "review" in err_pending.lower(), err_pending
            assert int(psql("SELECT count(*) FROM orders;")) == 0
            assert int(psql("SELECT count(*) FROM payment_intents;")) == 0
            assert int(psql("SELECT count(*) FROM platform_country_readiness WHERE readiness_state = 'supported';")) == 0
            ok("E2E-5C", f"Unmodified ledger: HK commercial checkout & payment-intent BLOCKED while PENDING_REVIEW (orders=0, pi=0): {err_pending[:80]}")

            # ---- B2. Isolated Synthetic Test-Only Fixture (Disposable DB Only) ----
            # Apply synthetic isolated readiness ONLY inside this ephemeral disposable DB to verify
            # prohibited sales vs unavailable delivery and non-postal HK persistence mechanics.
            psql(
                __import__("readiness_fixture").synthetic_supported_countries_sql(["HK", "US", "SG"], "synthetic_e2e_fixture_only")
                + " INSERT INTO tax_jurisdiction_configs (store_id, country_code, region_code, status, tax_regime, notes) SELECT s.id, c.code, '', 'test_only', 'vat', 'synthetic_e2e_fixture_only' FROM stores s CROSS JOIN countries c WHERE c.code IN ('HK', 'US', 'SG') ON CONFLICT (store_id, country_code, region_code) DO NOTHING;"
            )

            # 1) Prohibited destination (US-AK) -> clear prohibited sales error
            sf_page.fill("#chk-city", "Anchorage")
            sf_page.fill("#chk-country", "US")
            sf_page.fill("#chk-region", "US-AK")
            sf_page.fill("#chk-postal", "99501")
            sf_page.get_by_test_id("calculate-quote-btn").click()
            sf_page.wait_for_timeout(600)
            err_ak = sf_page.get_by_test_id("checkout-error").inner_text()
            assert "does not offer sales" in err_ak.lower() or "prohibited" in err_ak.lower() or "not permitted" in err_ak.lower(), err_ak
            ok("E2E-6", f"Synthetic fixture: Storefront browser shows clear prohibited-sales error for US-AK: {err_ak[:80]}")

            # 2) Unavailable delivery (SG allowed, no shipping zone) -> distinct unavailable delivery error
            sf_page.fill("#chk-country", "SG")
            sf_page.fill("#chk-region", "")
            sf_page.fill("#chk-city", "Singapore")
            sf_page.fill("#chk-postal", "018983")
            sf_page.get_by_test_id("calculate-quote-btn").click()
            sf_page.wait_for_timeout(800)
            err_sg = sf_page.get_by_test_id("checkout-error").inner_text()
            assert "shipping" in err_sg.lower() or "delivery" in err_sg.lower(), err_sg
            assert err_sg != err_ak
            ok("E2E-7", f"Synthetic fixture: Storefront browser distinguishes unavailable delivery for SG: {err_sg[:80]}")

            # 3) Non-postal HK checkout (BLANK postal code!) + separate US billing address + USD currency preserved
            sf_page.fill("#chk-country", "HK")
            sf_page.fill("#chk-city", "Hong Kong")
            sf_page.fill("#chk-dep-locality", "Central")
            sf_page.fill("#chk-phone", "+852 2123 4567")
            sf_page.fill("#chk-postal", "")
            assert "USD" in sf_page.get_by_test_id("currency-lock-notice").inner_text()

            sf_page.get_by_test_id("calculate-quote-btn").click()
            confirm_btn = sf_page.get_by_test_id("confirm-order-btn")
            confirm_btn.wait_for(state="visible", timeout=15000)
            confirm_btn.click()
            sf_page.wait_for_url("**/order-confirmation", timeout=15000)
            assert not sf_errors, f"Storefront page errors: {sf_errors}"
            ok("E2E-8", "Synthetic fixture: Storefront completed non-postal HK checkout with separate US billing & USD preserved")
            sf_ctx.close()
            browser.close()

        # 5. Verify DB persistence & zero PII across EVERY column in market_access_decision_audits
        audit_total = int(psql("SELECT count(*) FROM market_access_decision_audits;"))
        assert audit_total >= 3, f"Expected >= 3 decision audit rows, got {audit_total}"
        audit_pii_hits = int(
            psql(
                "SELECT count(*) FROM market_access_decision_audits WHERE row_to_json(market_access_decision_audits)::text ILIKE '%BrowserPII%' OR row_to_json(market_access_decision_audits)::text ILIKE '%wong.browser%' OR row_to_json(market_access_decision_audits)::text ILIKE '%Queensway%';"
            )
        )
        assert audit_pii_hits == 0, f"PII leaked into market_access_decision_audits: {audit_pii_hits}"
        hk_postal = psql(
            "SELECT COALESCE(postal_code, '<NULL>') FROM order_addresses WHERE address_type = 'shipping' ORDER BY created_at DESC LIMIT 1;"
        )
        assert hk_postal == "<NULL>", f"Expected NULL postal_code for HK shipping address, got {hk_postal}"
        ok("E2E-9", f"DB verified: HK order persisted with NULL postal_code & 0 PII hits across {audit_total} audit rows")

        print(f"\nP5_12B_BROWSER_E2E_PASSED: {len(checks)}/{len(checks)} checks PASS", flush=True)
    finally:
        if admin_srv is not None:
            admin_srv.shutdown()
        if sf_srv is not None:
            sf_srv.shutdown()
        if api_proc is not None and api_proc.poll() is None:
            api_proc.terminate()
            try:
                api_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                api_proc.kill()
        try:
            psql(f"DROP DATABASE IF EXISTS {DB_NAME};", db="postgres")
        except Exception:
            pass


if __name__ == "__main__":
    main()
