#!/usr/bin/env python3
"""
FERQORA P5-12F Global FX & Currency Conversion Engine Live Browser + PG16 E2E Suite.

Runs real Playwright Chromium against:
- PostgreSQL 16 disposable database migrated v1 -> v17 via `ferqora migrate`
- Live compiled `ferqora-api` (ZERO real FX API calls; ZERO active FX providers)
- Built Admin SPA (`apps/admin/dist`) & Storefront SPA (`apps/storefront/dist`)
"""
import base64
import hashlib
import hmac
import http.server
import json
import os
import secrets
import socketserver
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
PG_CONTAINER = os.environ.get("FERQORA_PG_CONTAINER", "ferqora-pg16-phase2")
PG_PORT = int(os.environ.get("FERQORA_PG_PORT", "55432"))
API_PORT = 18154
ADMIN_PORT = 18155
SF_PORT = 18156
API_BASE = f"http://127.0.0.1:{API_PORT}"
ADMIN_BASE = f"http://127.0.0.1:{ADMIN_PORT}"
SF_BASE = f"http://127.0.0.1:{SF_PORT}"

ADMIN_EMAIL = "owner-p512f@ferqora.local"
ADMIN_PASS = "Ferqora!P512fSecure#2026"

checks: list[tuple[str, str]] = []


def ok(code: str, msg: str) -> None:
    print(f"[PASS] {code}: {msg}", flush=True)
    checks.append((code, msg))


def run_cmd(cmd: list[str], env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess:
    merged = os.environ.copy()
    if env:
        merged.update(env)
    res = subprocess.run(cmd, cwd=ROOT, env=merged, capture_output=True, text=True)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res


def totp_code(secret_b32: str) -> str:
    padded = secret_b32.upper() + "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode(padded)
    counter = int(time.time()) // 30
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[off : off + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def http_req(method: str, url: str, body: dict | None = None, headers: dict[str, str] | None = None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = {"Accept": "application/json"}
    if data is not None:
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw.strip() else {}
        except Exception:
            parsed = {"raw": raw}
        return e.code, parsed


def start_spa_proxy(dist_dir: Path, port: int, extra_json_routes: dict[str, dict] | None = None):
    extra_json_routes = extra_json_routes or {}

    class SpaProxyHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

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
                self.send_header("Content-Type", exc.headers.get("Content-Type", "application/json"))
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        def do_GET(self):
            path_only = self.path.split("?", 1)[0]
            if path_only in extra_json_routes:
                payload = json.dumps(extra_json_routes[path_only]).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if path_only.startswith("/api/") or path_only.startswith("/health"):
                return self._proxy_api()
            rel = path_only.lstrip("/")
            candidate = dist_dir / rel if rel else dist_dir / "index.html"
            if not candidate.exists() or candidate.is_dir():
                candidate = dist_dir / "index.html"
            data = candidate.read_bytes()
            ctype = "text/html; charset=utf-8"
            if candidate.suffix == ".js":
                ctype = "application/javascript; charset=utf-8"
            elif candidate.suffix == ".css":
                ctype = "text/css; charset=utf-8"
            elif candidate.suffix == ".svg":
                ctype = "image/svg+xml"
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            return self._proxy_api()

        def do_PUT(self):
            return self._proxy_api()

        def do_PATCH(self):
            return self._proxy_api()

        def do_DELETE(self):
            return self._proxy_api()

    socketserver.TCPServer.allow_reuse_address = True
    httpd = socketserver.ThreadingTCPServer(("127.0.0.1", port), SpaProxyHandler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd


def main() -> int:
    db_name = f"fq_p512f_e2e_{secrets.token_hex(4)}"
    db_url = f"postgres://ferqora:ferqora_dev_only@127.0.0.1:{PG_PORT}/{db_name}"
    api_proc = None
    admin_srv = None
    sf_srv = None

    try:
        # 1. Create disposable PG16 database and run v1..v17 migrations
        run_cmd(["docker", "exec", PG_CONTAINER, "psql", "-U", "ferqora", "-d", "postgres", "-c", f"CREATE DATABASE {db_name};"])
        ferqora_bin = ROOT / "target/debug/ferqora"
        api_bin = ROOT / "target/debug/ferqora-api"
        if not ferqora_bin.exists() or not api_bin.exists():
            run_cmd(["cargo", "build", "--bin", "ferqora", "--bin", "ferqora-api", "--locked"])

        env = {
            "DATABASE_URL": db_url,
            "FERQORA_ENV": "development",
            "FERQORA_BIND_ADDR": f"127.0.0.1:{API_PORT}",
            "FERQORA_MASTER_KEY": "p512f_e2e_master_key_32_bytes_minimum!",
            "FERQORA_SESSION_SECRET": "p512f_e2e_session_secret_32_bytes_min!",
            "FERQORA_STRIPE_WEBHOOK_SECRET": "whsec_p512f_e2e_local_only_secret_00",
            "FERQORA_CORS_ALLOWED_ORIGINS": f"{ADMIN_BASE},{SF_BASE}",
            "FERQORA_REQUEST_TIMEOUT_MS": "30000",
            "FERQORA_MAX_BODY_BYTES": "65536",
            "FERQORA_STRIPE_LIVE_TEST_MODE_AUTHORIZED": "false",
            "FERQORA_BOOTSTRAP_ADMIN_PASSWORD": ADMIN_PASS,
        }
        mig_out = json.loads(run_cmd([str(ferqora_bin), "migrate", "--json"], env=env).stdout)
        assert mig_out["current_schema_version"] == 28, f"Expected v28, got {mig_out}"

        # Assert 0 active FX providers, 0 seeded FX rates, 0 active payment providers, 0 supported countries
        inv_sql = (
            "SELECT (SELECT COUNT(*) FROM fx_provider_configs WHERE lifecycle_state = 'active') || ',' || "
            "(SELECT COUNT(*) FROM fx_rate_observations) || ',' || "
            "(SELECT COUNT(*) FROM payment_provider_configs WHERE lifecycle_state = 'active') || ',' || "
            "(SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported');"
        )
        inv_out = run_cmd(
            ["docker", "exec", PG_CONTAINER, "psql", "-U", "ferqora", "-d", db_name, "-tAc", inv_sql]
        ).stdout.strip()
        assert inv_out == "0,0,0,0", f"Expected zero active/seeded invariants, got {inv_out}"
        ok("E2E-12F-01", f"Schema v1..v17 migrated cleanly in {db_name} with 0,0,0,0 production invariants")

        # 2. Bootstrap store + MFA owner + publishable key
        boot_out = json.loads(
            run_cmd(
                [
                    str(ferqora_bin),
                    "bootstrap-admin",
                    "--store-slug",
                    "global-fx-store",
                    "--store-name",
                    "Ferqora Global FX",
                    "--currency",
                    "USD",
                    "--email",
                    ADMIN_EMAIL,
                    "--full-name",
                    "P5-12F Owner",
                    "--create-publishable-key",
                ],
                env=env,
            ).stdout
        )
        totp_secret = boot_out["totp_secret_base32"]
        pub_key = boot_out["storefront_publishable_key"]
        ok("E2E-12F-02", "Bootstrapped Global FX store with MFA owner & storefront publishable key")

        # 3. Start live ferqora-api + Admin & Storefront SPAs
        api_proc = subprocess.Popen(
            [str(api_bin)],
            cwd=ROOT,
            env={**os.environ, **env},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for _ in range(40):
            try:
                st, _ = http_req("GET", f"{API_BASE}/healthz")
                if st == 200:
                    break
            except Exception:
                pass
            time.sleep(0.25)
        else:
            raise RuntimeError("ferqora-api failed to become healthy")

        admin_srv = start_spa_proxy(ROOT / "apps/admin/dist", ADMIN_PORT)
        sf_srv = start_spa_proxy(
            ROOT / "apps/storefront/dist",
            SF_PORT,
            extra_json_routes={
                "/storefront-config.json": {
                    "apiBaseUrl": "/api/v1",
                    "publishableKey": pub_key,
                    "storeName": "Ferqora Global FX",
                    "defaultCurrency": "USD",
                    "defaultLocale": "en-US",
                }
            },
        )
        ok("E2E-12F-03", f"Started live API ({API_PORT}), Admin ({ADMIN_PORT}), Storefront ({SF_PORT})")

        # 4. Authenticate Admin via API & verify Fail-Closed FX Activation Guard + Record Indicator Check
        st, login = http_req("POST", f"{API_BASE}/api/v1/admin/auth/login", {"email": ADMIN_EMAIL, "password": ADMIN_PASS})
        assert st == 200, f"admin login failed: {st} {login}"
        st, mfa = http_req(
            "POST",
            f"{API_BASE}/api/v1/admin/auth/mfa/verify",
            {"totp_code": totp_code(totp_secret)},
            headers={"Authorization": f"Bearer {login['mfa_challenge_token']}"},
        )
        assert st == 200, f"mfa verify failed: {st} {mfa}"
        adm_token = mfa["access_token"]

        # Seed canonical $100.00 USD product + enable 4 storefront locales
        st, prod = http_req(
            "POST",
            f"{API_BASE}/api/v1/admin/products",
            {
                "title": "Chrono Field Watch",
                "handle": "chrono-field-watch",
                "subtitle": "Titanium dual-time timepiece",
                "description_html": "<p>Precision field watch.</p>",
                "status": "active",
                "variants": [
                    {
                        "sku": "CFW-01",
                        "title": "Titanium 40mm",
                        "price": {"amount_minor": 10000, "currency": "USD"},
                        "track_inventory": False,
                        "requires_shipping": False,
                    }
                ],
            },
            headers={"Authorization": f"Bearer {adm_token}", "Idempotency-Key": "e2e-p512f-prod-001"},
        )
        assert st == 201, f"create product failed: {st} {prod}"

        st, loc_res = http_req(
            "PUT",
            f"{API_BASE}/api/v1/admin/localization/settings",
            {
                "default_locale": "en-US",
                "fallback_locale": "en-US",
                "enabled_locales": ["en-US", "vi-VN", "ja-JP", "ar-SA"],
                "show_language_switcher": True,
                "default_timezone": "UTC",
                "currency_display_mode": "symbol_and_code",
            },
            headers={"Authorization": f"Bearer {adm_token}", "X-Step-Up-Verified": "true"},
        )
        assert st == 200, f"localization settings failed: {st} {loc_res}"

        # Fail-closed check: cannot promote synthetic FX provider to 'active'
        st, act_err = http_req(
            "PUT",
            f"{API_BASE}/api/v1/admin/fx/providers/ferqora_synthetic_test_fx_v1",
            {
                "display_name": "Attempt Active Synthetic",
                "rate_type": "executable_rate",
                "lifecycle_state": "active",
                "is_synthetic_test_only": True,
            },
            headers={"Authorization": f"Bearer {adm_token}", "X-Step-Up-Verified": "true"},
        )
        assert st == 403 and act_err.get("code") == "FX_PROVIDER_ACTIVATION_NOT_AUTHORIZED", (
            f"Expected 403 FX_PROVIDER_ACTIVATION_NOT_AUTHORIZED, got {st} {act_err}"
        )
        ok("E2E-12F-04", "Seeded $100 USD product and verified 403 FX_PROVIDER_ACTIVATION_NOT_AUTHORIZED guard")

        console_errors: list[str] = []
        page_errors: list[str] = []

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 860})
            page = context.new_page()
            page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda e: page_errors.append(str(e)))

            # 5. Admin /settings/fx real browser workflow
            page.goto(f"{ADMIN_BASE}/login", wait_until="networkidle")
            page.evaluate("(tok) => window.sessionStorage.setItem('ferqora.admin.session.v1', tok)", adm_token)
            page.goto(f"{ADMIN_BASE}/settings/fx", wait_until="networkidle")
            page.wait_for_selector('[data-testid="admin-fx-currency-page"]', timeout=10000)

            banner_text = page.locator('[data-testid="fx-governance-safeguard-banner"]').inner_text()
            assert "PRODUCTION_FX_PROVIDERS_ACTIVE: 0" in banner_text
            assert "REAL_FX_API_CALLS: 0" in banner_text
            assert "REAL_FX_CONVERSIONS_EXECUTED: 0" in banner_text
            assert "COUNTRIES_MARKED_SUPPORTED: 0" in banner_text

            # Enable Display + Transaction policy with 150 bps spread via UI
            page.check('[data-testid="fx-display-enabled-checkbox"]')
            page.check('[data-testid="fx-transaction-enabled-checkbox"]')
            page.fill('[data-testid="fx-allowed-display-currencies-input"]', "USD, EUR, JPY, VND, KWD")
            page.fill('[data-testid="fx-allowed-transaction-currencies-input"]', "USD, EUR, JPY")
            page.fill('[data-testid="fx-spread-bps-input"]', "150")
            page.click('[data-testid="save-fx-policy-btn"]')
            page.wait_for_selector('[data-testid="fx-audit-row-fx.store_policy.updated"]', timeout=10000)

            # Record synthetic TEST_ONLY indicative rate 1 USD = 0.920000 EUR
            page.fill('[data-testid="fx-obs-base-input"]', "USD")
            page.fill('[data-testid="fx-obs-quote-input"]', "EUR")
            page.fill('[data-testid="fx-obs-rate-input"]', "0.920000")
            page.select_option('[data-testid="fx-obs-rate-type-select"]', "indicative_rate")
            page.click('[data-testid="record-fx-observation-btn"]')
            page.wait_for_selector('[data-testid="fx-observation-row-USD-EUR"]', timeout=10000)
            ok("E2E-12F-05", "Admin /settings/fx saved FX policy and recorded TEST_ONLY 1 USD = 0.920000 EUR rate")

            # Verify HTTP fail-closed check: indicative_rate USD/EUR CANNOT create a transaction quote!
            st, ind_err = http_req(
                "POST",
                f"{API_BASE}/api/v1/storefront/fx/quotes",
                {
                    "base_currency": "USD",
                    "quote_currency": "EUR",
                    "source_amount_minor": 10000,
                },
                headers={"X-Ferqora-Publishable-Key": pub_key},
            )
            assert st == 403 and ind_err.get("code") == "FX_INDICATIVE_RATE_NOT_EXECUTABLE", (
                f"Expected 403 FX_INDICATIVE_RATE_NOT_EXECUTABLE, got {st} {ind_err}"
            )
            ok("E2E-12F-06", "Indicative rate USD/EUR blocked from executable transaction quote (403 FX_INDICATIVE_RATE_NOT_EXECUTABLE)")

            # 6. Storefront Browser Workflow: Indicative Display Preview vs Locale & Transaction Currency Lock
            sf_page = context.new_page()
            sf_page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            sf_page.on("pageerror", lambda e: page_errors.append(str(e)))

            sf_page.goto(f"{SF_BASE}/products/chrono-field-watch", wait_until="networkidle")
            sf_page.wait_for_selector('[data-testid="display-currency-switcher"]', timeout=10000)
            sf_page.wait_for_selector('[data-testid="language-switcher"]', timeout=10000)

            # Switch locale to vi-VN -> Display & Payable currency MUST stay USD!
            sf_page.select_option('[data-testid="language-switcher"]', "vi-VN")
            sf_page.wait_for_function("() => document.documentElement.lang === 'vi-VN'", timeout=10000)
            disp_val = sf_page.locator('[data-testid="display-currency-switcher"]').input_value()
            assert disp_val == "USD", f"Switching locale to vi-VN must not alter display currency (got {disp_val})"
            assert sf_page.locator('[data-testid="indicative-fx-estimate"]').count() == 0
            ok("E2E-12F-07", "Storefront locale switch to vi-VN left display & transaction currency locked at USD")

            # Explicitly switch display currency to EUR -> Indicative estimate appears (0.92 * 1.015 = 0.933800), payable remains USD
            sf_page.select_option('[data-testid="display-currency-switcher"]', "EUR")
            sf_page.wait_for_selector('[data-testid="indicative-fx-estimate"]', timeout=10000)
            est_text = sf_page.locator('[data-testid="indicative-fx-estimate"]').inner_text()
            assert "Indicative estimate" in est_text
            assert "1 USD = 0.9338000000 EUR" in est_text
            assert "TEST_ONLY" in est_text
            assert "Payable in USD" in est_text

            # Persistence check across reload
            sf_page.reload(wait_until="networkidle")
            sf_page.wait_for_selector('[data-testid="indicative-fx-estimate"]', timeout=10000)
            ok("E2E-12F-08", f"Storefront display currency switched to EUR with clear disclosure & reload persistence: {est_text}")

            # Add item to cart and inspect /checkout indicative disclosure vs Transaction Currency USD
            sf_page.click('[data-testid="add-to-cart-btn"]')
            sf_page.wait_for_selector('[data-testid="cart-badge"]', timeout=10000)
            sf_page.goto(f"{SF_BASE}/checkout", wait_until="networkidle")
            sf_page.wait_for_selector('[data-testid="checkout-transaction-currency"]', timeout=10000)
            tx_ccy_text = sf_page.locator('[data-testid="checkout-transaction-currency"]').inner_text()
            assert "USD" in tx_ccy_text
            sf_page.wait_for_selector('[data-testid="checkout-fx-indicative-disclosure"]', timeout=10000)
            chk_disc = sf_page.locator('[data-testid="checkout-fx-indicative-disclosure"]').inner_text()
            assert "Transaction Currency" in chk_disc and "USD" in chk_disc and "EUR" in chk_disc
            ok("E2E-12F-09", "Checkout cleanly distinguishes Indicative EUR Display Estimate from USD Transaction Currency")

            browser.close()

        assert not console_errors, f"Browser console errors: {console_errors}"
        assert not page_errors, f"Browser page errors: {page_errors}"
        ok("E2E-12F-10", "Zero browser console or uncaught page errors across Admin & Storefront FX journeys")

        print(f"\nP5_12F_GLOBAL_FX_CURRENCY_CONVERSION_E2E_PASSED: {len(checks)}/{len(checks)} checks")
        return 0
    finally:
        if admin_srv:
            admin_srv.shutdown()
        if sf_srv:
            sf_srv.shutdown()
        if api_proc:
            api_proc.terminate()
            try:
                api_proc.wait(timeout=5)
            except Exception:
                api_proc.kill()
        run_cmd(
            [
                "docker",
                "exec",
                PG_CONTAINER,
                "psql",
                "-U",
                "ferqora",
                "-d",
                "postgres",
                "-c",
                f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='{db_name}' AND pid <> pg_backend_pid(); DROP DATABASE IF EXISTS {db_name};",
            ],
            check=False,
        )


if __name__ == "__main__":
    sys.exit(main())
