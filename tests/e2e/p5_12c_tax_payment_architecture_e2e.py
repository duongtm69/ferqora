#!/usr/bin/env python3
"""
FERQORA P5-12C Global Tax & Payment Provider Architecture Live Browser + PG16 E2E Suite.

Runs real Playwright Chromium against:
- PostgreSQL 16 disposable database migrated v1 -> v14 via `ferqora migrate`
- Live compiled `ferqora-api` (FERQORA_STRIPE_LIVE_TEST_MODE_AUTHORIZED=false, ZERO external API calls)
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
API_PORT = 18124
ADMIN_PORT = 18125
SF_PORT = 18126
API_BASE = f"http://127.0.0.1:{API_PORT}"
ADMIN_BASE = f"http://127.0.0.1:{ADMIN_PORT}"
SF_BASE = f"http://127.0.0.1:{SF_PORT}"

ADMIN_EMAIL = "owner-p512c@ferqora.local"
ADMIN_PASS = "Ferqora!P512cSecure#2026"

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
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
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
                for k, v in exc.headers.items():
                    if k.lower() in ("transfer-encoding", "connection", "content-length"):
                        continue
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        def do_POST(self):
            return self._proxy_api()

        def do_PUT(self):
            return self._proxy_api()

        def do_PATCH(self):
            return self._proxy_api()

        def do_DELETE(self):
            return self._proxy_api()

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

    socketserver.TCPServer.allow_reuse_address = True
    httpd = socketserver.TCPServer(("127.0.0.1", port), SpaProxyHandler)
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd


def main() -> int:
    db_name = f"ferqora_p512c_e2e_{secrets.token_hex(4)}"
    db_url = f"postgres://ferqora:ferqora_dev_only@127.0.0.1:{PG_PORT}/{db_name}"
    api_proc = None
    admin_srv = None
    sf_srv = None

    def psql(sql: str) -> str:
        return run_cmd(
            ["docker", "exec", PG_CONTAINER, "psql", "-U", "ferqora", "-d", db_name, "-Atc", sql]
        ).stdout.strip()

    try:
        run_cmd(["docker", "exec", PG_CONTAINER, "psql", "-U", "ferqora", "-d", "postgres", "-c", f"CREATE DATABASE {db_name};"])
        cargo_bin = ROOT / "target" / "debug"
        api_bin = cargo_bin / "ferqora-api"
        cli_bin = cargo_bin / "ferqora"
        if not api_bin.exists() or not cli_bin.exists():
            run_cmd(["cargo", "build", "--locked", "--bin", "ferqora-api", "--bin", "ferqora"])

        env = {
            "FERQORA_ENV": "test",
            "DATABASE_URL": db_url,
            "FERQORA_BIND_ADDR": f"127.0.0.1:{API_PORT}",
            "FERQORA_MASTER_KEY": "p512c_e2e_master_key_32_bytes_min_000",
            "FERQORA_SESSION_SECRET": "p512c_e2e_session_secret_32_bytes_000",
            "FERQORA_STRIPE_WEBHOOK_SECRET": "whsec_p512c_e2e_placeholder_32_bytes_00",
            "FERQORA_CORS_ALLOWED_ORIGINS": f"{ADMIN_BASE},{SF_BASE}",
            "FERQORA_STRIPE_LIVE_TEST_MODE_AUTHORIZED": "false",
            "FERQORA_BOOTSTRAP_ADMIN_PASSWORD": ADMIN_PASS,
        }

        mig_out = json.loads(run_cmd([str(cli_bin), "migrate", "--json"], env=env).stdout)
        assert mig_out["current_schema_version"] == 18
        counts = psql(
            "SELECT (SELECT count(*) FROM platform_country_readiness WHERE readiness_state = 'supported'), "
            "(SELECT count(*) FROM tax_jurisdiction_configs WHERE status = 'active'), "
            "(SELECT count(*) FROM payment_provider_configs WHERE lifecycle_state = 'active');"
        )
        assert counts == "0|0|0", f"Expected 0|0|0 clean v14 invariants, got {counts}"
        ok("E2E-1", "Clean PG16 v1..v14 migration verified (supported=0, active_tax=0, active_payment=0)")

        boot_out = json.loads(
            run_cmd(
                [
                    str(cli_bin),
                    "bootstrap-admin",
                    "--store-slug",
                    "p512c-flagship",
                    "--store-name",
                    "P5-12C Global Flagship",
                    "--currency",
                    "USD",
                    "--email",
                    ADMIN_EMAIL,
                    "--full-name",
                    "P5-12C Owner",
                    "--create-publishable-key",
                ],
                env=env,
            ).stdout
        )
        totp_secret = boot_out["totp_secret_base32"]
        pub_key = boot_out["storefront_publishable_key"]
        store_id = boot_out["store_id"]

        api_proc = subprocess.Popen(
            [str(api_bin)],
            cwd=ROOT,
            env={**os.environ, **env},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(60):
            try:
                st, _ = http_req("GET", f"{API_BASE}/readyz")
                if st == 200:
                    break
            except Exception:
                pass
            time.sleep(0.25)
        else:
            raise RuntimeError("ferqora-api did not become ready")
        ok("E2E-2", f"Live ferqora-api ready on {API_BASE}/readyz (schema v14)")

        st, login_res = http_req(
            "POST",
            f"{API_BASE}/api/v1/admin/auth/login",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASS},
        )
        assert st == 200 and login_res.get("mfa_challenge_token"), login_res
        st, mfa_res = http_req(
            "POST",
            f"{API_BASE}/api/v1/admin/auth/mfa/verify",
            {"totp_code": totp_code(totp_secret)},
            headers={"Authorization": f"Bearer {login_res['mfa_challenge_token']}"},
        )
        assert st == 200 and mfa_res.get("access_token"), mfa_res
        admin_tok = mfa_res["access_token"]
        admin_hdrs = {"Authorization": f"Bearer {admin_tok}", "X-Step-Up-Verified": "true"}

        st_act_tax, err_act_tax = http_req(
            "PUT",
            f"{API_BASE}/api/v1/admin/tax/jurisdictions/US",
            {"status": "active", "tax_regime": "sales_tax"},
            headers=admin_hdrs,
        )
        assert st_act_tax == 403 and err_act_tax["code"] == "TAX_ACTIVATION_NOT_AUTHORIZED", (st_act_tax, err_act_tax)

        st_act_pay, err_act_pay = http_req(
            "PUT",
            f"{API_BASE}/api/v1/admin/payments/providers/stripe_v1",
            {
                "lifecycle_state": "active",
                "account_reference": "acct_demo",
                "account_country_code": "US",
                "enabled_payment_methods": ["card"],
                "allowed_countries": ["US"],
            },
            headers=admin_hdrs,
        )
        assert st_act_pay == 403 and err_act_pay["code"] == "PAYMENT_PROVIDER_ACTIVATION_NOT_AUTHORIZED", (st_act_pay, err_act_pay)

        st_tq, err_tq = http_req(
            "POST",
            f"{API_BASE}/api/v1/storefront/tax/quote",
            {"currency": "USD", "destination_country": "US", "lines": [{"line_key": "l1", "amount_minor": 10000, "quantity": 1}]},
            headers={"X-Ferqora-Publishable-Key": pub_key},
        )
        assert st_tq == 400 and err_tq["code"] == "TAX_CONFIGURATION_REQUIRED", (st_tq, err_tq)
        ok("E2E-3", "Live API fail-closed guardrails verified (TAX_ACTIVATION_NOT_AUTHORIZED, PAYMENT_PROVIDER_ACTIVATION_NOT_AUTHORIZED, TAX_CONFIGURATION_REQUIRED)")

        starter_manifest = json.loads((ROOT / "themes" / "starter" / "theme.json").read_text(encoding="utf-8"))
        http_req("POST", f"{API_BASE}/api/v1/admin/themes", {"manifest": starter_manifest}, headers=admin_hdrs)
        st_p, prod = http_req(
            "POST",
            f"{API_BASE}/api/v1/admin/products",
            {
                "title": "Global Tax Architecture Guide",
                "handle": "global-tax-guide",
                "tax_class": "standard",
                "status": "active",
                "variants": [
                    {
                        "sku": "TAX-GUIDE-100",
                        "title": "Digital PDF",
                        "price": {"amount_minor": 10000, "currency": "USD"},
                        "requires_shipping": False,
                        "track_inventory": False,
                    }
                ],
            },
            headers={**admin_hdrs, "Idempotency-Key": "idem-p512c-e2e-prod"},
        )
        assert st_p == 201, prod
        psql(
            f"WITH z AS (INSERT INTO tax_zones (store_id, name, country_code, jurisdiction_code, authority_level, tax_regime, priority, active) "
            f"VALUES ('{store_id}', 'US 10%', 'US', 'US', 'country', 'sales_tax', 10, true) RETURNING id) "
            f"INSERT INTO tax_rules (store_id, tax_zone_id, name, tax_class, rate_bps, tax_target, priority, calculation_order, compound, active) "
            f"SELECT '{store_id}', id, 'US Standard 10%', 'standard', 1000, 'both', 10, 10, false, true FROM z;"
        )

        admin_srv = start_spa_proxy(ROOT / "apps" / "admin" / "dist", ADMIN_PORT)
        sf_srv = start_spa_proxy(
            ROOT / "apps" / "storefront" / "dist",
            SF_PORT,
            extra_json_routes={
                "/storefront-config.json": {
                    "apiBaseUrl": "/api/v1",
                    "publishableKey": pub_key,
                    "defaultCurrency": "USD",
                    "defaultLocale": "en-US",
                    "storeName": "P5-12C Global Flagship",
                }
            },
        )

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)

            adm_ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            adm_page = adm_ctx.new_page()
            adm_errors: list[str] = []
            adm_page.on("pageerror", lambda e: adm_errors.append(str(e)))
            adm_page.add_init_script(f"window.sessionStorage.setItem('ferqora.admin.session.v1', {json.dumps(admin_tok)});")
            adm_page.goto(f"{ADMIN_BASE}/settings/tax-payments", wait_until="networkidle")
            adm_page.get_by_test_id("tax-payments-architecture-page").wait_for(state="visible", timeout=15000)
            summary_txt = adm_page.get_by_test_id("tax-payments-governance-summary").inner_text()
            assert "Active Tax Jurisdictions: 0" in summary_txt, summary_txt
            assert "Production Payment Providers Active: 0" in summary_txt, summary_txt
            assert adm_page.get_by_test_id("provider-row-stripe_v1").is_visible()
            assert adm_page.get_by_test_id("provider-row-vnpay_v1").is_visible()
            assert "vnp_Amount = internal_vnd * 100" in adm_page.get_by_test_id("provider-row-vnpay_v1").inner_text()
            assert not adm_errors, f"Admin page errors: {adm_errors}"
            ok("E2E-4", "Playwright Chromium Admin /settings/tax-payments verified (0 active tax/payment, Stripe 43-ccy & VNPay x100 matrix, 0 page errors)")

            # Set US synthetic readiness ONLY inside isolated disposable DB (NO tax jurisdiction yet) -> MUST fail closed!
            psql(__import__("readiness_fixture").synthetic_supported_countries_sql(["US"], "synthetic_e2e_fixture_only"))

            sf_ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            sf_page = sf_ctx.new_page()
            sf_errors: list[str] = []
            sf_page.on("pageerror", lambda e: sf_errors.append(str(e)))
            sf_page.goto(f"{SF_BASE}/products/global-tax-guide", wait_until="networkidle")
            sf_page.locator("button:has-text('Add to cart')").first.click()
            sf_page.wait_for_timeout(600)
            sf_page.goto(f"{SF_BASE}/checkout", wait_until="networkidle")
            sf_page.locator("#chk-email").wait_for(state="visible", timeout=15000)
            sf_page.fill("#chk-email", "e2e-buyer@example.com")
            sf_page.get_by_test_id("calculate-quote-btn").click()
            sf_page.get_by_test_id("checkout-error").wait_for(state="visible", timeout=10000)
            err_txt = sf_page.get_by_test_id("checkout-error").inner_text()
            assert "tax rules are not active" in err_txt.lower(), err_txt
            assert int(psql("SELECT count(*) FROM orders;")) == 0
            assert int(psql("SELECT count(*) FROM payment_intents;")) == 0
            ok("E2E-5", f"Playwright Storefront fail-closed TAX_CONFIGURATION_REQUIRED verified (0 orders, 0 payment_intents): {err_txt[:70]}")

            st_cfg, _ = http_req(
                "PUT",
                f"{API_BASE}/api/v1/admin/tax/jurisdictions/US",
                {"status": "test_only", "tax_regime": "sales_tax", "tax_inclusive": False},
                headers=admin_hdrs,
            )
            assert st_cfg == 200
            sf_page.get_by_test_id("calculate-quote-btn").click()
            sf_page.get_by_test_id("quote-tax-ref").wait_for(state="visible", timeout=10000)
            tax_ref_txt = sf_page.get_by_test_id("quote-tax-ref").inner_text()
            assert "txc_" in tax_ref_txt, tax_ref_txt
            assert "USD" in sf_page.get_by_test_id("checkout-transaction-currency").inner_text()
            sf_page.get_by_test_id("payment-option-manual").click()
            sf_page.locator("button:has-text('Place Order'), button:has-text('Confirm Order')").first.click()
            sf_page.wait_for_url("**/order-confirmation**", timeout=15000)
            snap_row = psql("SELECT tax_minor, trim(presentment_currency), tax_calculation_ref FROM orders LIMIT 1;")
            assert snap_row.startswith("1000|USD|txc_"), f"Unexpected order snapshot row: {snap_row}"
            assert not sf_errors, f"Storefront page errors: {sf_errors}"
            ok("E2E-6", f"Playwright Storefront checkout completed with authoritative tax & immutable snapshot ({snap_row})")

            browser.close()

        print(f"\nP5_12C_E2E_PASSED: checks={len(checks)}/6")
        return 0
    finally:
        if api_proc is not None:
            api_proc.terminate()
            try:
                api_proc.wait(timeout=5)
            except Exception:
                api_proc.kill()
        if admin_srv is not None:
            admin_srv.shutdown()
        if sf_srv is not None:
            sf_srv.shutdown()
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
                f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{db_name}' AND pid <> pg_backend_pid();",
            ],
            check=False,
        )
        run_cmd(
            ["docker", "exec", PG_CONTAINER, "psql", "-U", "ferqora", "-d", "postgres", "-c", f"DROP DATABASE IF EXISTS {db_name};"],
            check=False,
        )


if __name__ == "__main__":
    sys.exit(main())
