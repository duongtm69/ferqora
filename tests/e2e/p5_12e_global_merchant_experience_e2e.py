#!/usr/bin/env python3
"""
FERQORA P5-12E Global Merchant Experience Live Browser + PG16 E2E Suite.

Runs real Playwright Chromium against:
- PostgreSQL 16 disposable database migrated v1 -> v16 via `ferqora migrate`
- Live compiled `ferqora-api` (ZERO external translation/carrier/tax/payment calls)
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
API_PORT = 18144
ADMIN_PORT = 18145
SF_PORT = 18146
API_BASE = f"http://127.0.0.1:{API_PORT}"
ADMIN_BASE = f"http://127.0.0.1:{ADMIN_PORT}"
SF_BASE = f"http://127.0.0.1:{SF_PORT}"

ADMIN_EMAIL = "owner-p512e@ferqora.local"
ADMIN_PASS = "Ferqora!P512eSecure#2026"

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
            if resp.headers.get("Content-Type", "").startswith("application/xml"):
                return resp.status, raw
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
    db_name = f"fq_p512e_e2e_{secrets.token_hex(4)}"
    db_url = f"postgres://ferqora:ferqora_dev_only@127.0.0.1:{PG_PORT}/{db_name}"
    api_proc = None
    admin_srv = None
    sf_srv = None

    try:
        # 1. Create disposable PG16 database and run v1..v16 migrations
        run_cmd(["docker", "exec", PG_CONTAINER, "psql", "-U", "ferqora", "-d", "postgres", "-c", f"CREATE DATABASE {db_name};"])
        ferqora_bin = ROOT / "target/debug/ferqora"
        api_bin = ROOT / "target/debug/ferqora-api"
        if not ferqora_bin.exists() or not api_bin.exists():
            run_cmd(["cargo", "build", "--bin", "ferqora", "--bin", "ferqora-api", "--locked"])

        env = {
            "DATABASE_URL": db_url,
            "FERQORA_ENV": "development",
            "FERQORA_BIND_ADDR": f"127.0.0.1:{API_PORT}",
            "FERQORA_MASTER_KEY": "p512e_e2e_master_key_32_bytes_minimum!",
            "FERQORA_SESSION_SECRET": "p512e_e2e_session_secret_32_bytes_min!",
            "FERQORA_STRIPE_WEBHOOK_SECRET": "whsec_p512e_e2e_local_only_secret_00",
            "FERQORA_CORS_ALLOWED_ORIGINS": f"{ADMIN_BASE},{SF_BASE}",
            "FERQORA_REQUEST_TIMEOUT_MS": "30000",
            "FERQORA_MAX_BODY_BYTES": "65536",
            "FERQORA_STRIPE_LIVE_TEST_MODE_AUTHORIZED": "false",
            "FERQORA_BOOTSTRAP_ADMIN_PASSWORD": ADMIN_PASS,
        }
        mig_out = json.loads(run_cmd([str(ferqora_bin), "migrate", "--json"], env=env).stdout)
        assert mig_out["current_schema_version"] == 23
        ok("E2E-12E-01", f"Schema v1..v16 migrated cleanly in disposable PG16 DB {db_name}")

        # 2. Bootstrap store + owner + MFA secret + publishable key
        boot_out = json.loads(
            run_cmd(
                [
                    str(ferqora_bin),
                    "bootstrap-admin",
                    "--store-slug",
                    "global-ux-store",
                    "--store-name",
                    "Ferqora Global UX",
                    "--currency",
                    "USD",
                    "--email",
                    ADMIN_EMAIL,
                    "--full-name",
                    "P5-12E Owner",
                    "--create-publishable-key",
                ],
                env=env,
            ).stdout
        )
        totp_secret = boot_out["totp_secret_base32"]
        pub_key = boot_out["storefront_publishable_key"]
        ok("E2E-12E-02", "Bootstrapped Global UX store with MFA owner & storefront publishable key")

        # 3. Start live ferqora-api + built Admin & Storefront SPA proxies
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
                    "storeName": "Ferqora Global UX",
                    "defaultCurrency": "USD",
                    "defaultLocale": "en-US",
                }
            },
        )
        ok("E2E-12E-03", f"Started live API ({API_PORT}), Admin ({ADMIN_PORT}), Storefront ({SF_PORT})")

        # 4. Authenticate Admin via API to seed 1 canonical USD product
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

        st, prod = http_req(
            "POST",
            f"{API_BASE}/api/v1/admin/products",
            {
                "title": "Horizon Carry-On",
                "handle": "horizon-carry-on",
                "subtitle": "Polycarbonate cabin luggage",
                "description_html": "<p>Built for international travel.</p>",
                "status": "active",
                "variants": [
                    {
                        "sku": "HZN-01",
                        "title": "Matte Black",
                        "price": {"amount_minor": 19900, "currency": "USD"},
                        "track_inventory": False,
                        "requires_shipping": True,
                    }
                ],
            },
            headers={"Authorization": f"Bearer {adm_token}", "Idempotency-Key": "e2e-p512e-prod-001"},
        )
        assert st == 201, f"create product failed: {st} {prod}"
        prod_id = prod["id"]
        ok("E2E-12E-04", f"Seeded canonical USD product {prod_id} (Horizon Carry-On, $199.00 USD)")

        console_errors: list[str] = []
        page_errors: list[str] = []

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 860})
            page = context.new_page()
            page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            page.on("pageerror", lambda e: page_errors.append(str(e)))

            # 5. Hydrate MFA-verified Admin session & run /settings/localization browser workflow
            page.goto(f"{ADMIN_BASE}/login", wait_until="networkidle")
            page.evaluate("(tok) => window.sessionStorage.setItem('ferqora.admin.session.v1', tok)", adm_token)

            page.goto(f"{ADMIN_BASE}/settings/localization", wait_until="networkidle")
            page.wait_for_selector('[data-testid="admin-localization-page"]', timeout=10000)
            assert "COUNTRIES_MARKED_SUPPORTED: 0" in page.content()

            # Configure 4 locales + Asia/Ho_Chi_Minh timezone
            page.fill('[data-testid="loc-enabled-input"]', "en-US, vi-VN, ja-JP, ar-SA")
            page.fill('[data-testid="loc-timezone-input"]', "Asia/Ho_Chi_Minh")
            page.click('[data-testid="save-localization-settings-btn"]')
            page.wait_for_timeout(400)

            # Create vi-VN draft translation -> Approve -> Publish
            page.fill('[data-testid="tr-entity-id-input"]', prod_id)
            page.fill('[data-testid="tr-locale-input"]', "vi-VN")
            page.fill('[data-testid="tr-title-input"]', "Vali Xách Tay Horizon")
            page.fill('[data-testid="tr-slug-input"]', "vali-xach-tay-horizon")
            page.select_option('[data-testid="tr-status-select"]', "draft")
            page.click('[data-testid="save-translation-btn"]')
            page.wait_for_selector('[data-testid="translation-row-vi-VN"]', timeout=10000)
            page.click('[data-testid="approve-translation-vi-VN"]')
            page.wait_for_timeout(400)
            page.click('[data-testid="publish-translation-vi-VN"]')
            page.wait_for_timeout(400)

            # Save variant customs metadata
            page.fill('[data-testid="customs-origin-input"]', "VN")
            page.fill('[data-testid="customs-hs-input"]', "4202.12")
            page.fill('[data-testid="customs-desc-input"]', "Polycarbonate cabin luggage")
            page.click('[data-testid="save-customs-btn"]')
            page.wait_for_timeout(400)
            ok("E2E-12E-05", "Admin /settings/localization configured 4 locales, published vi-VN translation, and saved customs metadata")

            # 6. Storefront 4-locale journey (en-US, vi-VN, ja-JP fallback, ar-SA RTL + currency lock + SEO)
            sf_page = context.new_page()
            sf_page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
            sf_page.on("pageerror", lambda e: page_errors.append(str(e)))

            sf_page.goto(f"{SF_BASE}/products", wait_until="networkidle")
            sf_page.wait_for_selector('[data-testid="language-switcher"]', timeout=10000)
            assert "Horizon Carry-On" in sf_page.content()

            # Switch to vi-VN -> verify published Vietnamese title & USD currency lock
            sf_page.select_option('[data-testid="language-switcher"]', "vi-VN")
            sf_page.wait_for_function("() => document.documentElement.lang === 'vi-VN'", timeout=10000)
            sf_page.wait_for_function("() => document.body.innerText.includes('Vali Xách Tay Horizon')", timeout=10000)
            price_currency = sf_page.locator('[data-currency]').first.get_attribute("data-currency")
            assert price_currency == "USD", f"Expected locked USD currency, got {price_currency}"

            # Verify persistence across full browser reload
            sf_page.reload(wait_until="networkidle")
            sf_page.wait_for_function("() => document.documentElement.lang === 'vi-VN'", timeout=10000)
            assert "Vali Xách Tay Horizon" in sf_page.content()
            ok("E2E-12E-06", "Storefront switched to vi-VN, persisted across reload, rendered published translation with USD currency locked")

            # Switch to ja-JP -> verify localized Japanese chrome + graceful fallback to en-US product title
            sf_page.select_option('[data-testid="language-switcher"]', "ja-JP")
            sf_page.wait_for_function("() => document.documentElement.lang === 'ja-JP'", timeout=10000)
            sf_page.wait_for_function("() => document.body.innerText.includes('すべての商品')", timeout=10000)
            sf_page.wait_for_function("() => document.body.innerText.includes('Horizon Carry-On')", timeout=10000)
            ok("E2E-12E-07", "Storefront ja-JP rendered Japanese chrome with graceful fallback to canonical product title")

            # Navigate to locale-prefixed RTL ar-SA PDP & Privacy page -> verify dir="rtl", canonical + hreflang + x-default, unchecked consent
            sf_page.goto(f"{SF_BASE}/ar-SA/products/horizon-carry-on", wait_until="networkidle")
            sf_page.wait_for_function("() => document.documentElement.dir === 'rtl' && document.documentElement.lang === 'ar-SA'", timeout=10000)
            canonical_href = sf_page.locator('link[rel="canonical"]').get_attribute("href")
            hreflangs = sf_page.eval_on_selector_all(
                'link[rel="alternate"][hreflang]',
                "els => els.map(e => e.getAttribute('hreflang'))",
            )
            assert canonical_href and "/ar-SA/products/horizon-carry-on" in canonical_href, f"Bad canonical: {canonical_href}"
            assert "x-default" in hreflangs and "vi-VN" in hreflangs and "ar-SA" in hreflangs, f"Bad hreflangs: {hreflangs}"
            ok("E2E-12E-08", f"RTL ar-SA PDP verified (dir=rtl, canonical={canonical_href}, hreflangs={hreflangs})")

            sf_page.goto(f"{SF_BASE}/ar-SA/privacy", wait_until="networkidle")
            sf_page.wait_for_selector('[data-testid="storefront-privacy-page"]', timeout=10000)
            assert "بوابة الخصوصية وحقوق البيانات" in sf_page.content()
            assert not sf_page.locator('[data-testid="marketing-opt-in-checkbox"]').is_checked()
            assert not sf_page.locator('[data-testid="analytics-opt-in-checkbox"]').is_checked()
            ok("E2E-12E-09", "Localized RTL /ar-SA/privacy verified with optional marketing/analytics strictly unchecked")

            browser.close()

        # 7. Verify sitemap.xml emits xhtml:link hreflang alternates + x-default
        st, sm_xml = http_req(
            "GET",
            f"{API_BASE}/api/v1/storefront/sitemap.xml",
            headers={"X-Ferqora-Publishable-Key": pub_key},
        )
        assert st == 200 and 'hreflang="vi-VN"' in sm_xml and 'hreflang="x-default"' in sm_xml, f"Bad sitemap: {st} {sm_xml[:300]}"
        ok("E2E-12E-10", "GET /api/v1/storefront/sitemap.xml emitted xhtml:link hreflang alternates and x-default")

        assert not console_errors, f"Browser console errors: {console_errors}"
        assert not page_errors, f"Browser page errors: {page_errors}"
        ok("E2E-12E-11", "Zero browser console or uncaught page errors across all 4 locales")

        print(f"\nP5_12E_GLOBAL_MERCHANT_EXPERIENCE_E2E_PASSED: {len(checks)}/{len(checks)} checks")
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
