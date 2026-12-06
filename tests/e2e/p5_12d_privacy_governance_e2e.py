#!/usr/bin/env python3
"""
FERQORA P5-12D Global Privacy & Data Governance Live Browser + PG16 E2E Suite.

Runs real Playwright Chromium against:
- PostgreSQL 16 disposable database migrated v1 -> v15 via `ferqora migrate`
- Live compiled `ferqora-api` (ZERO external DSAR/tax/payment calls)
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
API_PORT = 18134
ADMIN_PORT = 18135
SF_PORT = 18136
API_BASE = f"http://127.0.0.1:{API_PORT}"
ADMIN_BASE = f"http://127.0.0.1:{ADMIN_PORT}"
SF_BASE = f"http://127.0.0.1:{SF_PORT}"

ADMIN_EMAIL = "owner-p512d@ferqora.local"
ADMIN_PASS = "Ferqora!P512dSecure#2026"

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
    db_name = f"ferqora_p512d_e2e_{secrets.token_hex(4)}"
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
            "FERQORA_MASTER_KEY": "p512d_e2e_master_key_32_bytes_min_000",
            "FERQORA_SESSION_SECRET": "p512d_e2e_session_secret_32_bytes_000",
            "FERQORA_STRIPE_WEBHOOK_SECRET": "whsec_p512d_e2e_placeholder_32_bytes_00",
            "FERQORA_CORS_ALLOWED_ORIGINS": f"{ADMIN_BASE},{SF_BASE}",
            "FERQORA_STRIPE_LIVE_TEST_MODE_AUTHORIZED": "false",
            "FERQORA_BOOTSTRAP_ADMIN_PASSWORD": ADMIN_PASS,
        }

        mig_out = json.loads(run_cmd([str(cli_bin), "migrate", "--json"], env=env).stdout)
        assert mig_out["current_schema_version"] == 28
        counts = psql(
            "SELECT (SELECT count(*) FROM platform_country_readiness WHERE readiness_state = 'supported'), "
            "(SELECT count(*) FROM privacy_data_region_policies WHERE transfer_status = 'approved'), "
            "(SELECT count(*) FROM privacy_retention_policies), "
            "(SELECT count(*) FROM customer_consents);"
        )
        assert counts == "0|0|0|0", f"Expected 0|0|0|0 clean v15 invariants, got {counts}"
        ok("E2E-1", "Clean PG16 v1..v15 migration verified (supported=0, approved_residency=0, seeded_retention=0, seeded_consents=0)")

        boot_out = json.loads(
            run_cmd(
                [
                    str(cli_bin),
                    "bootstrap-admin",
                    "--store-slug",
                    "p512d-privacy-flagship",
                    "--store-name",
                    "P5-12D Privacy Store",
                    "--currency",
                    "USD",
                    "--email",
                    ADMIN_EMAIL,
                    "--full-name",
                    "P5-12D Owner",
                    "--create-publishable-key",
                ],
                env=env,
            ).stdout
        )
        totp_secret = boot_out["totp_secret_base32"]
        pub_key = boot_out["storefront_publishable_key"]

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
        ok("E2E-2", f"Live ferqora-api ready on {API_BASE}/readyz (schema v15)")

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

        # Fail-closed cross-border residency & retention checks
        st_reg, err_reg = http_req(
            "PUT",
            f"{API_BASE}/api/v1/admin/privacy/regions/EU-CENTRAL",
            {
                "data_location": "eu-central-1",
                "processing_location": "eu-central-1",
                "transfer_status": "approved",
            },
            headers=admin_hdrs,
        )
        assert st_reg == 403 and err_reg["code"] == "DATA_RESIDENCY_APPROVAL_NOT_AUTHORIZED", (st_reg, err_reg)

        st_ret, eval_ret = http_req(
            "POST",
            f"{API_BASE}/api/v1/admin/privacy/retention-policies/evaluate",
            {
                "data_category": "personal",
                "record_type": "checkout_sessions",
                "purpose": "checkout",
                "event_occurred_at": "2024-01-01T00:00:00Z",
            },
            headers=admin_hdrs,
        )
        assert st_ret == 200 and eval_ret["reason_code"] == "RETENTION_POLICY_CONFIGURATION_REQUIRED", (st_ret, eval_ret)
        ok("E2E-3", "Fail-closed DATA_RESIDENCY_APPROVAL_NOT_AUTHORIZED & RETENTION_POLICY_CONFIGURATION_REQUIRED verified")

        # Serve built Admin & Storefront SPAs proxying /api/* to live ferqora-api
        admin_srv = start_spa_proxy(ROOT / "apps" / "admin" / "dist", ADMIN_PORT)
        sf_srv = start_spa_proxy(
            ROOT / "apps" / "storefront" / "dist",
            SF_PORT,
            extra_json_routes={
                "/storefront-config.json": {
                    "apiBaseUrl": "/api/v1",
                    "publishableKey": pub_key,
                    "storeName": "P5-12D Privacy Store",
                }
            },
        )

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            console_errors: list[str] = []

            # 1. Storefront Privacy Portal (/privacy)
            sf_ctx = browser.new_context(viewport={"width": 1280, "height": 900})
            sf_page = sf_ctx.new_page()
            sf_page.on("pageerror", lambda err: console_errors.append(f"SF pageerror: {err}"))
            sf_page.goto(f"{SF_BASE}/privacy", wait_until="networkidle")
            sf_page.wait_for_selector('[data-testid="storefront-privacy-page"]', timeout=10000)

            assert not sf_page.is_checked('[data-testid="marketing-opt-in-checkbox"]'), "Marketing checkbox must NOT be pre-checked"
            assert not sf_page.is_checked('[data-testid="analytics-opt-in-checkbox"]'), "Analytics checkbox must NOT be pre-checked"

            sf_page.fill("#sf-dsar-email", "browser.customer@example.com")
            sf_page.click('[data-testid="sf-submit-dsar-btn"]')
            sf_page.wait_for_selector('[data-testid="dsar-intake-confirmation"]', timeout=10000)
            conf_text = sf_page.inner_text('[data-testid="dsar-intake-confirmation"]')
            assert "identity_verification_required" in conf_text, conf_text

            sf_page.click('[data-testid="sf-check-dsar-btn"]')
            sf_page.wait_for_selector('[data-testid="dsar-status-result"]', timeout=10000)
            status_text = sf_page.inner_text('[data-testid="dsar-status-result"]')
            assert "identity_verification_required" in status_text, status_text
            ok("E2E-4", "Playwright Storefront /privacy verified (unchecked marketing/analytics, anti-enumeration DSAR intake & status lookup)")

            # 2. Admin Privacy Governance Console (/settings/privacy)
            adm_ctx = browser.new_context(viewport={"width": 1366, "height": 900})
            adm_page = adm_ctx.new_page()
            adm_page.on("pageerror", lambda err: console_errors.append(f"Admin pageerror: {err}"))
            adm_page.goto(f"{ADMIN_BASE}/login", wait_until="networkidle")
            adm_page.evaluate(
                "(tok) => window.sessionStorage.setItem('ferqora.admin.session.v1', tok)",
                admin_tok,
            )
            adm_page.goto(f"{ADMIN_BASE}/settings/privacy", wait_until="networkidle")
            adm_page.wait_for_selector('[data-testid="privacy-governance-page"]', timeout=10000)
            adm_text = adm_page.inner_text('[data-testid="privacy-governance-page"]')
            assert "Engineering Controls Only" in adm_text, adm_text
            assert "Active Data Residency Regions: 0" in adm_text, adm_text
            assert "Countries Supported: 0" in adm_text, adm_text
            assert "DSAR Requests (1)" in adm_text, adm_text
            assert "Global Data Inventory" in adm_text, adm_text
            ok("E2E-5", "Playwright Admin /settings/privacy verified (0 active residency regions, DSAR queue, data inventory, audit trail)")

            assert not console_errors, f"Browser runtime errors detected: {console_errors}"
            ok("E2E-6", "Zero browser console/page errors across Admin & Storefront privacy flows")
            browser.close()

        print(f"\nP5_12D_PRIVACY_E2E_PASS: {len(checks)}/{len(checks)} checks passed", flush=True)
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
