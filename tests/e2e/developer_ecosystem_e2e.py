#!/usr/bin/env python3
"""
FERQORA Phase 5-02 End-to-End Developer Ecosystem Integration Suite.

Exercises REAL:
- PostgreSQL 16 database (`localhost:55432`)
- Compiled `ferqora` CLI (`theme init`, `theme validate`, `extension init`, `extension validate`, `migrate`, `bootstrap-admin`)
- Real `ferqora-api` and `ferqora-worker` processes
- Real `npm pack` tarballs of `@ferqora/theme-sdk` and `@ferqora/extension-sdk` installed into clean isolated projects
- Real `apps/storefront` rendered in headless Playwright Chromium with a CLI-scaffolded custom theme
- Real out-of-process extension service authenticating to `ferqora-api` (`int_app_...`), enforcing least privilege,
  and processing/rejecting signed webhooks (`X-Ferqora-Signature`).
"""
import base64
import hashlib
import hmac
import http.server
import json
import os
import shutil
import signal
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCREENSHOT_DIR = ROOT / "reports" / "phase-5" / "screenshots"
PG_CONTAINER = os.environ.get("FERQORA_PG_CONTAINER", "ferqora-pg16-phase2")
PG_PORT = int(os.environ.get("FERQORA_PG_PORT", "55432"))
DB_NAME = "ferqora_p502_e2e"
DB_URL = f"postgres://ferqora:ferqora_dev_only@127.0.0.1:{PG_PORT}/{DB_NAME}"
API_PORT = 18180
API_BASE = f"http://127.0.0.1:{API_PORT}"
SF_PORT = 18181
SF_BASE = f"http://127.0.0.1:{SF_PORT}"
EXT_PORT = 18787
EXT_BASE = f"http://127.0.0.1:{EXT_PORT}"

MASTER_KEY = "p502_e2e_master_key_with_high_entropy_0123456789abcdef"
SESSION_SECRET = "p502_e2e_session_secret_with_high_entropy_0123456789"
ADMIN_EMAIL = "dev-owner@p502.ferqora.app"
ADMIN_PASS = "P502DevOwner!Pass2026#"

checks = []


def ok(cid: str, msg: str) -> None:
    checks.append((cid, msg))
    print(f"  [PASS] {cid}: {msg}", flush=True)


def run_cmd(cmd, cwd=ROOT, env=None, check=True):
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    res = subprocess.run(cmd, cwd=str(cwd), env=merged_env, text=True, capture_output=True)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={res.returncode}): {' '.join(cmd)}\n"
            f"--- STDOUT ---\n{res.stdout}\n--- STDERR ---\n{res.stderr}"
        )
    return res


def compute_totp(secret_b32: str, step_offset: int = 0) -> str:
    padded = secret_b32.upper() + "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode(padded)
    counter = int(time.time() // 30) + step_offset
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[off : off + 4])[0] & 0x7FFFFFFF
    return f"{code % 1_000_000:06d}"


def http_req(method: str, url: str, body=None, headers=None):
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        if isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        elif isinstance(body, str):
            data = body.encode("utf-8")
        else:
            data = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw) if raw else None
            except json.JSONDecodeError:
                parsed = raw
            return resp.status, dict(resp.headers), parsed
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            parsed = raw
        return e.code, dict(e.headers), parsed


def start_storefront_proxy_server(dist_dir: Path, publishable_key: str):
    """Serves built apps/storefront SPA + /storefront-config.json and proxies /api/* to ferqora-api."""
    sf_config = json.dumps(
        {
            "apiBaseUrl": "/api/v1",
            "publishableKey": publishable_key,
            "storeName": "Aurora Goods Demo",
            "currency": "USD",
            "locale": "en-US",
        }
    ).encode("utf-8")

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(dist_dir), **kwargs)

        def log_message(self, format, *args):
            pass

        def _proxy_api(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else None
            fwd_headers = {}
            for k, v in self.headers.items():
                if k.lower() not in ("host", "content-length", "connection"):
                    fwd_headers[k] = v
            req = urllib.request.Request(f"{API_BASE}{self.path}", data=body, headers=fwd_headers, method=self.command)
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    payload = resp.read()
                    self.send_response(resp.status)
                    for k, v in resp.headers.items():
                        if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                            self.send_header(k, v)
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
            except urllib.error.HTTPError as e:
                payload = e.read()
                self.send_response(e.code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        def do_GET(self):
            if self.path.startswith("/api/"):
                return self._proxy_api()
            if self.path == "/storefront-config.json":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(sf_config)))
                self.end_headers()
                self.wfile.write(sf_config)
                return
            candidate = dist_dir / self.path.lstrip("/").split("?")[0]
            if self.path == "/" or not candidate.is_file():
                self.path = "/index.html"
            return super().do_GET()

        def do_POST(self):
            return self._proxy_api()

    httpd = socketserver.TCPServer(("127.0.0.1", SF_PORT), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd


def main():
    SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)
    work_dir = Path(tempfile.mkdtemp(prefix="ferqora_p502_e2e_"))
    api_proc = None
    worker_proc = None
    ext_proc = None
    sf_httpd = None

    try:
        # Build Rust binaries if not already built
        ferqora_bin = ROOT / "target" / "debug" / "ferqora"
        api_bin = ROOT / "target" / "debug" / "ferqora-api"
        worker_bin = ROOT / "target" / "debug" / "ferqora-worker"
        if not (ferqora_bin.is_file() and api_bin.is_file() and worker_bin.is_file()):
            run_cmd(["cargo", "build", "--offline", "--bin", "ferqora", "--bin", "ferqora-api", "--bin", "ferqora-worker"])

        # D01 — Local npm pack & clean external project import verification
        pack_dir = work_dir / "packed"
        pack_dir.mkdir()
        theme_pack = json.loads(
            run_cmd(["npm", "pack", "--json", "--pack-destination", str(pack_dir)], cwd=ROOT / "packages" / "theme-sdk").stdout
        )[0]
        ext_pack = json.loads(
            run_cmd(["npm", "pack", "--json", "--pack-destination", str(pack_dir)], cwd=ROOT / "packages" / "extension-sdk").stdout
        )[0]

        theme_tgz = pack_dir / theme_pack["filename"]
        ext_tgz = pack_dir / ext_pack["filename"]

        # Verify clean tarball contents (zero secrets, zero .env, zero test/src leakage)
        for label, meta in [("theme-sdk", theme_pack), ("extension-sdk", ext_pack)]:
            paths = [f["path"] for f in meta["files"]]
            assert any(p.startswith("dist/") for p in paths), f"{label} missing dist/"
            assert any(p.startswith("schemas/") for p in paths), f"{label} missing schemas/"
            assert "README.md" in paths and "LICENSE" in paths, f"{label} missing README.md or LICENSE"
            for forbidden in (".env", ".dump", ".sha256", "test/", "src/"):
                assert not any(forbidden in p for p in paths), f"{label} leaked forbidden file matching {forbidden}: {paths}"

        clean_consumer = work_dir / "clean-consumer"
        clean_consumer.mkdir()
        (clean_consumer / "package.json").write_text(json.dumps({"name": "clean-consumer", "type": "module", "private": True}), encoding="utf-8")
        run_cmd(["npm", "install", "--offline", "--no-audit", "--no-fund", str(theme_tgz), str(ext_tgz)], cwd=clean_consumer)
        verify_import_script = (
            "import * as t from '@ferqora/theme-sdk';"
            "import * as e from '@ferqora/extension-sdk';"
            "import tmSchema from '@ferqora/theme-sdk/schemas/theme-manifest.v1.schema.json' with { type: 'json' };"
            "import emSchema from '@ferqora/extension-sdk/schemas/extension-manifest.v1.schema.json' with { type: 'json' };"
            "if (typeof t.validateThemePackage !== 'function' || typeof e.FerqoraExtensionClient !== 'function') process.exit(1);"
            "if (tmSchema.properties.schema_version.const !== 1 || emSchema.properties.schema_version.const !== 1) process.exit(1);"
            "console.log('CLEAN_PACK_IMPORT_OK');"
        )
        imp_res = run_cmd(["node", "--input-type=module", "-e", verify_import_script], cwd=clean_consumer)
        assert "CLEAN_PACK_IMPORT_OK" in imp_res.stdout
        ok("D01", f"Packed & clean-imported {theme_pack['filename']} ({len(theme_pack['files'])} files) and {ext_pack['filename']} ({len(ext_pack['files'])} files)")

        # D02 — CLI Theme Init -> Edit -> CLI Validate -> SDK Test & Payload Pack
        theme_dir = work_dir / "aurora-goods"
        run_cmd([str(ferqora_bin), "theme", "init", "aurora-goods", "--dir", str(theme_dir), "--json"])
        cfg_path = theme_dir / "theme.config.json"
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        cfg["tokens"]["colors"]["brand_primary"] = "#9A3412"
        cfg["tokens"]["colors"]["brand_primary_hover"] = "#7C2D12"
        cfg["sections"]["announcement_bar"]["text"] = "Aurora Goods · Custom Theme Scaffolded by FERQORA CLI"
        cfg["sections"]["hero"]["eyebrow"] = "CUSTOM CLI THEME"
        cfg["sections"]["hero"]["heading"] = "Aurora Goods — Built with FERQORA Theme SDK."
        cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")

        tv_res = json.loads(run_cmd([str(ferqora_bin), "theme", "validate", str(theme_dir), "--json"]).stdout)
        assert tv_res["valid"] is True and tv_res["validation_scope"] == "static_only" and len(tv_res["normalized_etag"]) == 64

        run_cmd(["npm", "install", "--offline", "--no-audit", "--no-fund", str(theme_tgz)], cwd=theme_dir)
        run_cmd(["npm", "test"], cwd=theme_dir)
        payload_json = json.loads(run_cmd(["npm", "run", "--silent", "pack:payload"], cwd=theme_dir).stdout)
        assert payload_json["theme_id"] == "aurora-goods"
        ok("D02", "CLI scaffolded, customized, statically validated & SDK-tested theme 'aurora-goods'")

        # D03 — Provision fresh PostgreSQL 16 DB, migrate, bootstrap admin + publishable key, start API + Worker
        run_cmd(["docker", "exec", PG_CONTAINER, "dropdb", "-U", "ferqora", "--if-exists", DB_NAME])
        run_cmd(["docker", "exec", PG_CONTAINER, "createdb", "-U", "ferqora", DB_NAME])
        base_env = {
            "DATABASE_URL": DB_URL,
            "FERQORA_ENV": "test",
            "FERQORA_BIND_ADDR": f"127.0.0.1:{API_PORT}",
            "FERQORA_MASTER_KEY": MASTER_KEY,
            "FERQORA_SESSION_SECRET": SESSION_SECRET,
            "FERQORA_STRIPE_WEBHOOK_SECRET": "whsec_p502_e2e_test_secret_0123456789",
            "FERQORA_RUN_MIGRATIONS_ON_STARTUP": "false",
            "FERQORA_CORS_ALLOWED_ORIGINS": SF_BASE,
            "FERQORA_BOOTSTRAP_ADMIN_PASSWORD": ADMIN_PASS,
        }
        mig_out = json.loads(run_cmd([str(ferqora_bin), "migrate", "--json"], env=base_env).stdout)
        assert mig_out["current_schema_version"] == 18

        boot_out = json.loads(
            run_cmd(
                [
                    str(ferqora_bin),
                    "bootstrap-admin",
                    "--store-slug",
                    "aurora-store",
                    "--store-name",
                    "Aurora Store",
                    "--email",
                    ADMIN_EMAIL,
                    "--full-name",
                    "Aurora Owner",
                    "--currency",
                    "USD",
                    "--create-publishable-key",
                ],
                env=base_env,
            ).stdout
        )
        pub_key = boot_out["storefront_publishable_key"]
        totp_secret = boot_out["totp_secret_base32"]

        api_proc = subprocess.Popen([str(api_bin)], env={**os.environ, **base_env}, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        worker_proc = subprocess.Popen([str(worker_bin)], env={**os.environ, **base_env}, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for _ in range(40):
            try:
                st, _, _ = http_req("GET", f"{API_BASE}/readyz")
                if st == 200:
                    break
            except Exception:
                pass
            time.sleep(0.25)
        else:
            raise RuntimeError("ferqora-api did not become ready on /readyz")

        # Owner Login + MFA -> Admin Bearer Token (with Step-Up MFA window)
        st, _, login_res = http_req("POST", f"{API_BASE}/api/v1/admin/auth/login", {"email": ADMIN_EMAIL, "password": ADMIN_PASS})
        assert st == 200 and login_res.get("mfa_challenge_token"), f"Login failed: {st} {login_res}"
        st, _, mfa_res = http_req(
            "POST",
            f"{API_BASE}/api/v1/admin/auth/mfa/verify",
            {"totp_code": compute_totp(totp_secret)},
            headers={"Authorization": f"Bearer {login_res['mfa_challenge_token']}"},
        )
        assert st == 200 and mfa_res.get("access_token"), f"MFA verify failed: {st} {mfa_res}"
        admin_token = mfa_res["access_token"]
        admin_headers = {"Authorization": f"Bearer {admin_token}", "X-Step-Up-Verified": "true"}
        ok("D03", "Live PostgreSQL 16 (v12), ferqora-api, ferqora-worker & Admin MFA session operational")

        # D04 — Publish CLI-scaffolded custom theme & render in live Storefront Chrome
        st, _, draft = http_req("PUT", f"{API_BASE}/api/v1/admin/themes", payload_json, headers=admin_headers)
        assert st in (200, 201), f"PUT /admin/themes failed: {st} {draft}"
        st, _, pub = http_req("POST", f"{API_BASE}/api/v1/admin/themes/{draft['id']}/publish", {}, headers=admin_headers)
        assert st == 200, f"POST publish failed: {st} {pub}"

        st, sf_hdrs, live_theme = http_req(
            "GET", f"{API_BASE}/api/v1/storefront/theme", headers={"X-Ferqora-Publishable-Key": pub_key}
        )
        assert st == 200 and live_theme["theme_id"] == "aurora-goods"
        etag = sf_hdrs.get("ETag") or sf_hdrs.get("etag")
        assert etag
        st_304, _, _ = http_req(
            "GET",
            f"{API_BASE}/api/v1/storefront/theme",
            headers={"X-Ferqora-Publishable-Key": pub_key, "If-None-Match": etag},
        )
        assert st_304 == 304, f"Expected 304 Not Modified on ETag match, got {st_304}"

        sf_httpd = start_storefront_proxy_server(ROOT / "apps" / "storefront" / "dist", pub_key)
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": 1440, "height": 900})
            page.goto(f"{SF_BASE}/", wait_until="networkidle")
            page.wait_for_selector('h1:has-text("Aurora Goods — Built with FERQORA Theme SDK.")', timeout=10000)
            body_text = page.locator("body").inner_text()
            assert "Aurora Goods · Custom Theme Scaffolded by FERQORA CLI" in body_text
            page.screenshot(path=str(SCREENSHOT_DIR / "04-p502-custom-cli-theme-storefront.png"), full_page=True)
            browser.close()
        ok("D04", "Published CLI theme 'aurora-goods', verified ETag 304 & rendered live in Storefront Chrome")

        # D05 — CLI Extension Init -> Validate -> Install packed @ferqora/extension-sdk -> Run Tests
        ext_dir = work_dir / "aurora-ext"
        run_cmd([str(ferqora_bin), "extension", "init", "com.aurora.order-sync", "--dir", str(ext_dir), "--json"])
        ev_res = json.loads(run_cmd([str(ferqora_bin), "extension", "validate", str(ext_dir), "--json"]).stdout)
        assert ev_res["valid"] is True and ev_res["validation_scope"] == "static_only"

        run_cmd(["npm", "install", "--offline", "--no-audit", "--no-fund", str(ext_tgz)], cwd=ext_dir)
        run_cmd(["npm", "test"], cwd=ext_dir)
        ok("D05", "CLI scaffolded, statically validated & unit-tested extension 'com.aurora.order-sync'")

        # D06 — Register extension via live API, verify privileged-scope rejection & least-privilege enforcement
        evil_manifest = {
            "app_identifier": "com.evil.escalator",
            "name": "Evil Escalator",
            "description": "Attempts to request apps.manage",
            "version": "1.0.0",
            "publisher": "Evil",
            "sdk_constraint": "^1.0.0",
            "permissions": ["apps.manage"],
            "supported_events": ["order.placed.v1"],
        }
        st_evil, _, evil_res = http_req(
            "POST",
            f"{API_BASE}/api/v1/admin/apps",
            evil_manifest,
            headers={**admin_headers, "Idempotency-Key": "p502-evil-app-install-001"},
        )
        assert st_evil == 403 and evil_res["code"] == "SCOPE_FORBIDDEN_FOR_EXTENSION_APP", f"Expected 403, got {st_evil} {evil_res}"

        ext_manifest = json.loads((ext_dir / "ferqora.extension.json").read_text(encoding="utf-8"))
        install_payload = {
            "app_identifier": ext_manifest["app_identifier"],
            "name": ext_manifest["name"],
            "description": ext_manifest["description"],
            "version": ext_manifest["version"],
            "publisher": ext_manifest["publisher"],
            "sdk_constraint": ext_manifest["sdk_constraint"],
            "permissions": ext_manifest["permissions"],
            "supported_events": ext_manifest["supported_events"],
            "admin_extensions": [],
            "theme_extensions": [],
        }
        st_inst, _, installed_app = http_req(
            "POST",
            f"{API_BASE}/api/v1/admin/apps",
            install_payload,
            headers={**admin_headers, "Idempotency-Key": "p502-good-app-install-001"},
        )
        assert st_inst in (200, 201), f"POST /admin/apps failed: {st_inst} {installed_app}"
        app_api_key = installed_app["api_key"]
        app_wh_secret = installed_app["webhook_signing_secret"]
        assert app_api_key.startswith("int_app_") and app_wh_secret.startswith("whsec_")

        # Verify SDK client against LIVE ferqora-api: permitted scopes succeed, ungranted scopes fail 403
        live_client_check = f"""
import assert from 'node:assert/strict';
import {{ FerqoraExtensionClient, FerqoraExtensionApiError }} from '@ferqora/extension-sdk';

const client = new FerqoraExtensionClient({{
  baseUrl: {json.dumps(API_BASE + "/api/v1")},
  apiKey: {json.dumps(app_api_key)},
  maxRetries: 0,
}});

// 1. Permitted: orders.read
const orders = await client.listOrders({{ limit: 10 }});
assert.ok(Array.isArray(orders.items));

// 2. Permitted: webhooks.read
const subs = await client.listWebhookSubscriptions({{ limit: 10 }});
assert.ok(Array.isArray(subs.items));

// 3. Forbidden (not granted): inventory.write
await assert.rejects(
  () => client.syncInventoryBalance({{ sku: 'NO-SKU', location_code: 'wh', on_hand: 1, reason: 'test' }}, {{ idempotencyKey: 'idem-forbidden-001' }}),
  (err) => err instanceof FerqoraExtensionApiError && err.status === 403
);

// 4. Forbidden (not granted): fulfillments.write
await assert.rejects(
  () => client.createFulfillment('01955555-5555-7000-8000-000000000001', {{ location_id: '01955555-5555-7000-8000-000000000002', lines: [] }}, {{ idempotencyKey: 'idem-forbidden-002' }}),
  (err) => err instanceof FerqoraExtensionApiError && err.status === 403
);

console.log('LIVE_SCOPE_ENFORCEMENT_OK');
"""
        scope_res = run_cmd(["node", "--input-type=module", "-e", live_client_check], cwd=ext_dir)
        assert "LIVE_SCOPE_ENFORCEMENT_OK" in scope_res.stdout

        # Also verify integration key cannot access Admin endpoints
        st_adm_deny, _, _ = http_req("GET", f"{API_BASE}/api/v1/admin/themes", headers={"Authorization": f"Bearer {app_api_key}"})
        assert st_adm_deny in (401, 403), f"Integration key must be blocked from Admin API, got {st_adm_deny}"
        ok("D06", "Installed extension app, verified live scoped API access & 403 rejection of ungranted/admin scopes")

        # D07 — Start isolated extension server process & test signed webhook delivery, deduplication, tampering & replay
        ext_env = {
            **os.environ,
            "PORT": str(EXT_PORT),
            "HOST": "127.0.0.1",
            "FERQORA_API_BASE_URL": f"{API_BASE}/api/v1",
            "FERQORA_API_KEY": app_api_key,
            "FERQORA_WEBHOOK_SECRET": app_wh_secret,
        }
        ext_proc = subprocess.Popen(["node", "./src/server.mjs"], cwd=str(ext_dir), env=ext_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        for _ in range(30):
            try:
                st, _, _ = http_req("GET", f"{EXT_BASE}/healthz")
                if st == 200:
                    break
            except Exception:
                pass
            time.sleep(0.2)
        else:
            raise RuntimeError("Isolated extension server did not become healthy on /healthz")

        # Build & sign real order.placed.v1 envelope matching crates/ferqora-extension
        now_ts = int(time.time())
        event_id = "01955555-5555-7000-8000-000000005021"
        envelope_bytes = json.dumps(
            {
                "event_id": event_id,
                "event_type": "order.placed.v1",
                "api_version": "2026-01",
                "created_at": "2026-11-20T14:00:00Z",
                "store_id": boot_out["store_id"],
                "resource_type": "order",
                "resource_id": "01955555-5555-7000-8000-000000005022",
                "data": {"order_number": "FQ-P502-001", "total_minor": 4200, "currency": "USD"},
            }
        ).encode("utf-8")

        def make_sig(secret: str, ts: int, body: bytes) -> str:
            mac = hmac.new(secret.encode("utf-8"), f"{ts}.".encode("utf-8") + body, hashlib.sha256).hexdigest()
            return f"t={ts},v1={mac},kv=1"

        valid_sig = make_sig(app_wh_secret, now_ts, envelope_bytes)
        wh_headers = {
            "Content-Type": "application/json",
            "X-Ferqora-Signature": valid_sig,
            "X-Ferqora-Event-Id": event_id,
            "X-Ferqora-Event-Type": "order.placed.v1",
            "X-Ferqora-Delivery-Attempt": "1",
        }
        st1, _, b1 = http_req("POST", f"{EXT_BASE}/ferqora/webhooks", envelope_bytes, headers=wh_headers)
        assert st1 == 200 and b1["received"] is True and b1["deduplicated"] is False, f"First delivery failed: {st1} {b1}"

        # Redelivery deduplicated
        st2, _, b2 = http_req(
            "POST",
            f"{EXT_BASE}/ferqora/webhooks",
            envelope_bytes,
            headers={**wh_headers, "X-Ferqora-Delivery-Attempt": "2"},
        )
        assert st2 == 200 and b2["deduplicated"] is True, f"Redelivery not deduplicated: {st2} {b2}"

        # Tampered body rejected 401
        st3, _, b3 = http_req(
            "POST",
            f"{EXT_BASE}/ferqora/webhooks",
            envelope_bytes.replace(b"4200", b"100"),
            headers=wh_headers,
        )
        assert st3 == 401 and b3["error"] == "SIGNATURE_MISMATCH", f"Tampered body not rejected: {st3} {b3}"

        # Invalid signature rejected 401
        st4, _, b4 = http_req(
            "POST",
            f"{EXT_BASE}/ferqora/webhooks",
            envelope_bytes,
            headers={**wh_headers, "X-Ferqora-Signature": make_sig("whsec_wrong_secret_999", now_ts, envelope_bytes)},
        )
        assert st4 == 401 and b4["error"] == "SIGNATURE_MISMATCH", f"Wrong sig not rejected: {st4} {b4}"

        # Replayed old timestamp rejected 401
        st5, _, b5 = http_req(
            "POST",
            f"{EXT_BASE}/ferqora/webhooks",
            envelope_bytes,
            headers={**wh_headers, "X-Ferqora-Signature": make_sig(app_wh_secret, now_ts - 900, envelope_bytes)},
        )
        assert st5 == 401 and b5["error"] == "TIMESTAMP_OUTSIDE_TOLERANCE", f"Replay not rejected: {st5} {b5}"
        ok("D07", "Isolated extension processed live signed webhook (queried live API), deduplicated retry & rejected tampering/wrong-sig/replay (401)")

        # D08 — Graceful SIGTERM shutdown of isolated extension server
        ext_proc.send_signal(signal.SIGTERM)
        rc = ext_proc.wait(timeout=10)
        ext_out = ext_proc.stdout.read().decode("utf-8", errors="replace")
        ext_proc = None
        assert rc == 0, f"Expected graceful SIGTERM exit 0, got {rc}"
        assert "ferqora_extension_orders_synced" in ext_out, f"Expected live order sync log, got: {ext_out}"
        assert app_api_key not in ext_out and app_wh_secret not in ext_out, "Secrets leaked in extension logs!"
        ok("D08", "Extension exited 0 on SIGTERM with verified live API call and zero secret leakage in logs")

        print(f"\nALL {len(checks)}/8 DEVELOPER ECOSYSTEM E2E CHECKS PASSED!")
    finally:
        if sf_httpd:
            sf_httpd.shutdown()
            sf_httpd.server_close()
        for proc in (ext_proc, worker_proc, api_proc):
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        subprocess.run(
            ["docker", "exec", PG_CONTAINER, "dropdb", "-U", "ferqora", "--if-exists", DB_NAME],
            capture_output=True,
        )
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
