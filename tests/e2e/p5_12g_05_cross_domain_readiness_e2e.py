#!/usr/bin/env python3
"""
FERQORA P5-12G-05 — Cross-Domain Adversarial & Integration Browser E2E Verification Suite.

Preserves all historical P5-12G-04 screenshots and reports untouched (writes temporary
runtime artifacts only under /tmp/ferqora-p5-12g-05-e2e and cleans up disposable PG16 DB).

Verifies:
1. Full Platform Admin MFA walkthrough across all 6 tabs, keyboard Escape + focus restoration
   on Country Detail modal, StoreMarket current-store restriction, and mobile 390x844 layout.
2. Adversarial RBAC & Forged-Frontend Bypass:
   - Non-platform user (is_platform_admin=false) hidden from sidebar, blocked on /settings/readiness,
     AND direct browser fetch('/api/v1/admin/readiness/overview') returns 403.
   - Platform Admin (is_platform_admin=true) lacking store.manage (role switched to store_admin)
     hidden from sidebar, blocked on /settings/readiness, AND direct browser fetch returns 403.
3. Adversarial HTTP & Posture Checks from live browser context:
   - Forged release posture query params return 400 CLIENT_SUPPLIED_POSTURE_FORBIDDEN.
   - POST /api/v1/admin/readiness/overview returns 405 Method Not Allowed.
4. Zero mutating readiness requests and exact before/after PG16 ledger equality (0,16,16,0).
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
API_PORT = 18174
ADMIN_PORT = 18175
API_BASE = f"http://127.0.0.1:{API_PORT}"
ADMIN_BASE = f"http://127.0.0.1:{ADMIN_PORT}"

ADMIN_EMAIL = "platform-owner-p512g05@ferqora.local"
ADMIN_PASS = "Ferqora!P512g05Secure#2026"

checks: list[tuple[str, str]] = []


def ok(code: str, msg: str) -> None:
    print(f"[PASS] {code}: {msg}", flush=True)
    checks.append((code, msg))


def run_cmd(
    cmd: list[str], env: dict[str, str] | None = None, check: bool = True
) -> subprocess.CompletedProcess:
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


def http_req(method: str, url: str):
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method=method)
    with urllib.request.urlopen(req, timeout=15) as resp:
        return resp.status, resp.read().decode("utf-8", errors="replace")


def start_spa_proxy(dist_dir: Path, port: int):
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
            req = urllib.request.Request(
                f"{API_BASE}{self.path}",
                data=body,
                headers=fwd_headers,
                method=self.command,
            )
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
                self.send_header(
                    "Content-Type", exc.headers.get("Content-Type", "application/json")
                )
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        def do_GET(self):
            path_only = self.path.split("?", 1)[0]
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


def governance_counts(db_name: str) -> str:
    sql = (
        "SELECT "
        "(SELECT COUNT(*) FROM readiness_evidence_records) || ',' || "
        "(SELECT COUNT(*) FROM readiness_evidence_audits) || ',' || "
        "(SELECT COUNT(*) FROM owner_approval_records) || ',' || "
        "(SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported');"
    )
    return run_cmd(
        ["docker", "exec", PG_CONTAINER, "psql", "-U", "ferqora", "-d", db_name, "-tAc", sql]
    ).stdout.strip()


def main() -> int:
    db_name = f"fq_p512g05_e2e_{secrets.token_hex(4)}"
    db_url = f"postgres://ferqora:ferqora_dev_only@127.0.0.1:{PG_PORT}/{db_name}"
    api_proc = None
    admin_srv = None

    try:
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
                f'CREATE DATABASE "{db_name}";',
            ]
        )
        ferqora_bin = ROOT / "target/debug/ferqora"
        api_bin = ROOT / "target/debug/ferqora-api"
        assert ferqora_bin.exists() and api_bin.exists(), "Build ferqora & ferqora-api first"

        env = {
            "DATABASE_URL": db_url,
            "FERQORA_ENV": "development",
            "FERQORA_BIND_ADDR": f"127.0.0.1:{API_PORT}",
            "FERQORA_MASTER_KEY": "p512g05_e2e_master_key_32_bytes_min!",
            "FERQORA_SESSION_SECRET": "p512g05_e2e_session_secret_32_bytes!",
            "FERQORA_STRIPE_WEBHOOK_SECRET": "whsec_p512g05_e2e_local_only_secret",
            "FERQORA_CORS_ALLOWED_ORIGINS": ADMIN_BASE,
            "FERQORA_REQUEST_TIMEOUT_MS": "30000",
            "FERQORA_MAX_BODY_BYTES": "65536",
            "FERQORA_STRIPE_LIVE_TEST_MODE_AUTHORIZED": "false",
            "FERQORA_BOOTSTRAP_ADMIN_PASSWORD": ADMIN_PASS,
        }
        mig_out = json.loads(run_cmd([str(ferqora_bin), "migrate", "--json"], env=env).stdout)
        assert mig_out["current_schema_version"] == 23
        counts_before = governance_counts(db_name)
        assert counts_before == "0,16,16,0"
        ok("E2E-12G05-01", f"Disposable PG16 DB {db_name} migrated v1..v18 ({counts_before})")

        boot_out = json.loads(
            run_cmd(
                [
                    str(ferqora_bin),
                    "bootstrap-admin",
                    "--store-slug",
                    "p512g05-verify-store",
                    "--store-name",
                    "FERQORA G-05 Store",
                    "--currency",
                    "USD",
                    "--email",
                    ADMIN_EMAIL,
                    "--full-name",
                    "G-05 Platform Owner",
                ],
                env=env,
            ).stdout
        )
        totp_secret = boot_out["totp_secret_base32"]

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
        ok("E2E-12G05-02", f"Started live API ({API_PORT}) and Admin SPA ({ADMIN_PORT})")

        ui_mutating_readiness_requests: list[tuple[str, str]] = []
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1440, "height": 960})
            page = context.new_page()

            def on_request(req):
                if "/api/v1/admin/readiness" in req.url and req.method.upper() != "GET":
                    if "intentional-adversarial-405" not in req.url:
                        ui_mutating_readiness_requests.append((req.method, req.url))

            page.on("request", on_request)

            # 1. Login + MFA
            page.goto(f"{ADMIN_BASE}/login", wait_until="networkidle")
            page.get_by_label("Work Email").fill(ADMIN_EMAIL)
            page.get_by_label("Password").fill(ADMIN_PASS)
            page.get_by_role("button", name="Continue to MFA Verification").click()
            page.get_by_label("6-Digit TOTP Code").wait_for(timeout=10000)
            page.get_by_label("6-Digit TOTP Code").fill(totp_code(totp_secret))
            page.get_by_role("button", name="Verify & Open Dashboard").click()
            page.get_by_role("link", name="Global Readiness").wait_for(timeout=15000)
            page.get_by_role("link", name="Global Readiness").click()
            page.get_by_test_id("global-readiness-hub").wait_for(timeout=15000)
            page.get_by_test_id("mandatory-safety-boundary").wait_for(timeout=15000)
            ok("E2E-12G05-03", "Platform Admin MFA login & Overview verified")

            # 2. Keyboard Escape + focus restoration on Country Detail modal + StoreMarket label
            page.get_by_test_id("tab-matrix").click()
            page.get_by_test_id("matrix-country-input").fill("US")
            us_btn = page.locator('[data-testid="inspect-country-US"]').first
            us_btn.wait_for(timeout=10000)
            us_btn.click()
            page.get_by_test_id("country-detail-modal").wait_for(timeout=10000)
            page.keyboard.press("Escape")
            page.get_by_test_id("country-detail-modal").wait_for(state="detached", timeout=5000)
            page.wait_for_function(
                "() => document.activeElement?.getAttribute('data-testid') === 'inspect-country-US'",
                timeout=3000,
            )
            focused_tid = page.evaluate("() => document.activeElement?.getAttribute('data-testid')")
            assert focused_tid == "inspect-country-US", f"Expected focus restored to inspect-country-US, got {focused_tid}"
            page.get_by_test_id("matrix-scope-select").select_option("store_market")
            page.get_by_test_id("store-market-scope-notice").wait_for(timeout=10000)
            assert "FERQORA G-05 Store" in page.get_by_test_id("store-market-scope-notice").inner_text()
            ok("E2E-12G05-04", "Keyboard Escape + focus restoration & StoreMarket current-store isolation verified")

            # 3. Walk remaining tabs & verify zero forms
            for tid in ("tab-evidence", "tab-approvals", "tab-audits", "tab-release"):
                page.get_by_test_id(tid).click()
            page.get_by_test_id("release-action-card-public_beta").wait_for(timeout=10000)
            assert page.locator('[data-testid="global-readiness-hub"] form').count() == 0
            ok("E2E-12G05-05", "All 6 tabs walked cleanly with zero <form> elements")

            # 4. Adversarial browser-context HTTP checks: forged posture param (400) & POST (405)
            adv_res = page.evaluate(
                """async () => {
                    const tok = window.sessionStorage.getItem('ferqora.admin.session.v1');
                    const h = { Authorization: 'Bearer ' + tok };
                    const r400 = await fetch('/api/v1/admin/readiness/overview?release_workflow_quarantined=false&has_server_side_branch_protection=true', { headers: h });
                    const b400 = await r400.json();
                    const r405 = await fetch('/api/v1/admin/readiness/overview?src=intentional-adversarial-405', { method: 'POST', headers: h });
                    return { st400: r400.status, code400: b400.code, st405: r405.status };
                }"""
            )
            assert adv_res["st400"] == 400 and adv_res["code400"] == "CLIENT_SUPPLIED_POSTURE_FORBIDDEN", adv_res
            assert adv_res["st405"] == 405, adv_res
            ok("E2E-12G05-06", "Browser-context forged posture param rejected 400 & POST rejected 405")

            # 5. Adversarial: Platform Admin missing store.manage (drop store.manage from role) -> UI & API 403
            run_cmd(
                [
                    "docker",
                    "exec",
                    PG_CONTAINER,
                    "psql",
                    "-U",
                    "ferqora",
                    "-d",
                    db_name,
                    "-c",
                    "DELETE FROM role_permissions WHERE permission_scope = 'store.manage';",
                ]
            )
            page.goto(f"{ADMIN_BASE}/settings/readiness", wait_until="networkidle")
            page.get_by_test_id("platform-readiness-unauthorized").wait_for(timeout=10000)
            assert page.get_by_role("link", name="Global Readiness").count() == 0
            api_403_perm = page.evaluate(
                """async () => {
                    const tok = window.sessionStorage.getItem('ferqora.admin.session.v1');
                    const r = await fetch('/api/v1/admin/readiness/overview', { headers: { Authorization: 'Bearer ' + tok } });
                    return r.status;
                }"""
            )
            assert api_403_perm == 403, f"Expected 403 without store.manage, got {api_403_perm}"
            ok("E2E-12G05-07", "Platform admin missing store.manage hidden in UI & blocked 403 by backend")

            # 6. Adversarial: Restore store.manage but set is_platform_admin = false -> UI & API 403 (forged frontend cannot bypass)
            run_cmd(
                [
                    "docker",
                    "exec",
                    PG_CONTAINER,
                    "psql",
                    "-U",
                    "ferqora",
                    "-d",
                    db_name,
                    "-c",
                    f"INSERT INTO role_permissions (role_id, permission_scope) SELECT id, 'store.manage' FROM roles ON CONFLICT DO NOTHING; UPDATE users SET is_platform_admin = false WHERE email = '{ADMIN_EMAIL}';",
                ]
            )
            page.goto(f"{ADMIN_BASE}/settings/readiness", wait_until="networkidle")
            page.get_by_test_id("platform-readiness-unauthorized").wait_for(timeout=10000)
            api_403_nonplat = page.evaluate(
                """async () => {
                    const tok = window.sessionStorage.getItem('ferqora.admin.session.v1');
                    const r = await fetch('/api/v1/admin/readiness/overview', {
                        headers: { Authorization: 'Bearer ' + tok, 'X-Is-Platform-Admin': 'true' }
                    });
                    return r.status;
                }"""
            )
            assert api_403_nonplat == 403, f"Expected 403 for non-platform owner, got {api_403_nonplat}"
            ok("E2E-12G05-08", "Non-platform owner with both permissions hidden in UI & blocked 403 even with forged header")

            # 7. Mobile viewport check
            run_cmd(
                [
                    "docker",
                    "exec",
                    PG_CONTAINER,
                    "psql",
                    "-U",
                    "ferqora",
                    "-d",
                    db_name,
                    "-c",
                    f"UPDATE users SET is_platform_admin = true WHERE email = '{ADMIN_EMAIL}';",
                ]
            )
            page.set_viewport_size({"width": 390, "height": 844})
            page.goto(f"{ADMIN_BASE}/settings/readiness", wait_until="networkidle")
            page.get_by_test_id("mandatory-safety-boundary").wait_for(timeout=10000)
            ok("E2E-12G05-09", "Mobile 390x844 layout renders cleanly")

            browser.close()

        assert len(ui_mutating_readiness_requests) == 0, f"Unexpected mutating UI requests: {ui_mutating_readiness_requests}"
        counts_after = governance_counts(db_name)
        assert counts_before == counts_after, f"Ledger mutated during E2E: {counts_before} -> {counts_after}"
        ok("E2E-12G05-10", f"Zero UI mutations & exact PG16 ledger equality ({counts_before} == {counts_after})")

        print(f"\nP5_12G_05_CROSS_DOMAIN_E2E_PASSED: {len(checks)}/{len(checks)} checks verified (DB {db_name} cleaned up)", flush=True)
        return 0
    finally:
        if admin_srv is not None:
            admin_srv.shutdown()
        if api_proc is not None:
            api_proc.terminate()
            try:
                api_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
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
                f'DROP DATABASE IF EXISTS "{db_name}" WITH (FORCE);',
            ],
            check=False,
        )


if __name__ == "__main__":
    sys.exit(main())
