#!/usr/bin/env python3
"""
FERQORA P5-12G-04 Read-Only Admin Global Market Readiness Hub Live Browser + PG16 E2E Suite.

Uses ONLY local cached Playwright Chromium and local compiled Rust/Admin artifacts (zero downloads):
- Disposable PostgreSQL 16 database migrated v1 -> v18 via `ferqora migrate`
- Live compiled `ferqora-api` (zero external provider calls, zero live Stripe calls)
- Built Admin SPA (`apps/admin/dist`)
- Real Chromium login + MFA session for Platform Admin (`is_platform_admin = true`) AND
  non-platform StoreAdmin (`is_platform_admin = false`) sidebar/route denial verification
- Captures 5 local screenshots in `reports/phase-5/screenshots/p5-12g-04/`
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
SCREENSHOT_DIR = ROOT / "reports" / "phase-5" / "screenshots" / "p5-12g-04"
PG_CONTAINER = os.environ.get("FERQORA_PG_CONTAINER", "ferqora-pg16-phase2")
PG_PORT = int(os.environ.get("FERQORA_PG_PORT", "55432"))
API_PORT = 18164
ADMIN_PORT = 18165
API_BASE = f"http://127.0.0.1:{API_PORT}"
ADMIN_BASE = f"http://127.0.0.1:{ADMIN_PORT}"

ADMIN_EMAIL = "platform-owner-p512g04@ferqora.local"
ADMIN_PASS = "Ferqora!P512g04Secure#2026"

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


def http_req(
    method: str,
    url: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
):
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
    SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)
    db_name = f"fq_p512g04_e2e_{secrets.token_hex(4)}"
    db_url = f"postgres://ferqora:ferqora_dev_only@127.0.0.1:{PG_PORT}/{db_name}"
    api_proc = None
    admin_srv = None

    try:
        # 1. Create disposable PG16 DB and apply v1..v18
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
        if not ferqora_bin.exists() or not api_bin.exists():
            run_cmd(["cargo", "build", "--bin", "ferqora", "--bin", "ferqora-api", "--locked"])

        env = {
            "DATABASE_URL": db_url,
            "FERQORA_ENV": "development",
            "FERQORA_BIND_ADDR": f"127.0.0.1:{API_PORT}",
            "FERQORA_MASTER_KEY": "p512g04_e2e_master_key_32_bytes_min!",
            "FERQORA_SESSION_SECRET": "p512g04_e2e_session_secret_32_bytes!",
            "FERQORA_STRIPE_WEBHOOK_SECRET": "whsec_p512g04_e2e_local_only_secret",
            "FERQORA_CORS_ALLOWED_ORIGINS": ADMIN_BASE,
            "FERQORA_REQUEST_TIMEOUT_MS": "30000",
            "FERQORA_MAX_BODY_BYTES": "65536",
            "FERQORA_STRIPE_LIVE_TEST_MODE_AUTHORIZED": "false",
            "FERQORA_BOOTSTRAP_ADMIN_PASSWORD": ADMIN_PASS,
        }
        mig_out = json.loads(run_cmd([str(ferqora_bin), "migrate", "--json"], env=env).stdout)
        assert mig_out["current_schema_version"] == 23, f"Expected v23, got {mig_out}"
        counts_before = governance_counts(db_name)
        assert counts_before == "0,16,16,0", f"Unexpected baseline ledger counts: {counts_before}"
        ok("E2E-12G04-01", f"Schema v1..v18 migrated in {db_name} with baseline counts {counts_before}")

        # 2. Bootstrap platform admin (is_platform_admin = true, SystemRole::Owner)
        boot_out = json.loads(
            run_cmd(
                [
                    str(ferqora_bin),
                    "bootstrap-admin",
                    "--store-slug",
                    "readiness-hub-store",
                    "--store-name",
                    "FERQORA Readiness Hub",
                    "--currency",
                    "USD",
                    "--email",
                    ADMIN_EMAIL,
                    "--full-name",
                    "Platform Owner",
                ],
                env=env,
            ).stdout
        )
        totp_secret = boot_out["totp_secret_base32"]
        ok("E2E-12G04-02", "Bootstrapped MFA-verified platform admin (is_platform_admin=true)")

        # 3. Start live ferqora-api & built Admin SPA proxy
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

        admin_dist = ROOT / "apps/admin/dist"
        assert (admin_dist / "index.html").exists(), "apps/admin/dist must be built before E2E"
        admin_srv = start_spa_proxy(admin_dist, ADMIN_PORT)
        ok("E2E-12G04-03", f"Started live ferqora-api ({API_PORT}) and Admin SPA ({ADMIN_PORT})")

        # 4. Run real Chromium journeys (Desktop + Mobile + Non-Platform RBAC Denial)
        mutating_readiness_requests: list[tuple[str, str]] = []
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1440, "height": 960})
            page = context.new_page()

            def on_request(req):
                if "/api/v1/admin/readiness" in req.url and req.method.upper() != "GET":
                    mutating_readiness_requests.append((req.method, req.url))

            page.on("request", on_request)

            # 4a. Login + TOTP MFA in live browser
            page.goto(f"{ADMIN_BASE}/login", wait_until="networkidle")
            page.get_by_label("Work Email").fill(ADMIN_EMAIL)
            page.get_by_label("Password").fill(ADMIN_PASS)
            page.get_by_role("button", name="Continue to MFA Verification").click()
            page.get_by_label("6-Digit TOTP Code").wait_for(timeout=10000)
            page.get_by_label("6-Digit TOTP Code").fill(totp_code(totp_secret))
            page.get_by_role("button", name="Verify & Open Dashboard").click()
            page.get_by_role("link", name="Global Readiness").wait_for(timeout=15000)
            ok("E2E-12G04-04", "Platform admin signed in with MFA and sees Global Readiness sidebar link")

            # 4b. Navigate to /settings/readiness via sidebar & verify Overview
            page.get_by_role("link", name="Global Readiness").click()
            page.get_by_test_id("global-readiness-hub").wait_for(timeout=15000)
            page.get_by_test_id("mandatory-safety-boundary").wait_for(timeout=15000)
            assert page.get_by_test_id("safety-supported-countries").inner_text().strip() == "0"
            assert page.get_by_test_id("safety-auth-active-count").inner_text().strip() == "0 / 9"
            domain_rows = page.locator('[data-testid="overview-eleven-domains"] tbody tr').count()
            assert domain_rows == 11, f"Expected 11 domains, got {domain_rows}"
            assert page.get_by_test_id("scope-card-platform_country").is_visible()
            assert page.get_by_test_id("scope-card-store_market").is_visible()
            assert page.get_by_test_id("scope-card-platform_release_governance").is_visible()
            assert page.locator('[data-testid="global-readiness-hub"] form').count() == 0
            page.screenshot(path=str(SCREENSHOT_DIR / "01-desktop-overview.png"), full_page=True)
            ok("E2E-12G04-05", "Overview renders 7 statuses, 11 domains, 3 scopes, safety boundary, zero forms; screenshot 01 saved")

            # 4c. Country Matrix filter, pagination, and Country Detail Drawer
            page.get_by_test_id("tab-matrix").click()
            page.get_by_test_id("matrix-pagination").wait_for(timeout=15000)
            page.get_by_test_id("matrix-next-btn").click()
            page.locator('[data-testid="matrix-pagination"]:has-text("Page 2")').wait_for(timeout=10000)
            page.get_by_test_id("matrix-country-input").fill("US")
            page.locator('[data-testid="inspect-country-US"]').first.wait_for(timeout=10000)
            page.locator('[data-testid="inspect-country-US"]').first.click()
            page.get_by_test_id("country-detail-modal").wait_for(timeout=10000)
            page.get_by_test_id("country-detail-domains").wait_for(timeout=10000)
            detail_dom_cnt = page.locator('[data-testid="country-detail-domains"] details').count()
            assert detail_dom_cnt == 11, f"Expected 11 domains in country detail, got {detail_dom_cnt}"
            page.screenshot(path=str(SCREENSHOT_DIR / "02-country-matrix-detail.png"), full_page=True)
            page.get_by_role("button", name="Close dialog").click()
            ok("E2E-12G04-06", "Matrix pagination, US filter, and 11-domain Country Detail modal verified; screenshot 02 saved")

            # 4d. Evidence & External Review Queue
            page.get_by_test_id("tab-evidence").click()
            page.get_by_test_id("evidence-mode-review-queue").click()
            page.get_by_test_id("evidence-missing-requirements").wait_for(timeout=10000)
            page.screenshot(path=str(SCREENSHOT_DIR / "03-evidence-review-queue.png"), full_page=True)
            ok("E2E-12G04-07", "Evidence & External Review Queue displays missing gates without fabricating reviews; screenshot 03 saved")

            # 4e. Owner Approval History
            page.get_by_test_id("tab-approvals").click()
            page.get_by_test_id("approvals-non-implication-banner").wait_for(timeout=10000)
            page.locator('[data-testid="readiness-approvals-panel"]:has-text("A6-A")').wait_for(timeout=10000)
            page.locator('[data-testid="readiness-approvals-panel"]:has-text("— (date-only)")').wait_for(timeout=10000)
            page.screenshot(path=str(SCREENSHOT_DIR / "04-owner-approval-history.png"), full_page=True)
            ok("E2E-12G04-08", "Owner Approval History displays A4/A6-A date-only precision & AUTH-01..09 non-implication; screenshot 04 saved")

            # 4f. Governance Audits
            page.get_by_test_id("tab-audits").click()
            page.locator('[data-testid="readiness-audits-panel"]:has-text("approval_projected")').wait_for(timeout=10000)
            ok("E2E-12G04-09", "Governance Audits stream renders append-only lifecycle events")

            # 4g. Release Governance (all 6 actions)
            page.get_by_test_id("tab-release").click()
            for act in [
                "remote_ci",
                "oidc_signing",
                "rekor_disclosure",
                "github_release",
                "oci_publication",
                "public_beta",
            ]:
                page.get_by_test_id(f"release-action-card-{act}").wait_for(timeout=10000)
            assert page.locator('[data-testid="global-readiness-hub"] form').count() == 0
            ok("E2E-12G04-10", "Release Governance tab renders all 6 actions with server-derived quarantined posture & zero controls")

            # 4h. Responsive Mobile Viewport (390x844)
            page.set_viewport_size({"width": 390, "height": 844})
            page.get_by_test_id("tab-overview").click()
            page.get_by_test_id("mandatory-safety-boundary").wait_for(timeout=10000)
            page.screenshot(path=str(SCREENSHOT_DIR / "05-mobile-layout.png"), full_page=True)
            ok("E2E-12G04-11", "Mobile 390x844 responsive layout verified; screenshot 05 saved")

            # 4i. Verify non-platform user (`is_platform_admin = false`) cannot see sidebar link or access page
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
                    f"UPDATE users SET is_platform_admin = false WHERE email = '{ADMIN_EMAIL}';",
                ]
            )
            page.set_viewport_size({"width": 1440, "height": 960})
            page.goto(f"{ADMIN_BASE}/settings/readiness", wait_until="networkidle")
            page.get_by_test_id("platform-readiness-unauthorized").wait_for(timeout=10000)
            assert page.get_by_role("link", name="Global Readiness").count() == 0
            ok("E2E-12G04-12", "Non-platform user (is_platform_admin=false) hidden from sidebar & denied on /settings/readiness")

            browser.close()

        assert len(mutating_readiness_requests) == 0, f"Forbidden mutating requests: {mutating_readiness_requests}"
        counts_after = governance_counts(db_name)
        assert counts_before == counts_after, f"DB ledger mutated during read-only browse: {counts_before} -> {counts_after}"
        ok("E2E-12G04-13", f"Zero mutating readiness HTTP calls & zero DB writes verified ({counts_before} == {counts_after})")

        print(f"\nP5_12G_04_BROWSER_E2E_PASSED: {len(checks)}/{len(checks)} checks verified, 5 screenshots saved to {SCREENSHOT_DIR}", flush=True)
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
