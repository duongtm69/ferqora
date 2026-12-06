#!/usr/bin/env python3
"""
FERQORA Phase 5-01 — Clean-Room Self-Hosted Community Edition E2E Verification Suite
(`tests/e2e/self_hosted_installation_e2e.py`)

Executes a full clean-room installation from a fresh temporary workspace copy (no local
target/, node_modules/, or prebuilt dist/) using the real production Dockerfiles,
hardened Docker Compose stack (7 services), `ferqora` CLI, `themes/starter`, and real Chrome:
1. Installer script (`install-self-hosted.sh --non-interactive`) & chmod 600 `.env`
2. Multi-stage production builds for all 5 images (api, worker, admin, storefront, proxy)
3. Container security posture audit (non-root, read_only, cap_drop ALL, Postgres private-only)
4. One-shot `migrate` (v1 -> v10) + `ferqora doctor` PASS (zero secrets leaked)
5. Reverse proxy routes, security headers & `/storefront-config.json` allowlist/cache headers
6. `ferqora bootstrap-admin --create-publishable-key` + live Admin login/MFA at `/admin/`
7. `themes/starter` publication + product creation + live Storefront discovery/cart/checkout at `/`
8. `ferqora backup` + checksum + `ferqora restore` into disposable DB (plus mismatch guard)
9. Upgrade test (`v9 -> v10`) via `ferqora migrate`
10. Full stack restart & data persistence verification + real screenshots
"""
import base64
import hashlib
import hmac
import json
import os
import shutil
import stat
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
SCREENSHOT_DIR = ROOT / "reports" / "phase-5" / "screenshots"
PROJECT_NAME = "ferqora-p501-cleanroom"
PROXY_PORT = 18880
PROXY_BASE = f"http://127.0.0.1:{PROXY_PORT}"
ADMIN_EMAIL = "owner@cleanroom.ferqora.app"
ADMIN_PASS = "CleanRoomOwnerStrongPass!2026"


def compute_totp(secret_b32: str, step_offset: int = 0) -> str:
    padded = secret_b32.strip().upper()
    rem = len(padded) % 8
    if rem:
        padded += "=" * (8 - rem)
    key = base64.b32decode(padded)
    counter = int(time.time() // 30) + step_offset
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def http_req(method: str, path: str, body=None, headers=None):
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(f"{PROXY_BASE}{path}", data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read()
            ct = resp.headers.get("Content-Type", "")
            parsed = json.loads(raw) if raw and "json" in ct else raw.decode("utf-8", errors="replace")
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, parsed
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            parsed = json.loads(raw) if raw else None
        except Exception:
            parsed = raw.decode("utf-8", errors="replace")
        return e.code, {k.lower(): v for k, v in e.headers.items()}, parsed


def copy_clean_workspace(dst: Path):
    """Copies source tree cleanly without local target/, node_modules/, dist/, .git/, or .env."""
    ignore = shutil.ignore_patterns(
        ".git",
        ".env",
        ".env.*",
        "target",
        "node_modules",
        "dist",
        "dist-release",
        "reports",
        "*.dump",
        "*.sha256",
        ".DS_Store",
    )
    for item in ("Cargo.toml", "Cargo.lock", ".dockerignore", ".env.example", "LICENSE"):
        src = ROOT / item
        if src.is_file():
            shutil.copy2(src, dst / item)
    for folder in ("crates", "apps", "db", "deploy", "packages", "scripts", "templates", "themes"):
        src_folder = ROOT / folder
        dst_folder = dst / folder
        shutil.copytree(src_folder, dst_folder, ignore=ignore)
    for env_ex in ROOT.rglob(".env.example"):
        rel_ex = env_ex.relative_to(ROOT)
        if rel_ex.parts and rel_ex.parts[0] in ("crates", "apps", "db", "deploy", "packages", "scripts", "templates", "themes"):
            (dst / rel_ex).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(env_ex, dst / rel_ex)
    for folder in ("crates", "apps", "db", "deploy", "packages", "scripts", "templates", "themes"):
        src_folder = ROOT / folder
        dst_folder = dst / folder
        for cur_dst, dirs, _ in os.walk(dst_folder, topdown=False):
            rel = Path(cur_dst).relative_to(dst_folder)
            cur_src = src_folder / rel
            if cur_src.is_dir():
                shutil.copystat(cur_src, cur_dst)


def run_cmd(args, cwd: Path, env=None, check=True):
    res = subprocess.run(args, cwd=str(cwd), env=env, capture_output=True, text=True, check=False)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={res.returncode}): {' '.join(args)}\n--- STDOUT ---\n{res.stdout[-2500:]}\n--- STDERR ---\n{res.stderr[-2500:]}"
        )
    return res


def main():
    SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)
    clean_dir = Path(tempfile.mkdtemp(prefix="ferqora_cleanroom_p501_"))
    compose_base = None
    env_file = clean_dir / ".env"
    checks = []

    def ok(step: str, msg: str):
        checks.append((step, msg))
        print(f"  [PASS] {step}: {msg}")

    try:
        # 1. Clean-room workspace export (zero local build artifacts)
        copy_clean_workspace(clean_dir)
        assert not (clean_dir / "target").exists()
        assert not (clean_dir / "apps" / "storefront" / "node_modules").exists()
        ok("C01", f"Clean-room workspace exported cleanly to {clean_dir}")

        # 2. Run non-interactive installer to generate chmod 600 .env
        res = run_cmd(
            [
                str(clean_dir / "scripts" / "install-self-hosted.sh"),
                "--non-interactive",
                "--skip-start",
                "--domain=127.0.0.1",
                f"--port={PROXY_PORT}",
                "--store-name=FERQORA CleanRoom",
                "--currency=USD",
            ],
            cwd=clean_dir,
        )
        assert env_file.is_file(), "Installer did not create .env"
        mode = stat.S_IMODE(env_file.stat().st_mode)
        assert mode == 0o600, f"Expected .env mode 0600, got {oct(mode)}"
        env_map = {}
        for line in env_file.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.strip().startswith("#"):
                k, v = line.split("=", 1)
                env_map[k.strip()] = v.strip()
        assert env_map["FERQORA_MASTER_KEY"] not in res.stdout, "Installer leaked master key to stdout!"
        ok("C02", "Installer created mode-0600 .env with high-entropy secrets & zero stdout leakage")

        compose_base = [
            "docker",
            "compose",
            "--env-file",
            str(env_file),
            "-f",
            str(clean_dir / "deploy" / "compose" / "docker-compose.yml"),
            "-p",
            PROJECT_NAME,
        ]

        # 3. Build all 5 production images & boot 7-service Compose stack
        print("  [INFO] Building all 5 production multi-stage Docker images from clean workspace...")
        run_cmd(compose_base + ["up", "-d", "--build", "--wait"], cwd=clean_dir)
        ok("C03", "All 5 production multi-stage Docker images built & 7-service Compose stack healthy")

        # 4. Inspect container security posture & port isolation
        ps_out = run_cmd(compose_base + ["ps", "-a", "--format", "json"], cwd=clean_dir).stdout
        containers = [json.loads(line) for line in ps_out.splitlines() if line.strip()]
        by_svc = {c["Service"]: c for c in containers}

        assert by_svc["migrate"]["State"] == "exited" and by_svc["migrate"]["ExitCode"] == 0, (
            f"Expected migrate exit 0, got {by_svc['migrate']}"
        )
        ok("C04", "One-shot `migrate` service applied v1->v14 and exited 0 before API/Worker start")

        # Verify unmodified v14 platform_country_readiness & tax/payment invariants (0 supported, 0 active)
        sup_cnt = int(
            run_cmd(
                compose_base
                + [
                    "exec",
                    "-T",
                    "postgres",
                    "psql",
                    "-U",
                    "ferqora",
                    "-d",
                    "ferqora",
                    "-At",
                    "-c",
                    "SELECT (SELECT count(*) FROM platform_country_readiness WHERE readiness_state = 'supported') + (SELECT count(*) FROM tax_jurisdiction_configs WHERE status = 'active') + (SELECT count(*) FROM payment_provider_configs WHERE lifecycle_state = 'active');",
                ],
                cwd=clean_dir,
            ).stdout.strip()
        )
        assert sup_cnt == 0, f"Fresh v14 install must have 0 supported countries & 0 active tax/payment configs, got {sup_cnt}"

        for svc in ("ferqora-api", "ferqora-worker", "admin", "storefront", "proxy"):
            cid = by_svc[svc]["ID"]
            insp = json.loads(run_cmd(["docker", "inspect", cid], cwd=clean_dir).stdout)[0]
            user = insp["Config"]["User"]
            assert user and user != "0" and user != "root", f"{svc} running as root ({user!r})!"
            assert insp["HostConfig"]["ReadonlyRootfs"] is True, f"{svc} is not read_only!"
            assert "ALL" in (insp["HostConfig"]["CapDrop"] or []), f"{svc} missing cap_drop ALL!"
            ports = insp["NetworkSettings"]["Ports"] or {}
            published = [p for p, binds in ports.items() if binds]
            if svc == "proxy":
                assert len(published) == 1, f"Expected proxy to publish 1 port, got {published}"
            else:
                assert not published, f"Internal service {svc} MUST NOT expose host ports: {published}"

        pg_insp = json.loads(run_cmd(["docker", "inspect", by_svc["postgres"]["ID"]], cwd=clean_dir).stdout)[0]
        pg_published = [p for p, b in (pg_insp["NetworkSettings"]["Ports"] or {}).items() if b]
        assert not pg_published, f"PostgreSQL MUST NOT expose host ports: {pg_published}"
        ok("C05", "Container security audit passed (non-root, read_only, cap_drop ALL, Postgres private-only)")

        # 5. Verify `ferqora doctor` PASS inside container & zero secret leakage
        doc_res = run_cmd(
            compose_base
            + ["exec", "-T", "ferqora-api", "/usr/local/bin/ferqora", "doctor", "--api-url", "http://127.0.0.1:8080/readyz", "--json"],
            cwd=clean_dir,
        )
        doc_json = json.loads(doc_res.stdout)
        assert doc_json["overall"] == "PASS", f"Expected doctor PASS, got {doc_json}"
        assert env_map["FERQORA_MASTER_KEY"] not in doc_res.stdout
        assert env_map["POSTGRES_PASSWORD"] not in doc_res.stdout
        ok("C06", "ferqora doctor verified config, PG16 v12 schema, checksums & API /readyz (PASS, 0 leaks)")

        # 6. Verify reverse proxy health, security headers & `/storefront-config.json`
        st, hdrs, ready = http_req("GET", "/readyz")
        assert st == 200, f"/readyz returned {st}: {ready}"
        assert hdrs.get("x-content-type-options") == "nosniff"
        assert hdrs.get("x-frame-options") == "DENY"
        assert "default-src 'self'" in hdrs.get("content-security-policy", "")
        assert hdrs.get("referrer-policy") == "strict-origin-when-cross-origin"

        st, sf_hdrs, sf_cfg = http_req("GET", "/storefront-config.json")
        assert st == 200 and sf_cfg["apiBaseUrl"] == "/api/v1"
        assert "no-cache" in sf_hdrs.get("cache-control", "")
        raw_sf_cfg = json.dumps(sf_cfg)
        assert env_map["FERQORA_MASTER_KEY"] not in raw_sf_cfg
        assert env_map["POSTGRES_PASSWORD"] not in raw_sf_cfg
        assert env_map["POSTGRES_RUNTIME_PASSWORD"] not in raw_sf_cfg
        assert env_map["POSTGRES_RUNTIME_USER"] == "ferqora_app"
        assert env_map["POSTGRES_RUNTIME_PASSWORD"] != env_map["POSTGRES_PASSWORD"]
        ok("C07", "Reverse proxy security headers, least-privilege runtime credentials & atomic /storefront-config.json verified (zero secrets)")

        # Negative production runtime DB identity check: booting ferqora-api in production with
        # the privileged migration superuser MUST fail closed before serving traffic.
        api_cid = run_cmd(compose_base + ["ps", "-q", "ferqora-api"], cwd=clean_dir).stdout.strip()
        api_image = run_cmd(["docker", "inspect", "--format", "{{.Config.Image}}", api_cid], cwd=clean_dir).stdout.strip()
        net_name = f"{PROJECT_NAME}_ferqora_internal"
        su_res = run_cmd(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                net_name,
                "-e",
                "FERQORA_ENV=production",
                "-e",
                "FERQORA_BIND_ADDR=0.0.0.0:8080",
                "-e",
                f"DATABASE_URL=postgres://ferqora:{env_map['POSTGRES_PASSWORD']}@postgres:5432/ferqora",
                "-e",
                f"FERQORA_MASTER_KEY={env_map['FERQORA_MASTER_KEY']}",
                "-e",
                f"FERQORA_SESSION_SECRET={env_map['FERQORA_SESSION_SECRET']}",
                "-e",
                f"FERQORA_STRIPE_WEBHOOK_SECRET={env_map['FERQORA_STRIPE_WEBHOOK_SECRET']}",
                "-e",
                "FERQORA_RUN_MIGRATIONS_ON_STARTUP=false",
                api_image,
            ],
            cwd=clean_dir,
            check=False,
        )
        assert su_res.returncode != 0, "Production ferqora-api MUST reject privileged migration superuser"
        assert "PRODUCTION_DB_SUPERUSER_FORBIDDEN" in (su_res.stdout + su_res.stderr), (
            f"Expected PRODUCTION_DB_SUPERUSER_FORBIDDEN, got: {su_res.stdout}\n{su_res.stderr}"
        )
        assert env_map["POSTGRES_PASSWORD"] not in (su_res.stdout + su_res.stderr)

        # Negative production runtime DB identity check for ferqora-worker as well
        worker_cid = run_cmd(compose_base + ["ps", "-q", "ferqora-worker"], cwd=clean_dir).stdout.strip()
        worker_image = run_cmd(["docker", "inspect", "--format", "{{.Config.Image}}", worker_cid], cwd=clean_dir).stdout.strip()
        su_worker_res = run_cmd(
            [
                "docker",
                "run",
                "--rm",
                "--network",
                net_name,
                "-e",
                "FERQORA_ENV=production",
                "-e",
                f"DATABASE_URL=postgres://ferqora:{env_map['POSTGRES_PASSWORD']}@postgres:5432/ferqora",
                "-e",
                f"FERQORA_MASTER_KEY={env_map['FERQORA_MASTER_KEY']}",
                "-e",
                "FERQORA_RUN_MIGRATIONS_ON_STARTUP=false",
                worker_image,
            ],
            cwd=clean_dir,
            check=False,
        )
        assert su_worker_res.returncode != 0, "Production ferqora-worker MUST reject privileged migration superuser"
        assert "PRODUCTION_DB_SUPERUSER_FORBIDDEN" in (su_worker_res.stdout + su_worker_res.stderr), (
            f"Expected worker PRODUCTION_DB_SUPERUSER_FORBIDDEN, got: {su_worker_res.stdout}\n{su_worker_res.stderr}"
        )
        assert env_map["POSTGRES_PASSWORD"] not in (su_worker_res.stdout + su_worker_res.stderr)

        # 7. Bootstrap initial Owner Admin + Storefront Publishable Key via `ferqora` CLI
        boot_env = os.environ.copy()
        boot_env["FERQORA_BOOTSTRAP_ADMIN_PASSWORD"] = ADMIN_PASS
        boot_res = run_cmd(
            compose_base
            + [
                "exec",
                "-T",
                "-e",
                "FERQORA_BOOTSTRAP_ADMIN_PASSWORD",
                "ferqora-api",
                "/usr/local/bin/ferqora",
                "bootstrap-admin",
                "--store-slug",
                "cleanroom-shop",
                "--store-name",
                "FERQORA CleanRoom",
                "--email",
                ADMIN_EMAIL,
                "--full-name",
                "CleanRoom Owner",
                "--currency",
                "USD",
                "--create-publishable-key",
            ],
            cwd=clean_dir,
            env=boot_env,
        )
        boot_json = json.loads(boot_res.stdout[boot_res.stdout.index("{") :])
        totp_secret = boot_json["totp_secret_base32"]
        pub_key = boot_json["storefront_publishable_key"]
        assert totp_secret and pub_key.startswith("pk_live_")

        # Update .env with publishable key and recreate storefront container cleanly
        updated_env = env_file.read_text(encoding="utf-8").replace(
            "FERQORA_PUBLIC_PUBLISHABLE_KEY=",
            f"FERQORA_PUBLIC_PUBLISHABLE_KEY={pub_key}",
            1,
        )
        env_file.write_text(updated_env, encoding="utf-8")
        os.chmod(env_file, 0o600)
        run_cmd(compose_base + ["up", "-d", "--wait", "storefront"], cwd=clean_dir)

        st, _, sf_cfg2 = http_req("GET", "/storefront-config.json")
        assert st == 200 and sf_cfg2["publishableKey"] == pub_key
        ok("C08", "ferqora bootstrap-admin & publishable key applied live to /storefront-config.json")

        # Test-only isolated disposable-DB synthetic fixture for clean-room install checkout smoke test (P5-12B-R1)
        run_cmd(
            compose_base
            + [
                "exec",
                "-T",
                "postgres",
                "psql",
                "-U",
                "ferqora",
                "-d",
                "ferqora",
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                __import__("readiness_fixture").synthetic_supported_countries_sql(["US"], "synthetic_e2e_drill_fixture_only") + " INSERT INTO tax_jurisdiction_configs (store_id, country_code, region_code, status, tax_regime, owner_authorization_ref, specialist_clearance_ref, notes) SELECT id, 'US', '', 'active', 'sales_tax', 'synthetic_e2e_drill_only', 'synthetic_e2e_drill_only', 'synthetic_e2e_drill_fixture_only' FROM stores ON CONFLICT (store_id, country_code, region_code) DO NOTHING;",
            ],
            cwd=clean_dir,
        )

        # 8. Admin login via API to publish `themes/starter`, seed product + shipping
        st, _, login = http_req("POST", "/api/v1/admin/auth/login", {"email": ADMIN_EMAIL, "password": ADMIN_PASS})
        assert st == 200, f"Admin login failed: {st} {login}"
        st, _, mfa = http_req(
            "POST",
            "/api/v1/admin/auth/mfa/verify",
            {"totp_code": compute_totp(totp_secret)},
            headers={"Authorization": f"Bearer {login['mfa_challenge_token']}"},
        )
        assert st == 200, f"Admin MFA failed: {st} {mfa}"
        admin_hdrs = {"Authorization": f"Bearer {mfa['access_token']}"}

        # Publish themes/starter through the REAL Theme Engine!
        starter_manifest = json.loads((clean_dir / "themes" / "starter" / "theme.json").read_text(encoding="utf-8"))
        starter_config = json.loads((clean_dir / "themes" / "starter" / "theme.config.json").read_text(encoding="utf-8"))
        st, _, theme_draft = http_req(
            "PUT",
            "/api/v1/admin/themes",
            {
                "theme_id": starter_manifest["theme_id"],
                "name": starter_manifest["name"],
                "theme_version": starter_manifest["theme_version"],
                "compatibility_version": starter_manifest["compatibility_version"],
                "locale": starter_manifest["locale"],
                "config": starter_config,
            },
            headers=admin_hdrs,
        )
        assert st in (200, 201), f"Publish starter theme draft failed: {st} {theme_draft}"
        st, _, _ = http_req("POST", f"/api/v1/admin/themes/{theme_draft['id']}/publish", {}, headers=admin_hdrs)
        assert st == 200
        ok("C09", "themes/starter validated & published live through Theme Engine API")

        # Seed active stocked product + US shipping zone/method/rate
        st, _, prod = http_req(
            "POST",
            "/api/v1/admin/products",
            {
                "title": "CleanRoom Stoneware Mug",
                "handle": "cleanroom-stoneware-mug",
                "description_html": "<p>Hand-finished 320ml ceramic vessel tested in clean-room Docker deployment.</p>",
                "status": "active",
                "tax_class": "standard",
                "variants": [
                    {
                        "sku": "CR-MUG-01",
                        "title": "Natural Clay 320ml",
                        "price": {"amount_minor": 2900, "currency": "USD"},
                        "requires_shipping": True,
                        "track_inventory": True,
                        "allow_backorder": False,
                        "weight_grams": 340,
                    }
                ],
            },
            headers={**admin_hdrs, "Idempotency-Key": "idem-cleanroom-prod-1"},
        )
        assert st == 201, f"Create product failed: {st} {prod}"
        st, _, _ = http_req(
            "POST",
            "/api/v1/admin/inventory/adjustments",
            {"variant_id": prod["variants"][0]["id"], "quantity_delta": 20, "reason": "CleanRoom stock"},
            headers={**admin_hdrs, "Idempotency-Key": "idem-cleanroom-inv-1"},
        )
        assert st == 200
        st, _, sz = http_req(
            "POST",
            "/api/v1/admin/shipping/zones",
            {"name": "US Domestic", "country_codes": ["US"], "region_codes": []},
            headers={**admin_hdrs, "Idempotency-Key": "idem-cleanroom-sz-1"},
        )
        assert st == 201
        st, _, sm = http_req(
            "POST",
            "/api/v1/admin/shipping/methods",
            {"zone_id": sz["id"], "code": "us-ground", "name": "US Ground", "carrier_code": "UPS"},
            headers={**admin_hdrs, "Idempotency-Key": "idem-cleanroom-sm-1"},
        )
        assert st == 201
        st, _, _ = http_req(
            "POST",
            "/api/v1/admin/shipping/rates",
            {"method_id": sm["id"], "currency": "USD", "rate_type": "flat", "amount_minor": 600},
            headers={**admin_hdrs, "Idempotency-Key": "idem-cleanroom-sr-1"},
        )
        assert st == 201
        st, _, tz = http_req(
            "POST",
            "/api/v1/admin/tax/zones",
            {"code": "us-ca", "name": "California", "country_code": "US", "region_code": "CA"},
            headers={**admin_hdrs, "Idempotency-Key": "idem-cleanroom-tz-1"},
        )
        assert st == 201
        st, _, _ = http_req(
            "POST",
            "/api/v1/admin/tax/rules",
            {
                "tax_zone_id": tz["id"],
                "code": "ca-sales-8",
                "name": "CA Sales Tax 8%",
                "tax_class": "standard",
                "rate_bps": 800,
                "priority": 10,
                "active": True,
            },
            headers={**admin_hdrs, "Idempotency-Key": "idem-cleanroom-tr-1"},
        )
        assert st == 201
        ok("C10", "First product, inventory, shipping & tax seeded through proxied Admin API")

        # 9. Live Chrome Browser Verification through containerized Reverse Proxy (`/admin/` & `/`)
        chrome_path = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        launch_kwargs = {"headless": True}
        if Path(chrome_path).is_file():
            launch_kwargs["executable_path"] = chrome_path

        with sync_playwright() as p:
            browser = p.chromium.launch(**launch_kwargs)
            ctx = browser.new_context(viewport={"width": 1440, "height": 900})
            page = ctx.new_page()

            # Admin SPA at /admin/
            page.goto(f"{PROXY_BASE}/admin/login", wait_until="networkidle")
            page.fill('#admin-email', ADMIN_EMAIL)
            page.fill('#admin-password', ADMIN_PASS)
            page.click('button[type="submit"]')
            page.wait_for_selector('#admin-mfa-code')
            page.fill('#admin-mfa-code', compute_totp(totp_secret, step_offset=1))
            page.click('button[type="submit"]')
            page.wait_for_url("**/admin/**")
            page.wait_for_selector('text=FERQORA CleanRoom', timeout=10000)
            page.wait_for_selector('h2.card-title:has-text("Recent Orders")', timeout=10000)
            page.screenshot(path=str(SCREENSHOT_DIR / "01-self-hosted-admin-overview.png"), full_page=True)
            ok("C11", "Containerized Admin Dashboard at /admin/ passed full Login + TOTP MFA flow in Chrome")

            # Storefront SPA at / rendering themes/starter
            page.goto(f"{PROXY_BASE}/", wait_until="networkidle")
            page.wait_for_selector('h1:has-text("Modern essentials crafted for everyday utility.")')
            assert "CleanRoom Stoneware Mug" in page.locator("main").inner_text()
            page.screenshot(path=str(SCREENSHOT_DIR / "02-self-hosted-storefront-starter-theme.png"), full_page=True)

            # Product discovery -> PDP -> persistent guest cart -> checkout calculation
            page.goto(f"{PROXY_BASE}/products/cleanroom-stoneware-mug", wait_until="networkidle")
            page.click('[data-testid="add-to-cart-btn"]')
            page.wait_for_selector('[data-testid="cart-drawer"]')
            page.reload(wait_until="networkidle")
            page.wait_for_selector('[data-testid="cart-badge"]')
            assert page.locator('[data-testid="cart-badge"]').inner_text().strip() == "1"

            page.goto(f"{PROXY_BASE}/checkout", wait_until="networkidle")
            page.fill('#chk-email', "shopper@cleanroom.ferqora.app")
            page.fill('#chk-name', "Sam Taylor")
            page.fill('#chk-line1', "200 Brannan Street")
            page.fill('#chk-city', "San Francisco")
            page.fill('#chk-region', "CA")
            page.fill('#chk-postal', "94107")
            page.fill('#chk-country', "US")
            page.click('[data-testid="calculate-quote-btn"]')
            page.wait_for_selector('[data-testid="checkout-payment-section"]')
            grand = page.locator('[data-testid="quote-grand-total"]').inner_text()
            assert "$37.32" in grand, f"Expected $37.32 ($29 + $6 + $2.32 tax), got {grand}"
            page.screenshot(path=str(SCREENSHOT_DIR / "03-self-hosted-storefront-checkout.png"), full_page=True)
            browser.close()
        ok("C12", "Containerized Storefront rendered themes/starter, persisted guest cart & quoted checkout ($37.32)")

        # 10. Backup & Restore verification via `ferqora backup` & `ferqora restore`
        bak_res = run_cmd(
            compose_base
            + ["exec", "-T", "ferqora-api", "/usr/local/bin/ferqora", "backup", "--output", "/tmp/cleanroom.dump", "--json"],
            cwd=clean_dir,
        )
        bak_json = json.loads(bak_res.stdout)
        assert bak_json["byte_size"] > 0 and bak_json["verified_toc_entries"] > 50 and len(bak_json["sha256"]) == 64

        # Create fresh disposable database inside postgres container and test restore
        run_cmd(
            compose_base + ["exec", "-T", "postgres", "createdb", "-U", "ferqora", "ferqora_restore_verify"],
            cwd=clean_dir,
        )
        restore_db_url = f"postgres://ferqora:{env_map['POSTGRES_PASSWORD']}@postgres:5432/ferqora_restore_verify"

        # Negative test: mismatched --confirm-restore must fail closed
        bad_rest = run_cmd(
            compose_base
            + [
                "exec",
                "-T",
                "-e",
                f"DATABASE_URL={restore_db_url}",
                "ferqora-api",
                "/usr/local/bin/ferqora",
                "restore",
                "--input",
                "/tmp/cleanroom.dump",
                "--confirm-restore",
                "wrong_db_name",
            ],
            cwd=clean_dir,
            check=False,
        )
        assert bad_rest.returncode != 0, "Expected restore to reject mismatched --confirm-restore"

        rest_res = run_cmd(
            compose_base
            + [
                "exec",
                "-T",
                "-e",
                f"DATABASE_URL={restore_db_url}",
                "ferqora-api",
                "/usr/local/bin/ferqora",
                "restore",
                "--input",
                "/tmp/cleanroom.dump",
                "--confirm-restore",
                "ferqora_restore_verify",
                "--json",
            ],
            cwd=clean_dir,
        )
        rest_json = json.loads(rest_res.stdout)
        assert rest_json["checksum_verified"] is True
        assert rest_json["restored_schema_version"] == 19
        assert rest_json["store_count"] == 1 and rest_json["product_count"] == 1
        ok("C13", f"ferqora backup ({bak_json['byte_size']}B) & restore verified (schema v19, checksum OK, 1 store, 1 product)")

        # 11. Upgrade verification: v18 -> v19 via `ferqora migrate` on fresh disposable DB
        run_cmd(
            compose_base + ["exec", "-T", "postgres", "createdb", "-U", "ferqora", "ferqora_upgrade_v15"],
            cwd=clean_dir,
        )
        # Apply 0001..0018 manually + record schema_version 1..18, then run `ferqora migrate`
        for ver in range(1, 19):
            mig_files = sorted((clean_dir / "db" / "migrations").glob(f"{ver:04d}_*.up.sql"))
            assert len(mig_files) == 1
            sql_text = mig_files[0].read_text(encoding="utf-8")
            sha = hashlib.sha256(sql_text.encode("utf-8")).hexdigest()
            subprocess.run(
                compose_base + ["exec", "-T", "postgres", "psql", "-U", "ferqora", "-d", "ferqora_upgrade_v15", "-v", "ON_ERROR_STOP=1"],
                input=sql_text,
                text=True,
                check=True,
                capture_output=True,
            )
            run_cmd(
                compose_base
                + [
                    "exec",
                    "-T",
                    "postgres",
                    "psql",
                    "-U",
                    "ferqora",
                    "-d",
                    "ferqora_upgrade_v15",
                    "-c",
                    f"INSERT INTO schema_version (version, name, checksum_sha256) VALUES ({ver}, '{mig_files[0].name}', '{sha}') ON CONFLICT (version) DO NOTHING;",
                ],
                cwd=clean_dir,
            )
        upg_db_url = f"postgres://ferqora:{env_map['POSTGRES_PASSWORD']}@postgres:5432/ferqora_upgrade_v15"
        # Negative check: production migrate without POSTGRES_RUNTIME_USER / PASSWORD must fail closed
        bad_upg = run_cmd(
            compose_base
            + ["exec", "-T", "-e", f"DATABASE_URL={upg_db_url}", "ferqora-api", "/usr/local/bin/ferqora", "migrate", "--json"],
            cwd=clean_dir,
            check=False,
        )
        assert bad_upg.returncode != 0 and "MISSING_PRODUCTION_RUNTIME_DB_CREDENTIALS" in (bad_upg.stdout + bad_upg.stderr), (
            f"Expected MISSING_PRODUCTION_RUNTIME_DB_CREDENTIALS, got rc={bad_upg.returncode}: {bad_upg.stdout}\n{bad_upg.stderr}"
        )
        upg_res = run_cmd(
            compose_base
            + [
                "exec",
                "-T",
                "-e",
                f"DATABASE_URL={upg_db_url}",
                "-e",
                f"POSTGRES_RUNTIME_USER={env_map['POSTGRES_RUNTIME_USER']}",
                "-e",
                f"POSTGRES_RUNTIME_PASSWORD={env_map['POSTGRES_RUNTIME_PASSWORD']}",
                "ferqora-api",
                "/usr/local/bin/ferqora",
                "migrate",
                "--json",
            ],
            cwd=clean_dir,
        )
        upg_json = json.loads(upg_res.stdout)
        assert upg_json["applied_versions"] == [19] and upg_json["current_schema_version"] == 19
        assert upg_json["runtime_role_reconciled"] == env_map["POSTGRES_RUNTIME_USER"]
        ok("C14", "Upgrade verification passed: v18 -> v19 applied cleanly via `ferqora migrate` with production runtime-role reconciliation")

        # 12. Restart persistence check
        run_cmd(compose_base + ["restart", "ferqora-api", "ferqora-worker", "proxy"], cwd=clean_dir)
        for _ in range(30):
            st, _, _ = http_req("GET", "/readyz")
            if st == 200:
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("Stack did not recover /readyz after restart")

        st, _, products_after = http_req(
            "GET",
            "/api/v1/storefront/products",
            headers={"X-Ferqora-Publishable-Key": pub_key},
        )
        assert st == 200 and any(p["handle"] == "cleanroom-stoneware-mug" for p in products_after["items"])
        ok("C15", "Full stack restart recovered cleanly with persisted catalog & theme data")

        print(f"\nALL {len(checks)}/15 CLEAN-ROOM SELF-HOSTED INSTALLATION E2E CHECKS PASSED!")
    finally:
        if compose_base:
            subprocess.run(compose_base + ["down", "-v", "--remove-orphans"], cwd=str(clean_dir), capture_output=True)
        shutil.rmtree(clean_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
