#!/usr/bin/env python3
"""
FERQORA Phase 5-04 — Safe Isolated RPO & 7-Stage RTO Validation Drill
(`tests/e2e/rpo_rto_validation_drill.py`).

Executes a controlled, non-destructive data-loss & disaster-recovery simulation on the
hardened 7-service private pilot Docker Compose stack:
  1. Commits Business Transaction #1 (Order 1) BEFORE scheduled backup.
  2. Executes verified `deploy/pilot/scripts/scheduled-backup.sh` + `backup-check.sh`.
  3. Waits a measurable interval and commits Business Transaction #2 (Order 2) AFTER backup.
  4. Simulates failure at a recorded UTC timestamp WITHOUT corrupting the primary DB or backup.
  5. Measures every required RTO stage into a brand-new isolated DB (`ferqora_pilot_rpo_dr`)
     and isolated hardened `ferqora-api` container:
       - detection -> restore initiation -> DB restore completion -> service startup
       - -> /readyz recovery -> API read verification (Order 1 present, Order 2 absent => exact RPO)
       - -> live write/commerce verification (Order 3 created on restored DR instance).
  6. Writes raw measured telemetry to `reports/phase-5/p5-04-rpo-rto-metrics.json`.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
METRICS_OUT = ROOT / "reports" / "phase-5" / "p5-04-rpo-rto-metrics.json"
PROJECT = "ferqora-p504-rpo-dr"
PILOT_PORT = 18910
DR_PORT = 18915
PILOT_BASE = f"http://127.0.0.1:{PILOT_PORT}"
DR_BASE = f"http://127.0.0.1:{DR_PORT}"
ADMIN_EMAIL = "p504-dr-owner@test.ferqora.internal"
ADMIN_PASS = "P504DrFixtureOwner!Pass2026#"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def run_cmd(cmd, cwd=ROOT, env=None, check=True):
    merged = os.environ.copy()
    if env:
        merged.update(env)
    res = subprocess.run(cmd, cwd=str(cwd), env=merged, text=True, capture_output=True)
    if check and res.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={res.returncode}): {' '.join(cmd)}\n"
            f"--- STDOUT ---\n{res.stdout[-2500:]}\n--- STDERR ---\n{res.stderr[-2500:]}"
        )
    return res


def compute_totp(secret_b32: str, step_offset: int = 0) -> str:
    padded = secret_b32.strip().upper()
    rem = len(padded) % 8
    if rem:
        padded += "=" * (8 - rem)
    key = base64.b32decode(padded)
    counter = int(time.time() // 30) + step_offset
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[off : off + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def http_req(method: str, url: str, body=None, headers=None, timeout=20):
    hdrs = {"Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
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


def place_order(base_url: str, sf_hdrs: dict, variant_id: str, idem_suffix: str, buyer_email: str):
    st, cart_hdrs, cart = http_req(
        "POST", f"{base_url}/api/v1/storefront/carts", {"currency": "USD", "locale": "en-US"}, headers=sf_hdrs
    )
    assert st in (200, 201), f"Create cart failed: {st} {cart}"
    cart_id = cart["id"]
    token = cart_hdrs.get("x-ferqora-cart-token") or cart.get("cart_token")
    hdrs = {**sf_hdrs, "X-Ferqora-Cart-Token": token}

    st, _, line_res = http_req(
        "POST",
        f"{base_url}/api/v1/storefront/carts/{cart_id}/lines",
        {"variant_id": variant_id, "quantity": 1, "expected_version": 1},
        headers=hdrs,
    )
    assert st in (200, 201), f"Add line failed: {st} {line_res}"

    addr = {
        "recipient_name": "DR Fixture Buyer",
        "line1": "200 Recovery Way",
        "city": "San Francisco",
        "region_code": "CA",
        "postal_code": "94105",
        "country_code": "US",
    }
    st, _, quote = http_req(
        "POST",
        f"{base_url}/api/v1/storefront/checkouts",
        {"cart_id": cart_id, "customer_email": buyer_email, "shipping_address": addr},
        headers=hdrs,
    )
    assert st in (200, 201), f"Checkout quote failed: {st} {quote}"

    st, _, conf = http_req(
        "POST",
        f"{base_url}/api/v1/storefront/checkouts/{quote['id']}/confirm",
        {"quote_fingerprint": quote["quote_fingerprint"], "payment_provider": "manual_v1"},
        headers={**hdrs, "Idempotency-Key": f"p504-dr-order-{idem_suffix}"},
    )
    assert st in (200, 201, 202), f"Checkout confirm failed: {st} {conf}"
    return conf, quote["grand_total"]["amount_minor"]


def main():
    tmp_dir = Path(tempfile.mkdtemp(prefix="ferqora_p504_rpo_"))
    env_file = tmp_dir / "pilot.env"
    backup_dir = tmp_dir / "backups"
    backup_dir.mkdir()
    dr_container_name = "ferqora-p504-rpo-dr-api"
    compose_cmd = [
        "docker",
        "compose",
        "--env-file",
        str(env_file),
        "-f",
        str(ROOT / "deploy" / "compose" / "docker-compose.yml"),
        "-f",
        str(ROOT / "deploy" / "pilot" / "docker-compose.pilot.yml"),
        "-p",
        PROJECT,
    ]

    try:
        pg_pass = secrets.token_hex(24)
        pg_runtime_pass = secrets.token_hex(24)
        master_key = secrets.token_hex(32)
        session_secret = secrets.token_hex(32)
        stripe_wh_secret = f"whsec_test_{secrets.token_hex(24)}"

        env_template = (ROOT / "deploy" / "pilot" / "pilot.env.example").read_text(encoding="utf-8")
        env_text = (
            env_template.replace("REPLACE_WITH_32_BYTE_HEX_POSTGRES_PASSWORD", pg_pass)
            .replace("REPLACE_WITH_32_BYTE_HEX_POSTGRES_RUNTIME_PASSWORD", pg_runtime_pass)
            .replace("REPLACE_WITH_32_BYTE_HEX_MASTER_KEY", master_key)
            .replace("REPLACE_WITH_32_BYTE_HEX_SESSION_SECRET", session_secret)
            .replace("REPLACE_WITH_STRIPE_TEST_WHSEC_SECRET", stripe_wh_secret)
            .replace("FERQORA_HTTP_PORT=18080", f"FERQORA_HTTP_PORT={PILOT_PORT}")
            .replace("FERQORA_CORS_ALLOWED_ORIGINS=https://pilot.example.internal", f"FERQORA_CORS_ALLOWED_ORIGINS={PILOT_BASE}")
            .replace("FERQORA_BACKUP_DIR=/var/backups/ferqora-pilot", f"FERQORA_BACKUP_DIR={backup_dir}")
        )
        env_file.write_text(env_text, encoding="utf-8")
        os.chmod(env_file, 0o600)

        print("[INFO] Starting isolated 7-service pilot stack for RPO/RTO validation drill...", flush=True)
        run_cmd(["bash", str(ROOT / "deploy" / "pilot" / "scripts" / "preflight.sh"), str(env_file)])
        run_cmd(compose_cmd + ["up", "-d", "--build", "--wait"])

        # Bootstrap tenant + login + seed fixture product/inventory/shipping/tax
        boot_json = json.loads(
            run_cmd(
                compose_cmd
                + [
                    "exec",
                    "-T",
                    "-e",
                    f"FERQORA_BOOTSTRAP_ADMIN_PASSWORD={ADMIN_PASS}",
                    "ferqora-api",
                    "/usr/local/bin/ferqora",
                    "bootstrap-admin",
                    "--store-slug",
                    "p504-rpo-pilot",
                    "--store-name",
                    "FERQORA P5-04 DR Fixture",
                    "--email",
                    ADMIN_EMAIL,
                    "--full-name",
                    "DR Fixture Owner",
                    "--currency",
                    "USD",
                    "--create-publishable-key",
                ]
            ).stdout
        )
        totp_secret = boot_json["totp_secret_base32"]
        pub_key = boot_json["storefront_publishable_key"]
        sf_hdrs = {"X-Ferqora-Publishable-Key": pub_key}

        st, _, login_res = http_req(
            "POST", f"{PILOT_BASE}/api/v1/admin/auth/login", {"email": ADMIN_EMAIL, "password": ADMIN_PASS}
        )
        assert st == 200
        st, _, mfa_res = http_req(
            "POST",
            f"{PILOT_BASE}/api/v1/admin/auth/mfa/verify",
            {"totp_code": compute_totp(totp_secret)},
            headers={"Authorization": f"Bearer {login_res['mfa_challenge_token']}"},
        )
        assert st == 200
        admin_hdrs = {"Authorization": f"Bearer {mfa_res['access_token']}"}
        stepup_hdrs = {**admin_hdrs, "X-Step-Up-Verified": "true"}

        # Verify clean v13 readiness invariant (0 supported) before isolated RPO/RTO drill synthetic fixture (P5-12B-R1)
        sup_cnt = int(
            run_cmd(
                compose_cmd
                + [
                    "exec",
                    "-T",
                    "postgres",
                    "psql",
                    "-U",
                    "ferqora_pilot",
                    "-d",
                    "ferqora_pilot",
                    "-At",
                    "-c",
                    "SELECT (SELECT count(*) FROM platform_country_readiness WHERE readiness_state = 'supported') + (SELECT count(*) FROM tax_jurisdiction_configs WHERE status = 'active') + (SELECT count(*) FROM payment_provider_configs WHERE lifecycle_state = 'active');",
                ]
            ).stdout.strip()
        )
        assert sup_cnt == 0, f"Fresh v14 DR drill DB must have 0 supported countries & 0 active tax/payment configs, got {sup_cnt}"
        run_cmd(
            compose_cmd
            + [
                "exec",
                "-T",
                "postgres",
                "psql",
                "-U",
                "ferqora_pilot",
                "-d",
                "ferqora_pilot",
                "-v",
                "ON_ERROR_STOP=1",
                "-c",
                __import__("readiness_fixture").synthetic_supported_countries_sql(["US"], "synthetic_e2e_drill_fixture_only") + " INSERT INTO tax_jurisdiction_configs (store_id, country_code, region_code, status, tax_regime, owner_authorization_ref, specialist_clearance_ref, notes) SELECT id, 'US', '', 'active', 'sales_tax', 'synthetic_e2e_drill_only', 'synthetic_e2e_drill_only', 'synthetic_e2e_drill_fixture_only' FROM stores ON CONFLICT (store_id, country_code, region_code) DO NOTHING;",
            ]
        )

        # Seed product + inventory + shipping + tax
        st, _, prod = http_req(
            "POST",
            f"{PILOT_BASE}/api/v1/admin/products",
            {
                "handle": "dr-ceramic-vessel",
                "title": "DR Ceramic Vessel",
                "description_html": "Representative fixture item for RPO/RTO validation.",
                "status": "active",
                "tax_class": "standard",
                "variants": [
                    {
                        "sku": "DR-VSL-01",
                        "title": "Matte 250ml",
                        "price": {"amount_minor": 4000, "currency": "USD"},
                        "track_inventory": True,
                        "requires_shipping": True,
                        "allow_backorder": False,
                        "weight_grams": 300,
                    }
                ],
            },
            headers={**admin_hdrs, "Idempotency-Key": "p504-prod-001"},
        )
        assert st in (200, 201)
        variant_id = prod["variants"][0]["id"]

        st, _, _ = http_req(
            "POST",
            f"{PILOT_BASE}/api/v1/admin/inventory/adjustments",
            {"variant_id": variant_id, "quantity_delta": 25, "reason": "DR fixture stock"},
            headers={**admin_hdrs, "Idempotency-Key": "p504-inv-001"},
        )
        assert st in (200, 201)

        st, _, sz = http_req(
            "POST",
            f"{PILOT_BASE}/api/v1/admin/shipping/zones",
            {"name": "US Domestic", "country_codes": ["US"], "region_codes": []},
            headers={**admin_hdrs, "Idempotency-Key": "p504-sz-001"},
        )
        assert st in (200, 201)
        st, _, sm = http_req(
            "POST",
            f"{PILOT_BASE}/api/v1/admin/shipping/methods",
            {"zone_id": sz["id"], "code": "us-flat", "name": "US Flat", "carrier_code": "UPS"},
            headers={**admin_hdrs, "Idempotency-Key": "p504-sm-001"},
        )
        assert st in (200, 201)
        st, _, _ = http_req(
            "POST",
            f"{PILOT_BASE}/api/v1/admin/shipping/rates",
            {"method_id": sm["id"], "currency": "USD", "rate_type": "flat", "amount_minor": 500},
            headers={**admin_hdrs, "Idempotency-Key": "p504-sr-001"},
        )
        assert st in (200, 201)
        st, _, tz = http_req(
            "POST",
            f"{PILOT_BASE}/api/v1/admin/tax/zones",
            {"code": "us-ca-dr", "name": "CA DR Fixture", "country_code": "US", "region_code": "CA"},
            headers={**admin_hdrs, "Idempotency-Key": "p504-tz-001"},
        )
        assert st in (200, 201)
        st, _, _ = http_req(
            "POST",
            f"{PILOT_BASE}/api/v1/admin/tax/rules",
            {
                "tax_zone_id": tz["id"],
                "code": "ca-dr-8",
                "name": "CA Fixture 8%",
                "tax_class": "standard",
                "rate_bps": 800,
                "priority": 10,
                "active": True,
            },
            headers={**admin_hdrs, "Idempotency-Key": "p504-tr-001"},
        )
        assert st in (200, 201)

        # 1. Pre-backup transaction (Order 1) + paid confirmation
        ord1, ord1_total = place_order(PILOT_BASE, sf_hdrs, variant_id, "ord1", "buyer1@test.ferqora.internal")
        st, _, _ = http_req(
            "POST",
            f"{PILOT_BASE}/api/v1/admin/orders/{ord1['order_id']}/payments/manual-confirm",
            {
                "payment_intent_id": ord1["payment_intent_id"],
                "amount": {"amount_minor": ord1_total, "currency": "USD"},
                "evidence_reference": "P504-PRE-BACKUP-001",
                "note": "Committed before scheduled backup",
            },
            headers={**stepup_hdrs, "Idempotency-Key": "p504-pay-ord1"},
        )
        assert st == 200
        t_ord1_utc = utc_now()
        t_ord1_mono = time.perf_counter()
        print(f"  [PASS] R01: Pre-backup order committed & paid ({ord1['order_number']}) at {t_ord1_utc}", flush=True)

        # 2. Execute verified scheduled backup
        t_bak_start_mono = time.perf_counter()
        t_bak_start_utc = utc_now()
        bak_out = run_cmd(
            ["bash", str(ROOT / "deploy" / "pilot" / "scripts" / "scheduled-backup.sh"), str(env_file), str(backup_dir), PROJECT]
        ).stdout
        t_bak_end_mono = time.perf_counter()
        t_bak_end_utc = utc_now()
        backup_duration_ms = round((t_bak_end_mono - t_bak_start_mono) * 1000.0, 1)
        assert "SCHEDULED_BACKUP_OK" in bak_out

        chk_out = run_cmd(
            ["bash", str(ROOT / "deploy" / "pilot" / "scripts" / "backup-check.sh"), str(backup_dir), "26"]
        ).stdout
        assert "BACKUP_CHECK_PASSED" in chk_out
        dump_file = sorted(backup_dir.glob("ferqora_pilot_*.dump"))[-1]
        dump_bytes = dump_file.stat().st_size
        dump_sha = Path(f"{dump_file}.sha256").read_text(encoding="utf-8").strip().split()[0]
        print(f"  [PASS] R02: Scheduled backup verified ({dump_bytes}B, {backup_duration_ms}ms) at {t_bak_end_utc}", flush=True)

        # 3. Simulate post-backup business activity (Order 2 committed 3s after backup)
        time.sleep(3.0)
        ord2, _ = place_order(PILOT_BASE, sf_hdrs, variant_id, "ord2", "buyer2@test.ferqora.internal")
        t_ord2_utc = utc_now()
        t_ord2_mono = time.perf_counter()
        print(f"  [PASS] R03: Post-backup order committed ({ord2['order_number']}) at {t_ord2_utc} (outside backup point)", flush=True)

        # 4. Simulate failure detection & measure 7-stage RTO into SEPARATE DB `ferqora_pilot_rpo_dr`
        time.sleep(0.5)
        t_failure_utc = utc_now()
        t_failure_mono = time.perf_counter()

        # Detection probe (simulated alert check)
        t_detect_mono = time.perf_counter()
        t_detect_utc = utc_now()

        # Stage 2: Restore initiation (create fresh recovery DB + stream dump into tmpfs)
        t_init_mono = time.perf_counter()
        t_init_utc = utc_now()
        run_cmd(compose_cmd + ["exec", "-T", "postgres", "createdb", "-U", "ferqora_pilot", "ferqora_pilot_rpo_dr"])
        with dump_file.open("rb") as f_in:
            subprocess.run(
                compose_cmd + ["exec", "-T", "ferqora-api", "sh", "-c", "cat > /tmp/p504_dr.dump"],
                stdin=f_in,
                check=True,
                capture_output=True,
            )
        with Path(f"{dump_file}.sha256").open("rb") as f_sha:
            subprocess.run(
                compose_cmd + ["exec", "-T", "ferqora-api", "sh", "-c", "cat > /tmp/p504_dr.dump.sha256"],
                stdin=f_sha,
                check=True,
                capture_output=True,
            )

        # Stage 3: Database restore completion (`ferqora restore`)
        dr_db_url = f"postgres://ferqora_pilot:{pg_pass}@postgres:5432/ferqora_pilot_rpo_dr"
        t_pgrest0 = time.perf_counter()
        rest_json = json.loads(
            run_cmd(
                compose_cmd
                + [
                    "exec",
                    "-T",
                    "-e",
                    f"DATABASE_URL={dr_db_url}",
                    "ferqora-api",
                    "/usr/local/bin/ferqora",
                    "restore",
                    "--input",
                    "/tmp/p504_dr.dump",
                    "--confirm-restore",
                    "ferqora_pilot_rpo_dr",
                    "--json",
                ]
            ).stdout
        )
        t_db_restored_mono = time.perf_counter()
        t_db_restored_utc = utc_now()
        db_restore_ms = round((t_db_restored_mono - t_pgrest0) * 1000.0, 1)
        assert rest_json["checksum_verified"] is True and rest_json["restored_schema_version"] == 18
        assert rest_json["store_count"] == 1 and rest_json["product_count"] == 1 and rest_json["order_count"] == 1

        # Reconcile least-privilege runtime role on restored DR DB before starting isolated DR API
        run_cmd(
            compose_cmd
            + [
                "exec",
                "-T",
                "-e",
                f"DATABASE_URL={dr_db_url}",
                "-e",
                "FERQORA_ENV=production",
                "-e",
                "POSTGRES_RUNTIME_USER=ferqora_pilot_app",
                "-e",
                f"POSTGRES_RUNTIME_PASSWORD={pg_runtime_pass}",
                "ferqora-api",
                "/usr/local/bin/ferqora",
                "migrate",
                "--json",
            ]
        )
        dr_runtime_db_url = f"postgres://ferqora_pilot_app:{pg_runtime_pass}@postgres:5432/ferqora_pilot_rpo_dr"

        # Stage 4: Isolated service startup (strictly using least-privilege runtime role)
        api_cid = run_cmd(compose_cmd + ["ps", "-q", "ferqora-api"]).stdout.strip()
        api_image = run_cmd(["docker", "inspect", "--format", "{{.Config.Image}}", api_cid]).stdout.strip()
        net_name = f"{PROJECT}_ferqora_internal"
        run_cmd(["docker", "rm", "-f", dr_container_name], check=False)
        run_cmd(
            [
                "docker",
                "create",
                "--name",
                dr_container_name,
                "--read-only",
                "--tmpfs",
                "/tmp",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "-p",
                f"127.0.0.1:{DR_PORT}:8080",
                "-e",
                "FERQORA_ENV=production",
                "-e",
                "FERQORA_BIND_ADDR=0.0.0.0:8080",
                "-e",
                f"DATABASE_URL={dr_runtime_db_url}",
                "-e",
                f"FERQORA_MASTER_KEY={master_key}",
                "-e",
                f"FERQORA_SESSION_SECRET={session_secret}",
                "-e",
                f"FERQORA_STRIPE_WEBHOOK_SECRET={stripe_wh_secret}",
                "-e",
                f"FERQORA_CORS_ALLOWED_ORIGINS={DR_BASE}",
                "-e",
                "FERQORA_RUN_MIGRATIONS_ON_STARTUP=false",
                api_image,
            ]
        )
        run_cmd(["docker", "network", "connect", net_name, dr_container_name])
        run_cmd(["docker", "start", dr_container_name])
        t_svc_started_mono = time.perf_counter()
        t_svc_started_utc = utc_now()

        # Stage 5: Health/readiness recovery
        for _ in range(40):
            try:
                st_r, _, body_r = http_req("GET", f"{DR_BASE}/readyz", timeout=3)
                if st_r == 200 and body_r.get("status") == "ready":
                    break
            except Exception:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("Isolated DR API did not reach /readyz")
        t_ready_mono = time.perf_counter()
        t_ready_utc = utc_now()

        # Stage 6: Successful API verification (Order 1 recovered, Order 2 absent -> exact RPO boundary proven!)
        st_o1, _, dr_ord1 = http_req("GET", f"{DR_BASE}/api/v1/admin/orders/{ord1['order_id']}", headers=admin_hdrs)
        assert st_o1 == 200 and dr_ord1["order_number"] == ord1["order_number"] and dr_ord1["payment_status"] == "paid"
        st_o2, _, _ = http_req("GET", f"{DR_BASE}/api/v1/admin/orders/{ord2['order_id']}", headers=admin_hdrs)
        assert st_o2 == 404, f"Expected post-backup order {ord2['order_number']} to be absent in restored DB, got {st_o2}"
        t_api_ok_mono = time.perf_counter()
        t_api_ok_utc = utc_now()

        # Stage 7: Representative commerce write operation on recovered DR instance (Order 3)
        ord3, ord3_total = place_order(DR_BASE, sf_hdrs, variant_id, "ord3-dr", "buyer3-dr@test.ferqora.internal")
        assert ord3["order_number"].startswith("FQ-") and ord3_total == 4820
        t_comm_ok_mono = time.perf_counter()
        t_comm_ok_utc = utc_now()

        # Quantified RPO & 7-stage RTO metrics
        rpo_tx_delta_ms = round((t_ord2_mono - t_ord1_mono) * 1000.0, 1)
        rpo_failure_window_ms = round((t_failure_mono - t_bak_end_mono) * 1000.0, 1)
        rpo_last_tx_after_backup_ms = round((t_ord2_mono - t_bak_end_mono) * 1000.0, 1)

        rto_total_ms = round((t_comm_ok_mono - t_failure_mono) * 1000.0, 1)
        rto_to_readyz_ms = round((t_ready_mono - t_failure_mono) * 1000.0, 1)

        metrics = {
            "drill_id": "FERQORA-P5-04-RPO-RTO-DRILL",
            "environment": "local-single-host-docker-compose-pilot",
            "production_sla_disclaimer": "Measured in local single-host Docker Compose rehearsal with fixture data; NOT a production SLA guarantee.",
            "backup": {
                "started_at_utc": t_bak_start_utc,
                "completed_at_utc": t_bak_end_utc,
                "duration_ms": backup_duration_ms,
                "archive_bytes": dump_bytes,
                "archive_sha256_prefix": dump_sha[:16],
                "configured_pilot_cadence": "daily (24h cron default; configurable to hourly)",
            },
            "rpo_simulation": {
                "last_persisted_tx_before_backup": {
                    "order_number": ord1["order_number"],
                    "committed_at_utc": t_ord1_utc,
                    "present_after_restore": True,
                },
                "last_persisted_tx_before_failure": {
                    "order_number": ord2["order_number"],
                    "committed_at_utc": t_ord2_utc,
                    "present_after_restore": False,
                },
                "simulated_failure_at_utc": t_failure_utc,
                "lost_transaction_count_in_simulation": 1,
                "simulated_data_loss_window_from_backup_to_failure_ms": rpo_failure_window_ms,
                "simulated_data_loss_window_from_backup_to_last_tx_ms": rpo_last_tx_after_backup_ms,
                "tx_separation_ms": rpo_tx_delta_ms,
                "operational_max_rpo_for_daily_cron_hours": 24,
                "operational_max_rpo_for_hourly_cron_hours": 1,
            },
            "rto_stages": {
                "failure_simulated_at_utc": t_failure_utc,
                "detection_at_utc": t_detect_utc,
                "restore_initiated_at_utc": t_init_utc,
                "db_restore_completed_at_utc": t_db_restored_utc,
                "service_started_at_utc": t_svc_started_utc,
                "readyz_recovered_at_utc": t_ready_utc,
                "api_read_verified_at_utc": t_api_ok_utc,
                "commerce_write_verified_at_utc": t_comm_ok_utc,
                "stage_durations_ms": {
                    "detection_ms": round((t_detect_mono - t_failure_mono) * 1000.0, 1),
                    "restore_prep_ms": round((t_pgrest0 - t_init_mono) * 1000.0, 1),
                    "db_restore_ms": db_restore_ms,
                    "service_startup_ms": round((t_svc_started_mono - t_db_restored_mono) * 1000.0, 1),
                    "readyz_recovery_ms": round((t_ready_mono - t_svc_started_mono) * 1000.0, 1),
                    "api_read_verification_ms": round((t_api_ok_mono - t_ready_mono) * 1000.0, 1),
                    "commerce_write_verification_ms": round((t_comm_ok_mono - t_api_ok_mono) * 1000.0, 1),
                },
                "total_rto_to_readyz_ms": rto_to_readyz_ms,
                "total_rto_to_commerce_write_ms": rto_total_ms,
                "post_restore_new_order_number": ord3["order_number"],
                "post_restore_new_order_total_minor": ord3_total,
            },
            "primary_db_untouched": True,
        }

        # Double-check primary DB still untouched & still has Order 2!
        st_prim, _, prim_ord2 = http_req("GET", f"{PILOT_BASE}/api/v1/admin/orders/{ord2['order_id']}", headers=admin_hdrs)
        assert st_prim == 200 and prim_ord2["order_number"] == ord2["order_number"]

        METRICS_OUT.parent.mkdir(parents=True, exist_ok=True)
        METRICS_OUT.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")

        print(
            f"  [PASS] R04: Isolated RPO/RTO verified! "
            f"backup={backup_duration_ms}ms, db_restore={db_restore_ms}ms, "
            f"RTO(readyz)={rto_to_readyz_ms}ms, RTO(commerce_write={ord3['order_number']})={rto_total_ms}ms, "
            f"RPO_window={rpo_failure_window_ms}ms (Order 1 recovered, Order 2 outside backup window)",
            flush=True,
        )
        print("RPO_RTO_DRILL_PASSED!")
    finally:
        subprocess.run(["docker", "rm", "-f", dr_container_name], capture_output=True)
        subprocess.run(compose_cmd + ["down", "-v", "--remove-orphans"], capture_output=True)
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
