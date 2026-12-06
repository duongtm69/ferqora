#!/usr/bin/env python3
"""
FERQORA Wave 1 Clean-Room Community GA Readiness Drill (M1.4).

Exercises end-to-end against live PostgreSQL 16 + release binaries (`ferqora`,
`ferqora-api`, `ferqora-worker`) in an isolated disposable database:
1. Full schema migration `v1..v19`, deterministic rollback `0019.down.sql` -> `v18`,
   and re-upgrade back to `v19`.
2. Storefront/admin bootstrap (`bootstrap-admin --create-publishable-key`) + `ferqora doctor --json`
   verifying `overall == PASS` and `queue.email_deliveries == PASS`.
3. Guided merchant onboarding progression to `6/6` (`completed_steps == 6`, `is_complete == true`).
4. Live SMTP config (`none_local_test`) -> Storefront cart -> checkout -> confirm (`manual_v1`)
   -> `ferqora-worker` outbox fan-out & delivery to local mock SMTP -> PG16 terminal PII wipe
   (`octet_length(recipient_email_ciphertext) == 0`).
5. Encrypted backup envelope & DR readiness (`tests/contract/test_backup_encryption_and_dr_readiness.py`).
6. Reproducible v1 KPI latency & 25-way stock contention benchmark (`scripts/benchmark_v1_kpi.py`).
"""
import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "e2e"))
from readiness_fixture import synthetic_supported_countries_sql  # noqa: E402

DEFAULT_DB_URL = "postgres://ferqora:ferqora_dev_only@127.0.0.1:55439/ferqora_test"
ADMIN_EMAIL = "wave1-drill@ferqora.test"
ADMIN_PASS = "FerqoraDrillPass!2026"
MASTER_KEY = "drill_master_key_32_bytes_minimum_ok"
SESSION_SECRET = "drill_session_secret_32_bytes_min_ok"
STRIPE_WH_SECRET = "whsec_drill_local_32_bytes_min_0000"


def base32_decode(secret: str) -> bytes:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    s = secret.strip().replace(" ", "").rstrip("=").upper()
    bits = 0
    val = 0
    out = bytearray()
    for ch in s:
        idx = alphabet.find(ch)
        if idx == -1:
            raise ValueError(f"Invalid base32 char: {ch}")
        val = (val << 5) | idx
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((val >> bits) & 0xFF)
    return bytes(out)


def compute_totp(secret: str) -> str:
    counter = int(time.time() // 30)
    key = base32_decode(secret)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def pg_exec_sql(db_url: str, sql: str) -> str:
    parsed = urllib.parse.urlparse(db_url)
    psql_bin = None
    for cand in ["/opt/homebrew/bin/psql", "/usr/local/bin/psql", "/usr/bin/psql"]:
        if os.path.isfile(cand):
            psql_bin = cand
            break
    dbname = parsed.path.lstrip("/")
    if psql_bin:
        env = os.environ.copy()
        if parsed.password:
            env["PGPASSWORD"] = parsed.password
        res = subprocess.run(
            [
                psql_bin,
                "-h",
                parsed.hostname or "127.0.0.1",
                "-p",
                str(parsed.port or 5432),
                "-U",
                parsed.username or "ferqora",
                "-d",
                dbname,
                "-v",
                "ON_ERROR_STOP=1",
                "-tA",
            ],
            input=sql,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        return res.stdout.strip()

    res = subprocess.run(
        [
            "docker",
            "exec",
            "-i",
            "ferqora-wave1-pg16",
            "psql",
            "-U",
            parsed.username or "ferqora",
            "-d",
            dbname,
            "-v",
            "ON_ERROR_STOP=1",
            "-tA",
        ],
        input=sql,
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def pg_exec_file(db_url: str, sql_path: Path) -> str:
    return pg_exec_sql(db_url, sql_path.read_text(encoding="utf-8"))


def http_call(
    port: int,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict]:
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    hdrs = dict(headers or {})
    raw_body = None
    if body is not None:
        raw_body = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    c.request(method, path, body=raw_body, headers=hdrs)
    resp = c.getresponse()
    raw = resp.read()
    resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
    status = resp.status
    c.close()
    parsed = json.loads(raw.decode("utf-8")) if raw else {}
    return status, resp_hdrs, parsed


class MockSmtpServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address):
        self.messages: list[dict[str, object]] = []
        self.lock = threading.Lock()
        super().__init__(server_address, MockSmtpHandler)


class MockSmtpHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        self.wfile.write(b"220 mock.ferqora.local ESMTP ready\r\n")
        self.wfile.flush()
        mail_from = ""
        rcpt_to: list[str] = []
        in_data = False
        data_lines: list[str] = []
        while True:
            raw_line = self.rfile.readline(65536)
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            if in_data:
                if line == ".":
                    in_data = False
                    raw_msg = "\r\n".join(data_lines)
                    with self.server.lock:
                        self.server.messages.append(
                            {"mail_from": mail_from, "rcpt_to": list(rcpt_to), "data": raw_msg}
                        )
                    self.wfile.write(b"250 2.0.0 Ok: queued as drill-msg\r\n")
                    self.wfile.flush()
                else:
                    data_lines.append(line[1:] if line.startswith("..") else line)
                continue

            upper = line.upper()
            if upper.startswith("EHLO"):
                self.wfile.write(b"250-mock.ferqora.local\r\n250 AUTH PLAIN\r\n")
            elif upper.startswith("HELO"):
                self.wfile.write(b"250 mock.ferqora.local\r\n")
            elif upper.startswith("AUTH PLAIN"):
                if " " in line.strip()[10:]:
                    self.wfile.write(b"235 2.7.0 Authentication successful\r\n")
                else:
                    self.wfile.write(b"334 \r\n")
                    self.wfile.flush()
                    _ = self.rfile.readline(4096)
                    self.wfile.write(b"235 2.7.0 Authentication successful\r\n")
            elif upper.startswith("MAIL FROM:"):
                mail_from = line[10:].strip()
                self.wfile.write(b"250 2.1.0 Ok\r\n")
            elif upper.startswith("RCPT TO:"):
                rcpt_to.append(line[8:].strip())
                self.wfile.write(b"250 2.1.5 Ok\r\n")
            elif upper == "DATA":
                in_data = True
                data_lines = []
                self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            elif upper == "QUIT":
                self.wfile.write(b"221 2.0.0 Bye\r\n")
                self.wfile.flush()
                break
            else:
                self.wfile.write(b"250 Ok\r\n")
            self.wfile.flush()


def main() -> None:
    parser = argparse.ArgumentParser(description="FERQORA Wave 1 GA Readiness Drill")
    parser.add_argument("--profile", choices=["release", "debug"], default="release")
    parser.add_argument("--kpi-output", default="/tmp/ferqora-v1-kpi.json")
    args = parser.parse_args()

    base_url = os.environ.get("DATABASE_URL", DEFAULT_DB_URL)
    parsed = urllib.parse.urlparse(base_url)
    prefix = f"{parsed.scheme}://{parsed.netloc}"
    admin_url = f"{prefix}/postgres"
    drill_db = f"fq_wave1_drill_{uuid.uuid4().hex[:8]}"
    drill_url = f"{prefix}/{drill_db}"

    build_cmd = [
        "cargo",
        "build",
        "--locked",
        "--bin",
        "ferqora",
        "--bin",
        "ferqora-api",
        "--bin",
        "ferqora-worker",
    ]
    if args.profile == "release":
        build_cmd.insert(2, "--release")
    print(f"[1/6] Building ferqora, ferqora-api & ferqora-worker ({args.profile})...")
    subprocess.run(build_cmd, cwd=ROOT, check=True)
    target_dir = ROOT / "target" / ("release" if args.profile == "release" else "debug")
    cli_bin = target_dir / "ferqora"
    api_bin = target_dir / "ferqora-api"
    worker_bin = target_dir / "ferqora-worker"

    pg_exec_sql(admin_url, f"CREATE DATABASE {drill_db};")
    api_proc = None
    worker_proc = None
    smtp_srv = None
    try:
        port = free_port()
        smtp_srv = MockSmtpServer(("127.0.0.1", 0))
        smtp_port = smtp_srv.server_address[1]
        threading.Thread(target=smtp_srv.serve_forever, daemon=True).start()

        env = os.environ.copy()
        env.update(
            {
                "FERQORA_ENV": "test",
                "DATABASE_URL": drill_url,
                "FERQORA_BIND_ADDR": f"127.0.0.1:{port}",
                "FERQORA_MASTER_KEY": MASTER_KEY,
                "FERQORA_SESSION_SECRET": SESSION_SECRET,
                "FERQORA_STRIPE_WEBHOOK_SECRET": STRIPE_WH_SECRET,
                "FERQORA_RUN_MIGRATIONS_ON_STARTUP": "false",
                "FERQORA_DB_MAX_CONNECTIONS": "24",
                "FERQORA_WORKER_POLL_INTERVAL_MS": "200",
                "FERQORA_CORS_ALLOWED_ORIGINS": f"http://127.0.0.1:{port}",
                "FERQORA_BOOTSTRAP_ADMIN_PASSWORD": ADMIN_PASS,
            }
        )

        # 1. Migration roundtrip v28 -> v27 (.down.sql) -> v28
        print("[2/6] Verifying clean PG16 schema v1..v28 -> 0028.down -> v28 roundtrip...")
        mig1 = json.loads(subprocess.check_output([str(cli_bin), "migrate", "--json"], env=env, text=True))
        assert mig1["current_schema_version"] == 28, mig1
        pg_exec_file(drill_url, ROOT / "db/migrations/0028_wave3_enterprise_sso_scim_einvoicing_siem.down.sql")
        ver_after_down = int(pg_exec_sql(drill_url, "SELECT COALESCE(MAX(version), 0) FROM schema_version;"))
        assert ver_after_down == 27, f"Expected v27 after 0028 down, got {ver_after_down}"
        mig2 = json.loads(subprocess.check_output([str(cli_bin), "migrate", "--json"], env=env, text=True))
        assert mig2["current_schema_version"] == 28, mig2

        # 2. Bootstrap + ferqora doctor
        print("[3/6] Running bootstrap-admin & ferqora doctor v19 diagnostics...")
        boot = json.loads(
            subprocess.check_output(
                [
                    str(cli_bin),
                    "bootstrap-admin",
                    "--store-slug",
                    "wave1-drill",
                    "--store-name",
                    "Wave 1 Drill Store",
                    "--email",
                    ADMIN_EMAIL,
                    "--full-name",
                    "Drill Owner",
                    "--currency",
                    "USD",
                    "--create-publishable-key",
                ],
                env=env,
                text=True,
            )
        )
        store_id = boot["store_id"]
        pub_key = boot["storefront_publishable_key"]
        totp_secret = boot["totp_secret_base32"]

        doc = json.loads(subprocess.check_output([str(cli_bin), "doctor", "--json"], env=env, text=True))
        assert doc["overall"] == "PASS", f"Expected doctor overall PASS, got {doc}"
        email_chk = next((c for c in doc["checks"] if c["id"] == "queue.email_deliveries"), None)
        assert email_chk is not None and email_chk["status"] == "PASS", f"Missing queue.email_deliveries PASS: {doc}"

        # Seed disposable US market readiness
        pg_exec_sql(
            drill_url,
            synthetic_supported_countries_sql(["US"], "synthetic_wave1_drill_only")
            + " INSERT INTO tax_jurisdiction_configs (store_id, country_code, region_code, status, tax_regime, owner_authorization_ref, specialist_clearance_ref, notes) "
            "SELECT id, 'US', '', 'active', 'sales_tax', 'synthetic_drill_only', 'synthetic_drill_only', 'synthetic_wave1_drill_only' FROM stores ON CONFLICT (store_id, country_code, region_code) DO NOTHING;",
        )

        # 3. Start API + Worker (redirect stdio to DEVNULL, NEVER unread PIPE)
        print("[4/6] Starting ferqora-api & ferqora-worker and executing onboarding 6/6 + SMTP order email...")
        api_proc = subprocess.Popen(
            [str(api_bin)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        worker_proc = subprocess.Popen(
            [str(worker_bin)], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        for _ in range(60):
            try:
                if http_call(port, "GET", "/readyz")[0] == 200:
                    break
            except Exception:
                pass
            time.sleep(0.2)
        else:
            raise RuntimeError("ferqora-api failed /readyz readiness check")

        st, _, login = http_call(
            port, "POST", "/api/v1/admin/auth/login", {"email": ADMIN_EMAIL, "password": ADMIN_PASS}
        )
        assert st == 200, login
        st, _, mfa = http_call(
            port,
            "POST",
            "/api/v1/admin/auth/mfa/verify",
            {"totp_code": compute_totp(totp_secret)},
            {"Authorization": f"Bearer {login['mfa_challenge_token']}"},
        )
        assert st == 200, mfa
        admin_hdrs = {
            "Authorization": f"Bearer {mfa['access_token']}",
            "X-Step-Up-Verified": "true",
        }
        sf_hdrs = {"X-Ferqora-Publishable-Key": pub_key}

        st, _, _ = http_call(
            port,
            "PUT",
            "/api/v1/admin/markets/policy",
            {"default_policy": "allow_listed_only", "allowed_countries": ["US"]},
            admin_hdrs,
        )
        assert st == 200

        st, _, sz = http_call(
            port,
            "POST",
            "/api/v1/admin/shipping/zones",
            {"name": "US", "country_codes": ["US"], "region_codes": []},
            {**admin_hdrs, "Idempotency-Key": "drill-sz-1"},
        )
        assert st in (200, 201)
        st, _, sm = http_call(
            port,
            "POST",
            "/api/v1/admin/shipping/methods",
            {"zone_id": sz["id"], "code": "us-drill", "name": "US Drill"},
            {**admin_hdrs, "Idempotency-Key": "drill-sm-1"},
        )
        assert st in (200, 201)
        st, _, _ = http_call(
            port,
            "POST",
            "/api/v1/admin/shipping/rates",
            {"method_id": sm["id"], "currency": "USD", "rate_type": "flat", "amount_minor": 500},
            {**admin_hdrs, "Idempotency-Key": "drill-sr-1"},
        )
        assert st in (200, 201)
        st, _, tz = http_call(
            port,
            "POST",
            "/api/v1/admin/tax/zones",
            {"code": "us-ca-drill", "name": "CA Drill", "country_code": "US", "region_code": "CA"},
            {**admin_hdrs, "Idempotency-Key": "drill-tz-1"},
        )
        assert st in (200, 201)
        st, _, _ = http_call(
            port,
            "POST",
            "/api/v1/admin/tax/rules",
            {
                "tax_zone_id": tz["id"],
                "code": "ca-8",
                "name": "CA 8%",
                "tax_class": "standard",
                "rate_bps": 800,
                "priority": 10,
                "active": True,
            },
            {**admin_hdrs, "Idempotency-Key": "drill-tr-1"},
        )
        assert st in (200, 201)

        # Configure encrypted SMTP pointing to local mock SMTP
        st, _, email_cfg = http_call(
            port,
            "PUT",
            "/api/v1/admin/settings/notifications/email",
            {
                "provider_kind": "smtp",
                "enabled": True,
                "from_name": "FERQORA Drill",
                "from_email": "orders@drill.example",
                "smtp_host": "127.0.0.1",
                "smtp_port": smtp_port,
                "smtp_tls_mode": "none_local_test",
                "smtp_username": "drill-mailer",
                "credential": "drill_smtp_secret_2026",
            },
            admin_hdrs,
        )
        assert st == 200 and email_cfg["enabled"] is True, email_cfg

        # Create product + inventory + ack manual_payments -> 6/6 onboarding
        st, _, prod = http_call(
            port,
            "POST",
            "/api/v1/admin/products",
            {
                "handle": "drill-tee",
                "title": "Drill Cotton Tee",
                "status": "active",
                "tax_class": "standard",
                "variants": [
                    {
                        "sku": "DRILL-TEE-1",
                        "title": "M",
                        "price": {"amount_minor": 2900, "currency": "USD"},
                        "track_inventory": True,
                        "requires_shipping": True,
                        "allow_backorder": False,
                    }
                ],
            },
            {**admin_hdrs, "Idempotency-Key": "drill-prod-1"},
        )
        assert st == 201, prod
        vid = prod["variants"][0]["id"]
        st, _, _ = http_call(
            port,
            "POST",
            "/api/v1/admin/inventory/adjustments",
            {"variant_id": vid, "quantity_delta": 10, "reason": "drill seed"},
            {**admin_hdrs, "Idempotency-Key": "drill-inv-1"},
        )
        assert st == 200

        st, _, ob = http_call(
            port,
            "PUT",
            "/api/v1/admin/onboarding",
            {"acknowledge_step": "payments_configured"},
            admin_hdrs,
        )
        assert st == 200, ob
        assert ob["completed_steps"] == 6 and ob["is_complete"] is True, ob

        # Storefront order placement -> Worker dispatches transactional order_confirmed email
        st, chdrs, cart = http_call(
            port, "POST", "/api/v1/storefront/carts", {"currency": "USD", "locale": "en-US"}, sf_hdrs
        )
        assert st in (200, 201), cart
        cart_hdrs = {**sf_hdrs, "X-Ferqora-Cart-Token": chdrs.get("x-ferqora-cart-token") or cart["cart_token"]}
        st, _, _ = http_call(
            port,
            "POST",
            f"/api/v1/storefront/carts/{cart['id']}/lines",
            {"variant_id": vid, "quantity": 1, "expected_version": 1},
            cart_hdrs,
        )
        assert st in (200, 201)
        addr = {
            "recipient_name": "Drill Buyer",
            "line1": "100 Main St",
            "city": "San Francisco",
            "region_code": "CA",
            "postal_code": "94105",
            "country_code": "US",
        }
        st, _, q = http_call(
            port,
            "POST",
            "/api/v1/storefront/checkouts",
            {"cart_id": cart["id"], "customer_email": "buyer-drill@example.test", "shipping_address": addr},
            cart_hdrs,
        )
        assert st in (200, 201), q
        st, _, conf = http_call(
            port,
            "POST",
            f"/api/v1/storefront/checkouts/{q['id']}/confirm",
            {"quote_fingerprint": q["quote_fingerprint"], "payment_provider": "manual_v1"},
            {**cart_hdrs, "Idempotency-Key": "drill-confirm-01"},
        )
        assert st in (200, 201, 202), conf

        # Wait up to 15s for worker outbox fan-out + mock SMTP dispatch + PII ciphertext wipe
        for _ in range(75):
            with smtp_srv.lock:
                captured = list(smtp_srv.messages)
            row = pg_exec_sql(
                drill_url,
                f"SELECT status || '|' || template_key || '|' || octet_length(recipient_email_ciphertext) "
                f"FROM email_deliveries WHERE store_id = '{store_id}' ORDER BY created_at DESC LIMIT 1;",
            )
            if captured and row == "sent|order_confirmed|0":
                assert any("buyer-drill@example.test" in str(m["rcpt_to"]) for m in captured), captured
                break
            time.sleep(0.2)
        else:
            raise AssertionError(
                f"Timed out waiting for worker email delivery + PII wipe (smtp={len(smtp_srv.messages)}, row={row})"
            )
    finally:
        for p in (worker_proc, api_proc):
            if p is not None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
        if smtp_srv is not None:
            smtp_srv.shutdown()
            smtp_srv.server_close()
        pg_exec_sql(
            admin_url,
            f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{drill_db}' AND pid <> pg_backend_pid();",
        )
        pg_exec_sql(admin_url, f"DROP DATABASE IF EXISTS {drill_db};")

    print("[5/6] Verifying AEAD encrypted backup envelope & DR readiness...")
    subprocess.run(
        [sys.executable, str(ROOT / "tests/contract/test_backup_encryption_and_dr_readiness.py")],
        cwd=ROOT,
        check=True,
    )

    print("[6/6] Running release v1 KPI latency & stock contention benchmark...")
    subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts/benchmark_v1_kpi.py"),
            "--profile",
            args.profile,
            "--output-json",
            args.kpi_output,
        ],
        cwd=ROOT,
        check=True,
    )

    print("WAVE1_GA_READINESS_DRILL_PASSED")


if __name__ == "__main__":
    main()
