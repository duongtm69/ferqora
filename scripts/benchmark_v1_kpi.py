#!/usr/bin/env python3
"""
FERQORA Wave 1 Reproducible v1 KPI Latency & Contention Benchmark.

Verifies against live PostgreSQL 16 + compiled `ferqora-api`:
1. Storefront read latency (list + PDP): p95 <= 150 ms (100 requests after warmup)
2. Storefront checkout confirm latency: p95 <= 350 ms (30 confirmed orders)
3. Concurrent last-stock contention (25 concurrent checkouts competing for 5 units):
   exact 5 confirmed, 20 cleanly rejected (0 HTTP 5xx), 0 oversell in PostgreSQL.
"""
import argparse
import concurrent.futures
import hashlib
import hmac
import http.client
import json
import math
import os
import socket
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
ADMIN_EMAIL = "bench-owner@ferqora.test"
ADMIN_PASS = "FerqoraBenchPass!2026"
MASTER_KEY = "bench_master_key_32_bytes_minimum_ok"
SESSION_SECRET = "bench_session_secret_32_bytes_min_ok"
STRIPE_WH_SECRET = "whsec_bench_local_32_bytes_min_0000"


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


def percentile_ms(samples: list[float], pct: float) -> float:
    ordered = sorted(samples)
    idx = min(len(ordered) - 1, max(0, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 2)


def pg_exec_sql(db_url: str, sql: str) -> str:
    parsed = urllib.parse.urlparse(db_url)
    # Derive container or local psql cleanly: try psql directly first, then docker exec ferqora-wave1-pg16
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
                "-tAc",
                sql,
            ],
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
            "ferqora-wave1-pg16",
            "psql",
            "-U",
            parsed.username or "ferqora",
            "-d",
            dbname,
            "-tAc",
            sql,
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


def http_call(
    port: int,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
    conn: http.client.HTTPConnection | None = None,
) -> tuple[int, dict[str, str], dict]:
    own_conn = conn is None
    c = conn or http.client.HTTPConnection("127.0.0.1", port, timeout=30)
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
    if own_conn:
        c.close()
    parsed = json.loads(raw.decode("utf-8")) if raw else {}
    return status, resp_hdrs, parsed


def main():
    parser = argparse.ArgumentParser(description="FERQORA Wave 1 v1 KPI & Contention Benchmark")
    parser.add_argument("--profile", choices=["release", "debug"], default="release")
    parser.add_argument("--output-json", default="")
    args = parser.parse_args()

    base_url = os.environ.get("DATABASE_URL", DEFAULT_DB_URL)
    parsed = urllib.parse.urlparse(base_url)
    prefix = f"{parsed.scheme}://{parsed.netloc}"
    admin_url = f"{prefix}/postgres"
    bench_db = f"fq_bench_v1_{uuid.uuid4().hex[:8]}"
    bench_url = f"{prefix}/{bench_db}"

    build_cmd = ["cargo", "build", "--locked", "--bin", "ferqora", "--bin", "ferqora-api"]
    if args.profile == "release":
        build_cmd.insert(2, "--release")
    print(f"Building ferqora & ferqora-api ({args.profile})...")
    subprocess.run(build_cmd, cwd=ROOT, check=True)
    target_dir = ROOT / "target" / ("release" if args.profile == "release" else "debug")
    cli_bin = target_dir / "ferqora"
    api_bin = target_dir / "ferqora-api"

    pg_exec_sql(admin_url, f"CREATE DATABASE {bench_db};")
    api_proc = None
    try:
        port = free_port()
        env = os.environ.copy()
        env.update(
            {
                "FERQORA_ENV": "test",
                "DATABASE_URL": bench_url,
                "FERQORA_BIND_ADDR": f"127.0.0.1:{port}",
                "FERQORA_MASTER_KEY": MASTER_KEY,
                "FERQORA_SESSION_SECRET": SESSION_SECRET,
                "FERQORA_STRIPE_WEBHOOK_SECRET": STRIPE_WH_SECRET,
                "FERQORA_RUN_MIGRATIONS_ON_STARTUP": "false",
                "FERQORA_DB_MAX_CONNECTIONS": "32",
                "FERQORA_CORS_ALLOWED_ORIGINS": f"http://127.0.0.1:{port}",
                "FERQORA_BOOTSTRAP_ADMIN_PASSWORD": ADMIN_PASS,
            }
        )

        mig = json.loads(subprocess.check_output([str(cli_bin), "migrate", "--json"], env=env, text=True))
        assert mig["current_schema_version"] == 28, f"Expected schema v28, got {mig}"

        boot = json.loads(
            subprocess.check_output(
                [
                    str(cli_bin),
                    "bootstrap-admin",
                    "--store-slug",
                    "bench-store",
                    "--store-name",
                    "Benchmark Store",
                    "--email",
                    ADMIN_EMAIL,
                    "--full-name",
                    "Benchmark Owner",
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

        api_proc = subprocess.Popen(
            [str(api_bin)],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(60):
            try:
                st, _, _ = http_call(port, "GET", "/readyz")
                if st == 200:
                    break
            except Exception:
                pass
            time.sleep(0.25)
        else:
            raise RuntimeError("ferqora-api failed /readyz readiness check")

        # Admin MFA auth
        st, _, login = http_call(
            port,
            "POST",
            "/api/v1/admin/auth/login",
            {"email": ADMIN_EMAIL, "password": ADMIN_PASS},
        )
        assert st == 200, f"Admin login failed: {st} {login}"
        st, _, mfa = http_call(
            port,
            "POST",
            "/api/v1/admin/auth/mfa/verify",
            {"totp_code": compute_totp(totp_secret)},
            headers={"Authorization": f"Bearer {login['mfa_challenge_token']}"},
        )
        assert st == 200, f"MFA verify failed: {st} {mfa}"
        admin_hdrs = {
            "Authorization": f"Bearer {mfa['access_token']}",
            "X-Step-Up-Verified": "true",
        }
        sf_hdrs = {"X-Ferqora-Publishable-Key": pub_key}

        # Activate US market readiness + merchant market policy + tax jurisdiction in disposable DB
        pg_exec_sql(
            bench_url,
            synthetic_supported_countries_sql(["US"], "synthetic_bench_fixture_only")
            + " INSERT INTO tax_jurisdiction_configs (store_id, country_code, region_code, status, tax_regime, owner_authorization_ref, specialist_clearance_ref, notes) "
            "SELECT id, 'US', '', 'active', 'sales_tax', 'synthetic_bench_only', 'synthetic_bench_only', 'synthetic_bench_fixture_only' FROM stores ON CONFLICT (store_id, country_code, region_code) DO NOTHING;",
        )

        # Activate store profile & seed shipping + tax + 12 catalog products + contention SKU
        st, _, _ = http_call(port, "PATCH", "/api/v1/admin/store", {"status": "active"}, admin_hdrs)
        assert st == 200
        st, _, mp = http_call(
            port,
            "PUT",
            "/api/v1/admin/markets/policy",
            {"default_policy": "allow_listed_only", "allowed_countries": ["US"]},
            admin_hdrs,
        )
        assert st == 200, f"market policy failed: {st} {mp}"

        st, _, sz = http_call(
            port,
            "POST",
            "/api/v1/admin/shipping/zones",
            {"name": "US", "country_codes": ["US"], "region_codes": []},
            {**admin_hdrs, "Idempotency-Key": "bench-sz-1"},
        )
        assert st in (200, 201)
        st, _, sm = http_call(
            port,
            "POST",
            "/api/v1/admin/shipping/methods",
            {"zone_id": sz["id"], "code": "us-bench", "name": "US Bench"},
            {**admin_hdrs, "Idempotency-Key": "bench-sm-1"},
        )
        assert st in (200, 201)
        st, _, _ = http_call(
            port,
            "POST",
            "/api/v1/admin/shipping/rates",
            {"method_id": sm["id"], "currency": "USD", "rate_type": "flat", "amount_minor": 500},
            {**admin_hdrs, "Idempotency-Key": "bench-sr-1"},
        )
        assert st in (200, 201)

        st, _, tz = http_call(
            port,
            "POST",
            "/api/v1/admin/tax/zones",
            {"code": "us-ca-bench", "name": "CA Bench", "country_code": "US", "region_code": "CA"},
            {**admin_hdrs, "Idempotency-Key": "bench-tz-1"},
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
            {**admin_hdrs, "Idempotency-Key": "bench-tr-1"},
        )
        assert st in (200, 201)

        catalog_variants = []
        for idx in range(1, 13):
            handle = f"bench-prod-{idx:02d}"
            st, _, prod = http_call(
                port,
                "POST",
                "/api/v1/admin/products",
                {
                    "handle": handle,
                    "title": f"Benchmark Product {idx:02d}",
                    "status": "active",
                    "tax_class": "standard",
                    "variants": [
                        {
                            "sku": f"BENCH-{idx:02d}",
                            "title": "Default",
                            "price": {"amount_minor": 2000 + idx * 100, "currency": "USD"},
                            "track_inventory": True,
                            "requires_shipping": True,
                            "allow_backorder": False,
                        }
                    ],
                },
                {**admin_hdrs, "Idempotency-Key": f"bench-prod-{idx:02d}"},
            )
            assert st == 201, f"create prod {idx}: {st} {prod}"
            vid = prod["variants"][0]["id"]
            catalog_variants.append(vid)
            st, _, _ = http_call(
                port,
                "POST",
                "/api/v1/admin/inventory/adjustments",
                {"variant_id": vid, "quantity_delta": 1000, "reason": "bench seed"},
                {**admin_hdrs, "Idempotency-Key": f"bench-inv-{idx:02d}"},
            )
            assert st == 200

        # Limited-stock SKU for contention drill (exactly 5 units)
        st, _, lim_prod = http_call(
            port,
            "POST",
            "/api/v1/admin/products",
            {
                "handle": "bench-limited-edition",
                "title": "Limited Drop Jacket",
                "status": "active",
                "tax_class": "standard",
                "variants": [
                    {
                        "sku": "BENCH-LIM-5",
                        "title": "One Size",
                        "price": {"amount_minor": 5000, "currency": "USD"},
                        "track_inventory": True,
                        "requires_shipping": True,
                        "allow_backorder": False,
                    }
                ],
            },
            {**admin_hdrs, "Idempotency-Key": "bench-prod-lim"},
        )
        assert st == 201
        lim_variant_id = lim_prod["variants"][0]["id"]
        st, _, _ = http_call(
            port,
            "POST",
            "/api/v1/admin/inventory/adjustments",
            {"variant_id": lim_variant_id, "quantity_delta": 5, "reason": "limited contention seed"},
            {**admin_hdrs, "Idempotency-Key": "bench-inv-lim"},
        )
        assert st == 200

        # ---------------------------------------------------------------------
        # 1. Benchmark Storefront Read Latency (p95 <= 150 ms)
        # ---------------------------------------------------------------------
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        for _ in range(10):
            st, _, _ = http_call(port, "GET", "/api/v1/storefront/products?limit=12", headers=sf_hdrs, conn=conn)
            assert st == 200

        read_samples: list[float] = []
        for i in range(100):
            path = (
                "/api/v1/storefront/products?limit=12"
                if i % 2 == 0
                else "/api/v1/storefront/products/bench-prod-01"
            )
            t0 = time.perf_counter()
            st, _, _ = http_call(port, "GET", path, headers=sf_hdrs, conn=conn)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert st == 200, f"Read failed on {path}: {st}"
            read_samples.append(elapsed_ms)
        conn.close()

        read_p50 = percentile_ms(read_samples, 50)
        read_p95 = percentile_ms(read_samples, 95)
        read_max = round(max(read_samples), 2)
        print(f"PHASE 1 Storefront Reads: n={len(read_samples)} p50={read_p50}ms p95={read_p95}ms max={read_max}ms")

        # ---------------------------------------------------------------------
        # 2. Benchmark Checkout Confirm Latency (p95 <= 350 ms)
        # ---------------------------------------------------------------------
        addr = {
            "recipient_name": "Benchmark Buyer",
            "line1": "100 Main St",
            "city": "San Francisco",
            "region_code": "CA",
            "postal_code": "94105",
            "country_code": "US",
        }

        def prepare_quoted_checkout(variant_id: str, email: str):
            st, chdrs, cart = http_call(
                port, "POST", "/api/v1/storefront/carts", {"currency": "USD", "locale": "en-US"}, sf_hdrs
            )
            assert st in (200, 201), f"cart create failed: {st} {cart}"
            cid = cart["id"]
            ctok = chdrs.get("x-ferqora-cart-token") or cart["cart_token"]
            cart_hdrs = {**sf_hdrs, "X-Ferqora-Cart-Token": ctok}
            st, _, _ = http_call(
                port,
                "POST",
                f"/api/v1/storefront/carts/{cid}/lines",
                {"variant_id": variant_id, "quantity": 1, "expected_version": 1},
                cart_hdrs,
            )
            assert st in (200, 201), f"add line failed: {st}"
            st, _, q = http_call(
                port,
                "POST",
                "/api/v1/storefront/checkouts",
                {"cart_id": cid, "customer_email": email, "shipping_address": addr},
                cart_hdrs,
            )
            assert st in (200, 201), f"quote failed: {st} {q}"
            return q["id"], q["quote_fingerprint"], cart_hdrs

        checkout_samples: list[float] = []
        for idx in range(33):
            qid, fp, cart_hdrs = prepare_quoted_checkout(catalog_variants[0], f"buyer-{idx}@example.test")
            t0 = time.perf_counter()
            st, _, res = http_call(
                port,
                "POST",
                f"/api/v1/storefront/checkouts/{qid}/confirm",
                {"quote_fingerprint": fp, "payment_provider": "manual_v1"},
                {**cart_hdrs, "Idempotency-Key": f"bench-conf-{idx:03d}"},
            )
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert st in (200, 201, 202), f"Checkout confirm failed: {st} {res}"
            if idx >= 3:
                checkout_samples.append(elapsed_ms)

        checkout_p50 = percentile_ms(checkout_samples, 50)
        checkout_p95 = percentile_ms(checkout_samples, 95)
        checkout_max = round(max(checkout_samples), 2)
        print(f"PHASE 2 Checkout Confirm: n={len(checkout_samples)} p50={checkout_p50}ms p95={checkout_p95}ms max={checkout_max}ms")

        # ---------------------------------------------------------------------
        # 3. 25-Way Concurrent Stock Contention Drill (5 units, 0 oversells)
        # ---------------------------------------------------------------------
        contenders = [
            prepare_quoted_checkout(lim_variant_id, f"racer-{i}@example.test") for i in range(25)
        ]
        barrier = threading.Barrier(25)

        def race_confirm(idx: int, item: tuple[str, str, dict[str, str]]) -> tuple[int, dict]:
            qid, fp, cart_hdrs = item
            barrier.wait(timeout=15)
            st, _, body = http_call(
                port,
                "POST",
                f"/api/v1/storefront/checkouts/{qid}/confirm",
                {"quote_fingerprint": fp, "payment_provider": "manual_v1"},
                {**cart_hdrs, "Idempotency-Key": f"bench-race-{idx:03d}"},
            )
            return st, body

        with concurrent.futures.ThreadPoolExecutor(max_workers=25) as ex:
            results = list(ex.map(lambda p: race_confirm(p[0], p[1]), enumerate(contenders)))

        confirmed_cnt = sum(1 for st, _ in results if st in (200, 201, 202))
        rejected_cnt = sum(1 for st, _ in results if st in (400, 409, 422))
        server_errors = [(st, b) for st, b in results if st >= 500 or st not in (200, 201, 202, 400, 409, 422)]

        assert not server_errors, f"Unexpected HTTP errors during contention race: {server_errors}"

        inv_state = pg_exec_sql(
            bench_url,
            f"SELECT on_hand || '|' || reserved || '|' || allocated || '|' || (on_hand - reserved - allocated) "
            f"FROM inventory_balances WHERE store_id = '{store_id}' AND variant_id = '{lim_variant_id}';",
        )
        on_hand, reserved, allocated, available = [int(x) for x in inv_state.split("|")]
        oversell_count = max(0, (reserved + allocated) - on_hand)

        report = {
            "profile": args.profile,
            "schema_version": 28,
            "storefront_read_requests": len(read_samples),
            "storefront_read_p50_ms": read_p50,
            "storefront_read_p95_ms": read_p95,
            "storefront_read_max_ms": read_max,
            "storefront_read_slo_ms": 150.0,
            "checkout_confirm_requests": len(checkout_samples),
            "checkout_confirm_p50_ms": checkout_p50,
            "checkout_confirm_p95_ms": checkout_p95,
            "checkout_confirm_max_ms": checkout_max,
            "checkout_confirm_slo_ms": 350.0,
            "contention_racers": 25,
            "contention_stock_units": 5,
            "contention_confirmed": confirmed_cnt,
            "contention_rejected": rejected_cnt,
            "contention_server_errors": len(server_errors),
            "oversell_count": oversell_count,
        }
        print(json.dumps(report, indent=2))
        if args.output_json:
            Path(args.output_json).write_text(json.dumps(report, indent=2), encoding="utf-8")

        assert read_p95 <= 150.0, f"Storefront read p95 {read_p95}ms exceeded 150ms SLO!"
        assert checkout_p95 <= 350.0, f"Checkout confirm p95 {checkout_p95}ms exceeded 350ms SLO!"
        assert confirmed_cnt == 5, f"Expected exact 5 confirmations for 5 stock, got {confirmed_cnt}"
        assert rejected_cnt == 20, f"Expected exact 20 clean rejections, got {rejected_cnt}"
        assert available == 0, f"Expected 0 remaining available units, got {available}"
        assert reserved + allocated == 5, f"Expected exact 5 committed units, got reserved={reserved} allocated={allocated}"
        assert oversell_count == 0

        print(
            f"BENCHMARK_V1_KPI_PASSED: profile={args.profile} "
            f"read_p95={read_p95}ms(<=150) checkout_p95={checkout_p95}ms(<=350) "
            f"contention={confirmed_cnt}/5_confirmed {rejected_cnt}/20_rejected oversells=0"
        )
    finally:
        if api_proc is not None:
            api_proc.terminate()
            try:
                api_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                api_proc.kill()
        pg_exec_sql(admin_url, f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{bench_db}' AND pid <> pg_backend_pid();")
        pg_exec_sql(admin_url, f"DROP DATABASE IF EXISTS {bench_db};")


if __name__ == "__main__":
    main()
