#!/usr/bin/env python3
"""
FERQORA Schema Migration & CI Consistency Validator (`tests/contract/validate_migrations.py`).

Prevents silent drift across:
1. SQL migration files under `db/migrations/NNNN_*.{up,down}.sql` (contiguous 1..=N, exact pairing).
2. `LATEST_SCHEMA_VERSION` and embedded `MIGRATION_NNNN_UP_SQL` registrations in
   `crates/ferqora-foundation/src/lib.rs`.
3. Migration 0011 Stripe merchant configuration schema structure (`store_stripe_configs`,
   `payment_intents` & `payment_refunds` reconciliation columns).
4. `.github/workflows/ci.yml` migration version range (`v1..vN`), schema `N` assertion,
   and accurate E2E suite coverage & job naming (P5-01 through P5-04).
"""
import hashlib
import re
import subprocess
from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[2]
MIG_DIR = ROOT / "db" / "migrations"
FOUNDATION_RS = ROOT / "crates" / "ferqora-foundation" / "src" / "lib.rs"
CI_YML = ROOT / ".github" / "workflows" / "ci.yml"

MIG_RE = re.compile(r"^(\d{4})_[a-z0-9_]+\.(up|down)\.sql$")


def main():
    up_versions = {}
    down_versions = {}

    for path in sorted(MIG_DIR.iterdir()):
        if not path.is_file():
            continue
        m = MIG_RE.match(path.name)
        assert m, f"Unexpected filename in db/migrations/: {path.name}"
        ver = int(m.group(1))
        direction = m.group(2)
        if direction == "up":
            assert ver not in up_versions, f"Duplicate up migration for version {ver}"
            up_versions[ver] = path
        else:
            assert ver not in down_versions, f"Duplicate down migration for version {ver}"
            down_versions[ver] = path

    assert up_versions, "No migration files found in db/migrations/"
    latest_ver = max(up_versions.keys())
    expected_range = set(range(1, latest_ver + 1))
    assert set(up_versions.keys()) == expected_range, (
        f"Non-contiguous up migrations: got {sorted(up_versions.keys())}, expected 1..={latest_ver}"
    )
    assert set(down_versions.keys()) == expected_range, (
        f"Mismatched down migrations: got {sorted(down_versions.keys())}, expected 1..={latest_ver}"
    )

    # 1. Verify foundation crate LATEST_SCHEMA_VERSION & embedded SQL registration
    foundation_text = FOUNDATION_RS.read_text(encoding="utf-8")
    m_latest = re.search(r"pub const LATEST_SCHEMA_VERSION:\s*i64\s*=\s*(\d+);", foundation_text)
    assert m_latest, "LATEST_SCHEMA_VERSION constant not found in crates/ferqora-foundation/src/lib.rs"
    foundation_latest = int(m_latest.group(1))
    assert foundation_latest == latest_ver, (
        f"Schema version drift: db/migrations latest={latest_ver} != LATEST_SCHEMA_VERSION={foundation_latest}"
    )
    for ver in range(1, latest_ver + 1):
        const_name = f"MIGRATION_{ver:04d}_UP_SQL"
        assert const_name in foundation_text, (
            f"Missing embedded migration constant {const_name} in crates/ferqora-foundation/src/lib.rs"
        )

    # 2. Verify migration 0011 creates the required Stripe merchant configuration structure
    assert latest_ver >= 11, f"Expected schema version >= 11, got {latest_ver}"
    mig11_sql = up_versions[11].read_text(encoding="utf-8")
    for required_token in (
        "CREATE TABLE IF NOT EXISTS store_stripe_configs",
        "secret_key_ciphertext",
        "webhook_secret_ciphertext",
        "previous_webhook_secret_ciphertext",
        "ALTER TABLE payment_intents",
        "provider_mode",
        "stripe_request_id",
        "stripe_charge_id",
        "last_reconciled_at",
        "ALTER TABLE payment_refunds",
        "reconciliation_status",
        "provider_error_code",
        "INSERT INTO schema_version",
    ):
        assert required_token in mig11_sql, (
            f"Migration 0011 missing required schema element: {required_token}"
        )

    # 2b. Verify migration 0012 creates global ISO 4217 currency registry columns & seeds currencies
    assert latest_ver >= 12, f"Expected schema version >= 12, got {latest_ver}"
    mig12_sql = up_versions[12].read_text(encoding="utf-8")
    for required_token in (
        "ALTER TABLE currencies",
        "dataset_version",
        "non_decimal_subunit",
        "INSERT INTO currencies",
        "'XCG'",
        "'BHD'",
        "'CLP'",
        "INSERT INTO schema_version",
    ):
        assert required_token in mig12_sql, (
            f"Migration 0012 missing required schema element: {required_token}"
        )

    # 2c. Verify migration 0013 creates global geography & market-access tables with 0 SUPPORTED countries
    assert latest_ver >= 13, f"Expected schema version >= 13, got {latest_ver}"
    mig13_sql = up_versions[13].read_text(encoding="utf-8")
    for required_token in (
        "CREATE TABLE IF NOT EXISTS countries",
        "CREATE TABLE IF NOT EXISTS country_subdivisions",
        "CREATE TABLE IF NOT EXISTS platform_country_readiness",
        "CREATE TABLE IF NOT EXISTS platform_hard_blocks",
        "CREATE TABLE IF NOT EXISTS store_market_access_policies",
        "CREATE TABLE IF NOT EXISTS product_market_restrictions",
        "CREATE TABLE IF NOT EXISTS market_access_decision_audits",
        "pending_review",
        "INSERT INTO schema_version",
    ):
        assert required_token in mig13_sql, (
            f"Migration 0013 missing required schema element: {required_token}"
        )

    # 2d. Verify migration 0014 creates global tax & payment provider governance tables with 0 active production entries
    assert latest_ver >= 14, f"Expected schema version >= 14, got {latest_ver}"
    mig14_sql = up_versions[14].read_text(encoding="utf-8")
    for required_token in (
        "CREATE TABLE IF NOT EXISTS tax_jurisdiction_configs",
        "CREATE TABLE IF NOT EXISTS tax_provider_configs",
        "CREATE TABLE IF NOT EXISTS payment_provider_configs",
        "CREATE TABLE IF NOT EXISTS tax_calculation_audits",
        "tax_jurisdiction_active_requires_clearances",
        "payment_provider_active_requires_authorizations",
        "presentment_currency",
        "settlement_currency",
        "tax_allocation_snapshot_json",
        "INSERT INTO schema_version",
    ):
        assert required_token in mig14_sql, (
            f"Migration 0014 missing required schema element: {required_token}"
        )

    # 2e. Verify migration 0015 creates global privacy & data governance tables with 0 approved data residency regions
    assert latest_ver >= 15, f"Expected schema version >= 15, got {latest_ver}"
    mig15_sql = up_versions[15].read_text(encoding="utf-8")
    for required_token in (
        "CREATE TABLE IF NOT EXISTS privacy_dsar_requests",
        "CREATE TABLE IF NOT EXISTS privacy_export_artifacts",
        "CREATE TABLE IF NOT EXISTS privacy_erasure_tombstones",
        "CREATE TABLE IF NOT EXISTS privacy_retention_policies",
        "CREATE TABLE IF NOT EXISTS privacy_legal_holds",
        "CREATE TABLE IF NOT EXISTS privacy_data_region_policies",
        "CREATE TABLE IF NOT EXISTS privacy_events_audit",
        "privacy_region_approved_requires_clearances",
        "ALTER TABLE customer_consents",
        "INSERT INTO schema_version",
    ):
        assert required_token in mig15_sql, (
            f"Migration 0015 missing required schema element: {required_token}"
        )

    # 2f. Verify migration 0016 creates global merchant experience & localization tables with 0 fake approvals
    assert latest_ver >= 16, f"Expected schema version >= 16, got {latest_ver}"
    mig16_sql = up_versions[16].read_text(encoding="utf-8")
    for required_token in (
        "CREATE TABLE IF NOT EXISTS store_localization_settings",
        "CREATE TABLE IF NOT EXISTS catalog_translations",
        "catalog_translation_machine_cannot_auto_publish",
        "uq_catalog_translations_store_entity_locale_slug",
        "ALTER TABLE product_variants",
        "hs_tariff_code",
        "ALTER TABLE shipping_methods",
        "INSERT INTO schema_version",
    ):
        assert required_token in mig16_sql, (
            f"Migration 0016 missing required schema element: {required_token}"
        )

    # 2g. Verify migration 0017 creates global FX & currency conversion tables with 0 active FX providers & 0 seeded production rates
    assert latest_ver >= 17, f"Expected schema version >= 17, got {latest_ver}"
    mig17_sql = up_versions[17].read_text(encoding="utf-8")
    for required_token in (
        "CREATE TABLE IF NOT EXISTS fx_provider_configs",
        "CREATE TABLE IF NOT EXISTS store_fx_policies",
        "CREATE TABLE IF NOT EXISTS fx_rate_observations",
        "CREATE TABLE IF NOT EXISTS fx_quotes",
        "CREATE TABLE IF NOT EXISTS fx_settlement_records",
        "CREATE TABLE IF NOT EXISTS fx_audit_events",
        "fx_provider_active_requires_authorization",
        "fx_quotes_executable_required_for_acceptance",
        "fx_settlement_amount_requires_provider_evidence",
        "INSERT INTO schema_version",
    ):
        assert required_token in mig17_sql, (
            f"Migration 0017 missing required schema element: {required_token}"
        )

    # 2h. Verify migration 0018 creates EXACTLY 3 governance tables, zero sanctions-feed table,
    #     zero aggregate FOR SHARE anti-pattern, and offline-verified owner approval provenance.
    assert latest_ver >= 18, f"Expected schema version >= 18, got {latest_ver}"
    mig18_sql = up_versions[18].read_text(encoding="utf-8")
    created_tables_18 = re.findall(
        r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-z0-9_]+)",
        mig18_sql,
        flags=re.IGNORECASE,
    )
    assert created_tables_18 == [
        "owner_approval_records",
        "readiness_evidence_records",
        "readiness_evidence_audits",
    ], f"Migration 0018 must create EXACTLY 3 governance tables, got: {created_tables_18}"
    assert "sanctions_feed_metadata" not in mig18_sql and "sanctions_provider_feeds" not in mig18_sql, (
        "Migration 0018 must NOT add a fourth sanctions-feed table"
    )
    assert not re.search(r"SELECT\s+COUNT\s*\([^)]*\)[^;]*FOR\s+SHARE", mig18_sql, flags=re.IGNORECASE | re.DOTALL), (
        "Migration 0018 must NOT use invalid `SELECT COUNT(...) ... FOR SHARE` syntax"
    )
    for required_token in (
        "store_id UUID NULL REFERENCES stores(id)",
        "evidence_scope_isolation_check",
        "'superseded'",
        "approved_on DATE NULL",
        "approved_at TIMESTAMPTZ NULL",
        "pg_advisory_xact_lock",
        "enforce_owner_approval_append_only",
        "validate_owner_approval_insert",
        "OWNER_APPROVAL_CONTRADICTORY_ACTION_SCOPE",
        "PLATFORM_COUNTRY_READINESS_CODE_IMMUTABLE",
        "platform_country_promote_supported",
        "is_owner_approval_authorized_for_country_promotion",
        "enforce_readiness_evidence_lifecycle_and_immutability",
        "enforce_readiness_audit_append_only",
        "enforce_platform_country_supported_promotion",
        "is_platform_country_evidence_currently_valid",
        "platform_country_supported_requires_approval",
        "ferqora_runtime_role",
        "ferqora_owner_projection_role",
        "REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE owner_approval_records FROM ferqora_runtime_role",
        "INSERT INTO schema_version",
    ):
        assert required_token in mig18_sql, (
            f"Migration 0018 missing required schema element: {required_token}"
        )
    assert "BEFORE INSERT OR UPDATE OF readiness_state" not in mig18_sql, (
        "trg_platform_country_enforce_supported must cover ALL columns on UPDATE (cannot omit country_code)"
    )
    # Reject invented midnight UTC timestamps in the owner_approval_records seed block
    seed_block_match = re.search(
        r"INSERT\s+INTO\s+owner_approval_records.*?ON\s+CONFLICT\s*\(id\)\s+DO\s+NOTHING;",
        mig18_sql,
        flags=re.IGNORECASE | re.DOTALL,
    )
    assert seed_block_match, "Migration 0018 missing owner_approval_records factual baseline seed block"
    seed_block = seed_block_match.group(0)
    assert "T00:00:00Z" not in seed_block, (
        "Migration 0018 must NOT invent midnight UTC timestamps from date-only owner approval documents"
    )
    assert "'UNSET'" not in seed_block, (
        "Migration 0018 pending/not_authorized approvals must keep approver_ref NULL, never 'UNSET'"
    )
    # Offline deterministic owner-approval source provenance check:
    # Verify EVERY seeded (source_doc_path, source_commit_sha, source_doc_sha256) tuple against
    # both the working tree file and Git commit history.
    provenance_tuples = re.findall(
        r"'(reports/phase-5/[A-Za-z0-9._-]+\.md)',\s*'([0-9a-f]{40})',\s*'([0-9a-f]{64})'",
        seed_block,
    )
    assert len(provenance_tuples) == 16, (
        f"Expected 16 factual owner approval seed rows (A3..A7 + AUTH-01..09), found {len(provenance_tuples)}"
    )
    has_internal_git_reports = (ROOT / ".git").exists() and (ROOT / "reports" / "phase-5").is_dir()
    verified_docs = {}
    for doc_path, commit_sha, expected_sha256 in provenance_tuples:
        if (doc_path, commit_sha, expected_sha256) in verified_docs:
            continue
        if has_internal_git_reports:
            disk_file = ROOT / doc_path
            assert disk_file.is_file(), f"Owner approval source doc missing on disk: {doc_path}"
            disk_sha256 = hashlib.sha256(disk_file.read_bytes()).hexdigest()
            assert disk_sha256 == expected_sha256, (
                f"Owner approval source doc SHA-256 mismatch on disk for {doc_path}: "
                f"actual={disk_sha256} != seeded={expected_sha256}"
            )
            # Verify commit is a real ancestor of HEAD and exact file blob at that commit matches SHA-256
            anc = subprocess.run(
                ["git", "merge-base", "--is-ancestor", commit_sha, "HEAD"],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            assert anc.returncode == 0, (
                f"Owner approval source commit {commit_sha} for {doc_path} is not an ancestor of HEAD"
            )
            blob = subprocess.run(
                ["git", "cat-file", "-p", f"{commit_sha}:{doc_path}"],
                cwd=ROOT,
                capture_output=True,
            )
            assert blob.returncode == 0, (
                f"Failed to read {commit_sha}:{doc_path} from Git history: {blob.stderr.decode('utf-8', 'replace')}"
            )
            git_sha256 = hashlib.sha256(blob.stdout).hexdigest()
            assert git_sha256 == expected_sha256, (
                f"Owner approval Git blob SHA-256 mismatch for {commit_sha}:{doc_path}: "
                f"git={git_sha256} != seeded={expected_sha256}"
            )
        verified_docs[(doc_path, commit_sha, expected_sha256)] = True
    assert len(verified_docs) == 5, (
        f"Expected exactly 5 unique authoritative owner approval source documents, verified {len(verified_docs)}"
    )

    # 2i. Verify migration 0019 (transactional email engine & merchant onboarding states)
    mig19_files = list(MIG_DIR.glob("0019_*.up.sql"))
    assert len(mig19_files) == 1, "Expected exactly one 0019_*.up.sql migration file"
    mig19_sql = mig19_files[0].read_text(encoding="utf-8")
    for required_token in (
        "store_email_configs",
        "email_deliveries",
        "store_onboarding_states",
        "credential_ciphertext",
        "recipient_email_ciphertext",
        "ferqora_runtime_role",
        "INSERT INTO schema_version",
    ):
        assert required_token in mig19_sql, (
            f"Migration 0019 missing required schema element: {required_token}"
        )

    # 2j. Verify Wave 2..3 migrations 0020..0028
    wave2_checks = {
        20: ("theme_page_layouts", "theme_layout_revisions", "published_etag"),
        21: ("inventory_routing_policies", "order_fulfillment_splits"),
        22: ("gift_cards", "gift_card_transactions", "customer_store_credit_ledgers", "bulk_import_export_jobs", "forbid_wave2_ledger_mutation"),
        23: ("analytics_daily_store_metrics", "analytics_cohort_retention", "analytics_checkout_funnel", "store_adapter_configs", "secret_ciphertext"),
        24: ("b2b_organizations", "b2b_organization_members", "b2b_quotes", "b2b_quote_lines"),
        25: ("product_bundles", "product_bundle_components"),
        26: ("wasm_policy_hooks", "wasm_policy_executions", "wasm_sha256"),
        27: ("pos_registers", "pos_shifts", "pos_offline_transactions"),
        28: ("enterprise_sso_providers", "scim_directory_users", "einvoice_submissions", "siem_sink_configs"),
    }
    for ver, tokens in wave2_checks.items():
        if latest_ver >= ver:
            mig_sql = up_versions[ver].read_text(encoding="utf-8")
            for tok in (*tokens, "ferqora_runtime_role", "INSERT INTO schema_version"):
                assert tok in mig_sql, f"Migration {ver:04d} missing required schema element: {tok}"

    # 3. Verify CI workflow matches latest schema version and executes all required E2E suites
    ci_raw = CI_YML.read_text(encoding="utf-8")
    ci_data = yaml.safe_load(ci_raw)
    jobs = ci_data.get("jobs", {})

    pg_job = jobs.get("rust-and-postgres-invariants")
    assert pg_job, "Missing rust-and-postgres-invariants job in .github/workflows/ci.yml"
    expected_range_label = f"v1..v{latest_ver}"
    assert expected_range_label in pg_job.get("name", ""), (
        f"rust-and-postgres-invariants job name must state {expected_range_label}, got: {pg_job.get('name')}"
    )
    pg_steps_text = "\n".join(str(s.get("name", "")) + "\n" + str(s.get("run", "")) for s in pg_job.get("steps", []))
    assert expected_range_label in pg_steps_text, (
        f"rust-and-postgres-invariants migration step must reference {expected_range_label}"
    )
    assert f"EXPECTED_SCHEMA_VERSION={latest_ver}" in pg_steps_text, (
        f"rust-and-postgres-invariants must assert EXPECTED_SCHEMA_VERSION={latest_ver}"
    )
    assert "store_stripe_configs" in pg_steps_text, (
        "rust-and-postgres-invariants must assert migration 0011 store_stripe_configs structure"
    )
    assert "phase5_stripe_integration" in pg_steps_text, (
        "rust-and-postgres-invariants must explicitly verify phase5_stripe_integration"
    )
    assert "phase5_stripe_acceptance_local" in pg_steps_text, (
        "rust-and-postgres-invariants must explicitly verify phase5_stripe_acceptance_local"
    )
    assert "phase5_stripe_live_test_mode" in pg_steps_text, (
        "rust-and-postgres-invariants must explicitly verify phase5_stripe_live_test_mode offline fail-closed guards"
    )

    # 4. Verify all 4 E2E suites (P5-01..P5-04) are executed by accurately named jobs in ci.yml
    required_e2e_scripts = {
        "tests/e2e/self_hosted_installation_e2e.py": "P5-01",
        "tests/e2e/developer_ecosystem_e2e.py": "P5-02",
        "tests/e2e/pilot_readiness_e2e.py": "P5-03",
        "tests/e2e/rpo_rto_validation_drill.py": "P5-04",
    }
    found_scripts = set()
    for job_id, job in jobs.items():
        job_name = str(job.get("name", ""))
        job_runs = "\n".join(str(s.get("run", "")) for s in job.get("steps", []))
        if "Developer Ecosystem" in job_name:
            assert "tests/e2e/developer_ecosystem_e2e.py" in job_runs, (
                f"Job {job_id} claims Developer Ecosystem in its name but does not run developer_ecosystem_e2e.py"
            )
        for script_path in required_e2e_scripts:
            if script_path in job_runs:
                found_scripts.add(script_path)

    missing_e2e = sorted(set(required_e2e_scripts.keys()) - found_scripts)
    assert not missing_e2e, f"Missing required E2E suites in .github/workflows/ci.yml: {missing_e2e}"

    print(
        f"MIGRATIONS_AND_CI_COVERAGE_VALIDATED: latest_schema_version={latest_ver}, "
        f"up_files={len(up_versions)}, down_files={len(down_versions)}, "
        f"ci_range={expected_range_label}, e2e_suites={len(found_scripts)}/4 (P5-01..P5-04)"
    )


if __name__ == "__main__":
    main()
