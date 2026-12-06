//! FERQORA P5-12G-01 — Real PostgreSQL 16 Integration, Adversarial, Upgrade/Rollback &
//! Concurrency Verification Suite for Global Readiness Evidence Ledger (Migration `0018`).
//!
//! Verifies against real PostgreSQL 16 (`localhost:55432`):
//! 1. Fresh `v0 -> v18`, live `v17 -> v18` upgrade preserving existing v1..v17 rows,
//!    `0018.down.sql` rollback + re-up, and idempotent re-run of `0018.up.sql`.
//! 2. Exact 3-table contract (`owner_approval_records`, `readiness_evidence_records`,
//!    `readiness_evidence_audits`), zero 4th sanctions table, zero verified country gates,
//!    and `COUNTRIES_MARKED_SUPPORTED = 0`.
//! 3. Owner approval provenance, date-only `approved_on` vs NULL `approved_at`, NULL
//!    `approver_ref` on pending/`not_authorized`, append-only immutability, wrong
//!    `event_kind`/`status` rejections, non-implication scopes, and supersession chains.
//! 4. Store-market tenant isolation (`store_id` scoping), evidence identity/artifact
//!    immutability, DELETE prohibition, lifecycle transitions, audited `superseded`
//!    replacement, and cycle/fork/cross-scope rejections.
//! 5. All 14 R1 direct-SQL promotion enforcement cases + rollback-only valid synthetic
//!    promotion proving real-time post-promotion expiry, revocation, supersession, and
//!    hard-block invalidation via `is_platform_country_evidence_currently_valid` and
//!    `PgMarketAccessRepository::evaluate_items_in_tx` with zero hidden writes on GET.
//! 6. All 6 concurrent PostgreSQL 16 transaction race scenarios under the unified
//!    transaction-level governance advisory lock (zero deadlocks, zero stale promotions,
//!    zero supersession forks).

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use ferqora_foundation::{
    verify_production_runtime_db_identity, CurrencyCode, MerchantDefaultRegionPolicy,
    MigrationRunner, RequestId, UserId, LATEST_SCHEMA_VERSION,
};
use ferqora_store::{
    PgMarketAccessRepository, PgStoreRepository, StoreScopeGuard, UpsertMerchantMarketPolicyInput,
};
use sqlx::{postgres::PgPoolOptions, PgPool, Postgres, Transaction};
use tokio::sync::Barrier;
use uuid::Uuid;

const DEFAULT_BASE_URL: &str = "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test";

fn base_db_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| DEFAULT_BASE_URL.to_string())
}

fn admin_db_url(base: &str) -> String {
    let idx = base.rfind('/').expect("DATABASE_URL must contain /db_name");
    format!("{}/postgres", &base[..idx])
}

fn db_url_for(base: &str, db_name: &str) -> String {
    let idx = base.rfind('/').expect("DATABASE_URL must contain /db_name");
    format!("{}/{}", &base[..idx], db_name)
}

async fn create_isolated_db(prefix: &str) -> (String, PgPool) {
    let base = base_db_url();
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_db_url(&base))
        .await
        .expect("connect to local PG16 admin database");
    let db_name = format!("{prefix}_{}", Uuid::new_v4().simple());
    sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
        .execute(&admin)
        .await
        .expect("create isolated test database");
    admin.close().await;

    let url = db_url_for(&base, &db_name);
    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&url)
        .await
        .expect("connect to isolated test database");
    (db_name, pool)
}

async fn drop_isolated_db(db_name: &str, pool: PgPool) {
    pool.close().await;
    let base = base_db_url();
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_db_url(&base))
        .await
        .expect("connect to admin db for cleanup");
    let _ = sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
    )
    .bind(db_name)
    .execute(&admin)
    .await;
    let _ = sqlx::query(&format!(r#"DROP DATABASE IF EXISTS "{db_name}""#))
        .execute(&admin)
        .await;
    admin.close().await;
}

async fn insert_synthetic_a6b_approval_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    country_code: &str,
) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO owner_approval_records (
            id, decision_id, auth_id, country_code, scope_code, event_kind, status,
            permitted_actions_json, prohibited_actions_json,
            approver_ref, approved_on, approved_at, expires_at,
            source_doc_path, source_commit_sha, source_doc_sha256
        ) VALUES (
            $1, 'A6-B', NULL, $2, 'platform_country_commercial_activation',
            'owner_approval_recorded', 'owner_approved',
            '["platform_country_promote_supported", "synthetic_test_country_activation_rollback_only"]'::jsonb,
            '["production_commercial_activation"]'::jsonb,
            'synthetic_test_harness:rollback_only',
            (now() AT TIME ZONE 'UTC')::date,
            NULL,
            now() + interval '180 days',
            'tests/synthetic_a6b_fixture.md',
            '0000000000000000000000000000000000000000',
            '0000000000000000000000000000000000000000000000000000000000000000'
        )
        "#,
    )
    .bind(id)
    .bind(country_code)
    .execute(&mut **tx)
    .await
    .expect("insert synthetic A6-B approval");
    id
}

async fn insert_seven_valid_gates_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    country_code: &str,
) -> Vec<Uuid> {
    let mut ids = Vec::with_capacity(7);
    for (idx, (gate_id, domain_id, reviewer_role)) in
        common::SEVEN_SYNTHETIC_GATES.iter().enumerate()
    {
        let ev_id = Uuid::new_v4();
        let code = format!("SYNTH-{country_code}-G{}-{}", idx + 1, ev_id.simple());
        let sha = format!("{:064x}", idx + 101);
        sqlx::query(
            r#"
            INSERT INTO readiness_evidence_records (
                id, evidence_code, readiness_scope, store_id, domain_id, country_code,
                gate_id, external_gate_id, evidence_kind, status,
                reviewer_role, reviewer_identifier, artifact_uri_or_ref, artifact_sha256,
                verified_at, expires_at
            ) VALUES (
                $1, $2, 'platform_country', NULL, $3, $4,
                $5, NULL, 'country_promotion_gate', 'verified',
                $6, 'synthetic_verified_specialist',
                'synthetic://test/gate-evidence', $7,
                now() - interval '5 minutes',
                now() + interval '180 days'
            )
            "#,
        )
        .bind(ev_id)
        .bind(&code)
        .bind(*domain_id)
        .bind(country_code)
        .bind(*gate_id)
        .bind(*reviewer_role)
        .bind(&sha)
        .execute(&mut **tx)
        .await
        .expect("insert valid synthetic gate evidence");
        ids.push(ev_id);
    }
    ids
}

#[tokio::test]
async fn p5_12g_01_fresh_v0_to_v18_live_v17_upgrade_and_rollback_roundtrip() {
    let (db_name, pool) = create_isolated_db("fq_p512g01_mig").await;
    assert_eq!(LATEST_SCHEMA_VERSION, 28);

    // 1. Fresh v0 -> v28 via MigrationRunner
    let applied = MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("fresh v0 -> v28 migration");
    assert_eq!(applied, (1..=28).collect::<Vec<i64>>());
    assert_eq!(MigrationRunner::current_version(&pool).await.unwrap(), 28);

    // Verify exact 3 new tables exist and ZERO 4th sanctions-feed table exists
    type TableCheckTuple = (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let (oa_tbl, ev_tbl, au_tbl, sanc1, sanc2): TableCheckTuple = sqlx::query_as(
        r#"
        SELECT
            to_regclass('public.owner_approval_records')::text,
            to_regclass('public.readiness_evidence_records')::text,
            to_regclass('public.readiness_evidence_audits')::text,
            to_regclass('public.sanctions_feed_metadata')::text,
            to_regclass('public.sanctions_provider_feeds')::text
        "#,
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(oa_tbl.as_deref(), Some("owner_approval_records"));
    assert_eq!(ev_tbl.as_deref(), Some("readiness_evidence_records"));
    assert_eq!(au_tbl.as_deref(), Some("readiness_evidence_audits"));
    assert!(sanc1.is_none());
    assert!(sanc2.is_none());

    // Strict zero-activation invariants on fresh v18
    let (
        supported_cnt,
        active_pay_cnt,
        active_fx_cnt,
        approved_residency_cnt,
        verified_gates_cnt,
        approvals_cnt,
        auth_not_auth_cnt,
        audits_cnt,
    ): (i64, i64, i64, i64, i64, i64, i64, i64) = sqlx::query_as(
        r#"
        SELECT
            (SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported'),
            (SELECT COUNT(*) FROM payment_provider_configs WHERE lifecycle_state = 'active'),
            (SELECT COUNT(*) FROM fx_provider_configs WHERE lifecycle_state = 'active'),
            (SELECT COUNT(*) FROM privacy_data_region_policies WHERE transfer_status = 'approved'),
            (SELECT COUNT(*) FROM readiness_evidence_records WHERE gate_id IS NOT NULL AND status = 'verified'),
            (SELECT COUNT(*) FROM owner_approval_records),
            (SELECT COUNT(*) FROM owner_approval_records WHERE auth_id IS NOT NULL AND status = 'not_authorized'),
            (SELECT COUNT(*) FROM readiness_evidence_audits)
        "#,
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(supported_cnt, 0, "COUNTRIES_MARKED_SUPPORTED must be 0");
    assert_eq!(
        active_pay_cnt, 0,
        "PRODUCTION_PAYMENT_PROVIDERS_ACTIVE must be 0"
    );
    assert_eq!(active_fx_cnt, 0, "PRODUCTION_FX_PROVIDERS_ACTIVE must be 0");
    assert_eq!(
        approved_residency_cnt, 0,
        "ACTIVE_DATA_RESIDENCY_REGIONS must be 0"
    );
    assert_eq!(verified_gates_cnt, 0);
    assert_eq!(approvals_cnt, 16);
    assert_eq!(auth_not_auth_cnt, 9);
    assert_eq!(audits_cnt, 16);

    // 2. Roll back 0023..0018 -> v17, seed real historical v17 rows, then live-upgrade v17 -> v23
    for down_sql in [
        include_str!(
            "../../../db/migrations/0028_wave3_enterprise_sso_scim_einvoicing_siem.down.sql"
        ),
        include_str!("../../../db/migrations/0027_wave3_pos_channel.down.sql"),
        include_str!("../../../db/migrations/0026_wave3_wasm_policy_hooks.down.sql"),
        include_str!("../../../db/migrations/0025_wave3_composite_products_bundles.down.sql"),
        include_str!("../../../db/migrations/0024_wave3_b2b_organizations_quotes.down.sql"),
        include_str!("../../../db/migrations/0023_wave2_analytics_and_extended_adapters.down.sql"),
        include_str!("../../../db/migrations/0022_wave2_gift_cards_credit_bulk_jobs.down.sql"),
        include_str!("../../../db/migrations/0021_wave2_inventory_routing.down.sql"),
        include_str!("../../../db/migrations/0020_wave2_visual_theme_editor.down.sql"),
        include_str!(
            "../../../db/migrations/0019_phase5_transactional_email_and_onboarding.down.sql"
        ),
    ] {
        sqlx::raw_sql(down_sql)
            .execute(&pool)
            .await
            .expect("rollback down");
    }
    let down_0018 = include_str!(
        "../../../db/migrations/0018_phase5_global_readiness_evidence_ledger.down.sql"
    );
    sqlx::raw_sql(down_0018)
        .execute(&pool)
        .await
        .expect("0018.down.sql rollback");
    assert_eq!(MigrationRunner::current_version(&pool).await.unwrap(), 17);

    let (store_id, channel_id) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        "legacy-v17-store",
        "Legacy v17 Store",
        CurrencyCode::USD,
    )
    .await
    .expect("seed legacy v17 store");

    let prod_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO products (id, store_id, title, handle, status, tax_class, version) VALUES ($1, $2, 'Legacy Hoodie', 'legacy-hoodie', 'active', 'standard', 1)",
    )
    .bind(prod_id)
    .bind(store_id.as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    let order_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO orders (
            id, store_id, channel_id, customer_email, order_number, order_status, currency,
            subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor,
            fulfillment_status, version
        ) VALUES (
            $1, $2, $3, 'legacy-v17@example.test', 'ORD-LEGACY-V17-001', 'confirmed', 'USD',
            10000, 0, 500, 800, 11300,
            'unfulfilled', 1
        )
        "#,
    )
    .bind(order_id)
    .bind(store_id.as_uuid())
    .bind(channel_id.as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    let fx_prov_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO fx_provider_configs (
            id, store_id, provider_code, display_name, rate_type, lifecycle_state, is_synthetic_test_only
        ) VALUES ($1, $2, 'legacy_test_fx', 'Legacy Test FX', 'reference_rate', 'test_only', true)
        "#,
    )
    .bind(fx_prov_id)
    .bind(store_id.as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    // Live upgrade v17 -> v28
    let upgraded = MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("live upgrade v17 -> v28");
    assert_eq!(upgraded, vec![18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28]);

    // Verify all v17 historical rows preserved unmodified and additive FKs are NULL
    let (order_total, fx_state, fx_ev_fk, fx_ap_fk): (i64, String, Option<Uuid>, Option<Uuid>) =
        sqlx::query_as(
            r#"
            SELECT
                (SELECT total_minor FROM orders WHERE id = $1),
                lifecycle_state,
                specialist_evidence_id,
                owner_approval_id
              FROM fx_provider_configs
             WHERE id = $2
            "#,
        )
        .bind(order_id)
        .bind(fx_prov_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(order_total, 11300);
    assert_eq!(fx_state, "test_only");
    assert!(fx_ev_fk.is_none());
    assert!(fx_ap_fk.is_none());

    // 3. Idempotent re-execution of 0018.up.sql produces ZERO duplicate rows or audit rows
    let up_0018 =
        include_str!("../../../db/migrations/0018_phase5_global_readiness_evidence_ledger.up.sql");
    sqlx::raw_sql(up_0018)
        .execute(&pool)
        .await
        .expect("idempotent re-run of 0018.up.sql");
    let (approvals_after, audits_after): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM owner_approval_records), (SELECT COUNT(*) FROM readiness_evidence_audits)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(approvals_after, 16);
    assert_eq!(audits_after, 16);

    drop_isolated_db(&db_name, pool).await;
}

#[tokio::test]
async fn p5_12g_01_owner_approval_provenance_precision_immutability_and_supersession_chain() {
    let (db_name, pool) = create_isolated_db("fq_p512g01_oa").await;
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .unwrap();

    // 1. Verify timestamp precision on seeded A4 Option A & A6-A: date-only `approved_on`, NULL `approved_at`
    let (a4_status, a4_on, a4_at, a4_approver): (
        String,
        Option<chrono::NaiveDate>,
        Option<chrono::DateTime<chrono::Utc>>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT status, approved_on, approved_at, approver_ref FROM owner_approval_records WHERE decision_id = 'A4' AND auth_id IS NULL",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(a4_status, "owner_approved");
    assert_eq!(
        a4_on,
        Some(chrono::NaiveDate::from_ymd_opt(2026, 11, 26).unwrap())
    );
    assert!(
        a4_at.is_none(),
        "A4 date-only source must NOT invent midnight UTC approved_at"
    );
    assert_eq!(a4_approver.as_deref(), Some("repository_owner:duongtm69"));

    let (a6a_status, a6a_on, a6a_at): (
        String,
        Option<chrono::NaiveDate>,
        Option<chrono::DateTime<chrono::Utc>>,
    ) = sqlx::query_as(
        "SELECT status, approved_on, approved_at FROM owner_approval_records WHERE decision_id = 'A6-A'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(a6a_status, "owner_direction_confirmed");
    assert_eq!(
        a6a_on,
        Some(chrono::NaiveDate::from_ymd_opt(2026, 11, 23).unwrap())
    );
    assert!(
        a6a_at.is_none(),
        "A6-A date-only source must NOT invent midnight UTC approved_at"
    );

    // Pending & not_authorized records MUST have NULL approver_ref, NULL approved_on, NULL approved_at
    let (bad_pending_cnt,): (i64,) = sqlx::query_as(
        r#"
        SELECT COUNT(*)
          FROM owner_approval_records
         WHERE status IN ('not_authorized', 'pending_owner_approval', 'pending_country_readiness')
           AND (approver_ref IS NOT NULL OR approved_on IS NOT NULL OR approved_at IS NOT NULL)
        "#,
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(bad_pending_cnt, 0);

    // 2. Append-only immutability: UPDATE and DELETE rejected
    let upd_err = sqlx::query(
        "UPDATE owner_approval_records SET status = 'owner_approved' WHERE auth_id = 'AUTH-01'",
    )
    .execute(&pool)
    .await
    .unwrap_err();
    assert!(
        upd_err
            .to_string()
            .contains("OWNER_APPROVAL_LEDGER_IMMUTABLE"),
        "expected immutable error, got: {upd_err}"
    );
    let del_err = sqlx::query("DELETE FROM owner_approval_records WHERE auth_id = 'AUTH-01'")
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(
        del_err
            .to_string()
            .contains("OWNER_APPROVAL_LEDGER_IMMUTABLE"),
        "expected immutable error, got: {del_err}"
    );

    // 3. Wrong event_kind / status combinations & scope non-implication rejected
    let bad_event_status = sqlx::query(
        r#"
        INSERT INTO owner_approval_records (
            decision_id, auth_id, country_code, scope_code, event_kind, status,
            approver_ref, approved_on, source_doc_path, source_commit_sha, source_doc_sha256
        ) VALUES (
            'A7', NULL, NULL, 'stripe_live_mode_activation',
            'initial_state', 'owner_approved',
            'repository_owner:duongtm69', DATE '2026-11-27',
            'reports/phase-5/P5-11D-owner-decision-register.md',
            'fee6428fa66d9f492ffed6d98a8f1faeb100e0cb',
            '2cddf136b297c7b037921e07131a52e075e50802838f6e899beaf89857edb21b'
        )
        "#,
    )
    .execute(&pool)
    .await;
    assert!(bad_event_status.is_err());

    // Pending record claiming an approver -> rejected
    let pending_with_approver = sqlx::query(
        r#"
        INSERT INTO owner_approval_records (
            decision_id, auth_id, country_code, scope_code, event_kind, status,
            approver_ref, source_doc_path, source_commit_sha, source_doc_sha256
        ) VALUES (
            'A8', NULL, NULL, 'future_test_scope',
            'initial_state', 'pending_owner_approval',
            'UNSET',
            'reports/phase-5/P5-11D-owner-decision-register.md',
            'fee6428fa66d9f492ffed6d98a8f1faeb100e0cb',
            '2cddf136b297c7b037921e07131a52e075e50802838f6e899beaf89857edb21b'
        )
        "#,
    )
    .execute(&pool)
    .await;
    assert!(pending_with_approver.is_err());

    // A6-B owner_approved without country_code -> rejected
    let a6b_null_country = sqlx::query(
        r#"
        INSERT INTO owner_approval_records (
            decision_id, auth_id, country_code, scope_code, event_kind, status,
            approver_ref, approved_on, source_doc_path, source_commit_sha, source_doc_sha256
        ) VALUES (
            'A6-B', NULL, NULL, 'platform_country_commercial_activation',
            'owner_approval_recorded', 'owner_approved',
            'synthetic_test', DATE '2026-11-27',
            'tests/fixture.md',
            '0000000000000000000000000000000000000000',
            '0000000000000000000000000000000000000000000000000000000000000000'
        )
        "#,
    )
    .execute(&pool)
    .await;
    assert!(a6b_null_country.is_err());

    // A4 Option A scope paired with AUTH-01 -> rejected (non-implication)
    let a4_auth01 = sqlx::query(
        r#"
        INSERT INTO owner_approval_records (
            decision_id, auth_id, country_code, scope_code, event_kind, status,
            approver_ref, approved_on, source_doc_path, source_commit_sha, source_doc_sha256
        ) VALUES (
            'A4', 'AUTH-01', NULL, 'github_governance_strategy_option_a',
            'owner_approval_recorded', 'owner_approved',
            'synthetic_test', DATE '2026-11-27',
            'tests/fixture.md',
            '0000000000000000000000000000000000000000',
            '0000000000000000000000000000000000000000000000000000000000000000'
        )
        "#,
    )
    .execute(&pool)
    .await;
    assert!(a4_auth01.is_err());

    // 4. Supersession-chain integrity inside rollback-only tx
    let mut tx = pool.begin().await.unwrap();
    let ap1 = insert_synthetic_a6b_approval_in_tx(&mut tx, "DE").await;

    // Second active A6-B for DE without superseding ap1 -> REJECTED
    sqlx::query("SAVEPOINT sp_dup_active")
        .execute(&mut *tx)
        .await
        .unwrap();
    let dup_active = sqlx::query(
        r#"
        INSERT INTO owner_approval_records (
            decision_id, auth_id, country_code, scope_code, event_kind, status,
            approver_ref, approved_on, source_doc_path, source_commit_sha, source_doc_sha256
        ) VALUES (
            'A6-B', NULL, 'DE', 'platform_country_commercial_activation',
            'owner_approval_recorded', 'owner_approved',
            'synthetic_test', DATE '2026-11-27',
            'tests/fixture.md',
            '0000000000000000000000000000000000000000',
            '0000000000000000000000000000000000000000000000000000000000000000'
        )
        "#,
    )
    .execute(&mut *tx)
    .await;
    assert!(dup_active
        .unwrap_err()
        .to_string()
        .contains("OWNER_APPROVAL_ACTIVE_RECORD_MUST_BE_SUPERSEDED"));
    sqlx::query("ROLLBACK TO SAVEPOINT sp_dup_active")
        .execute(&mut *tx)
        .await
        .unwrap();

    // Cross-country supersession (GB superseding DE) -> REJECTED
    sqlx::query("SAVEPOINT sp_cross_cc")
        .execute(&mut *tx)
        .await
        .unwrap();
    let cross_cc = sqlx::query(
        r#"
        INSERT INTO owner_approval_records (
            decision_id, auth_id, country_code, scope_code, event_kind, status,
            approver_ref, source_doc_path, source_commit_sha, source_doc_sha256, supersedes_record_id
        ) VALUES (
            'A6-B', NULL, 'GB', 'platform_country_commercial_activation',
            'revoked', 'revoked',
            'synthetic_test',
            'tests/fixture.md',
            '0000000000000000000000000000000000000000',
            '0000000000000000000000000000000000000000000000000000000000000000',
            $1
        )
        "#,
    )
    .bind(ap1)
    .execute(&mut *tx)
    .await;
    assert!(cross_cc
        .unwrap_err()
        .to_string()
        .contains("OWNER_APPROVAL_SUPERSESSION_IDENTITY_MISMATCH"));
    sqlx::query("ROLLBACK TO SAVEPOINT sp_cross_cc")
        .execute(&mut *tx)
        .await
        .unwrap();

    // Self-supersession -> REJECTED
    sqlx::query("SAVEPOINT sp_self_sup")
        .execute(&mut *tx)
        .await
        .unwrap();
    let self_id = Uuid::new_v4();
    let self_sup = sqlx::query(
        r#"
        INSERT INTO owner_approval_records (
            id, decision_id, auth_id, country_code, scope_code, event_kind, status,
            approver_ref, source_doc_path, source_commit_sha, source_doc_sha256, supersedes_record_id
        ) VALUES (
            $1, 'A6-B', NULL, 'FR', 'platform_country_commercial_activation',
            'revoked', 'revoked',
            'synthetic_test',
            'tests/fixture.md',
            '0000000000000000000000000000000000000000',
            '0000000000000000000000000000000000000000000000000000000000000000',
            $1
        )
        "#,
    )
    .bind(self_id)
    .execute(&mut *tx)
    .await;
    assert!(self_sup.is_err());
    sqlx::query("ROLLBACK TO SAVEPOINT sp_self_sup")
        .execute(&mut *tx)
        .await
        .unwrap();

    // Valid revocation of ap1 -> SUCCEEDS and records same-tx `approval_revoked` audit
    let rev_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO owner_approval_records (
            id, decision_id, auth_id, country_code, scope_code, event_kind, status,
            approver_ref, source_doc_path, source_commit_sha, source_doc_sha256, supersedes_record_id
        ) VALUES (
            $1, 'A6-B', NULL, 'DE', 'platform_country_commercial_activation',
            'revoked', 'revoked',
            'synthetic_test',
            'tests/fixture.md',
            '0000000000000000000000000000000000000000',
            '0000000000000000000000000000000000000000000000000000000000000000',
            $2
        )
        "#,
    )
    .bind(rev_id)
    .bind(ap1)
    .execute(&mut *tx)
    .await
    .expect("valid revocation of ap1");

    let (rev_audit_cnt,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM readiness_evidence_audits WHERE owner_approval_id = $1 AND event_kind = 'approval_revoked'",
    )
    .bind(rev_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(rev_audit_cnt, 1);

    // Forking supersession on ap1 -> REJECTED
    sqlx::query("SAVEPOINT sp_fork")
        .execute(&mut *tx)
        .await
        .unwrap();
    let fork = sqlx::query(
        r#"
        INSERT INTO owner_approval_records (
            decision_id, auth_id, country_code, scope_code, event_kind, status,
            approver_ref, source_doc_path, source_commit_sha, source_doc_sha256, supersedes_record_id
        ) VALUES (
            'A6-B', NULL, 'DE', 'platform_country_commercial_activation',
            'superseded', 'superseded',
            'synthetic_test',
            'tests/fixture.md',
            '0000000000000000000000000000000000000000',
            '0000000000000000000000000000000000000000000000000000000000000000',
            $1
        )
        "#,
    )
    .bind(ap1)
    .execute(&mut *tx)
    .await;
    assert!(fork
        .unwrap_err()
        .to_string()
        .contains("OWNER_APPROVAL_SUPERSESSION_FORK"));
    sqlx::query("ROLLBACK TO SAVEPOINT sp_fork")
        .execute(&mut *tx)
        .await
        .unwrap();

    tx.rollback().await.unwrap();
    drop_isolated_db(&db_name, pool).await;
}

#[tokio::test]
async fn p5_12g_01_evidence_scope_isolation_immutability_and_audited_supersession() {
    let (db_name, pool) = create_isolated_db("fq_p512g01_ev").await;
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .unwrap();

    let (store_a, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        "store-a-iso",
        "Store A",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let (store_b, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        "store-b-iso",
        "Store B",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    // 1. Scope isolation CHECK rejections (Section 4.1)
    // platform_country with non-null store_id -> REJECTED
    assert!(sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, store_id, domain_id, country_code, gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier, artifact_uri_or_ref
        ) VALUES (
            'BAD-PC-STORE', 'platform_country', $1, 'domain_04_tax_invoicing', 'US',
            'tax_and_invoicing_clearance', 'country_promotion_gate', 'pending',
            'independent_tax_advisor', 'advisor', 'ref://1'
        )
        "#,
    )
    .bind(store_a.as_uuid())
    .execute(&pool)
    .await
    .is_err());

    // store_market with NULL store_id -> REJECTED
    assert!(sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, store_id, domain_id, country_code, gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier, artifact_uri_or_ref
        ) VALUES (
            'BAD-SM-NOSTORE', 'store_market', NULL, 'domain_04_tax_invoicing', 'US', NULL,
            'external_specialist_opinion', 'pending',
            'independent_tax_advisor', 'advisor', 'ref://2'
        )
        "#,
    )
    .execute(&pool)
    .await
    .is_err());

    // store_market attempting to impersonate a platform country gate -> REJECTED
    assert!(sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, store_id, domain_id, country_code, gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier, artifact_uri_or_ref
        ) VALUES (
            'BAD-SM-GATE', 'store_market', $1, 'domain_04_tax_invoicing', 'US',
            'tax_and_invoicing_clearance', 'country_promotion_gate', 'pending',
            'independent_tax_advisor', 'advisor', 'ref://3'
        )
        "#,
    )
    .bind(store_a.as_uuid())
    .execute(&pool)
    .await
    .is_err());

    // platform_release_governance with non-null country_code -> REJECTED
    assert!(sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, store_id, domain_id, country_code, gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier, artifact_uri_or_ref
        ) VALUES (
            'BAD-RG-CC', 'platform_release_governance', NULL, 'domain_11_release', 'US', NULL,
            'release_governance_evidence', 'pending',
            'release_verifier', 'ci', 'ref://4'
        )
        "#,
    )
    .execute(&pool)
    .await
    .is_err());

    // 2. Store A and Store B verified store_market evidence for SAME (country, domain, kind)
    //    do NOT collide and remain strictly tenant-isolated
    let ev_a = Uuid::new_v4();
    let ev_b = Uuid::new_v4();
    for (ev_id, code, sid) in [
        (ev_a, "SM-STORE-A-US-TAX", store_a.as_uuid()),
        (ev_b, "SM-STORE-B-US-TAX", store_b.as_uuid()),
    ] {
        sqlx::query(
            r#"
            INSERT INTO readiness_evidence_records (
                id, evidence_code, readiness_scope, store_id, domain_id, country_code, gate_id,
                evidence_kind, status, reviewer_role, reviewer_identifier,
                artifact_uri_or_ref, artifact_sha256, verified_at, expires_at
            ) VALUES (
                $1, $2, 'store_market', $3, 'domain_04_tax_invoicing', 'US', NULL,
                'external_specialist_opinion', 'verified', 'independent_tax_advisor', 'firm_a',
                'vault://tax/store-opinion', $4, now() - interval '1 minute', now() + interval '90 days'
            )
            "#,
        )
        .bind(ev_id)
        .bind(code)
        .bind(sid)
        .bind("a".repeat(64))
        .execute(&pool)
        .await
        .expect("store_market evidence must not collide across stores");
    }

    let (store_a_rows,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM readiness_evidence_records WHERE readiness_scope = 'store_market' AND store_id = $1",
    )
    .bind(store_a.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(store_a_rows, 1);

    // 3. Identity/artifact immutability & DELETE prohibition (Section 4.2)
    let del_err = sqlx::query("DELETE FROM readiness_evidence_records WHERE id = $1")
        .bind(ev_a)
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(del_err
        .to_string()
        .contains("READINESS_EVIDENCE_DELETE_PROHIBITED"));

    for bad_sql in [
        "UPDATE readiness_evidence_records SET artifact_uri_or_ref = 'vault://tampered' WHERE id = $1",
        "UPDATE readiness_evidence_records SET artifact_sha256 = repeat('f', 64) WHERE id = $1",
        "UPDATE readiness_evidence_records SET reviewer_identifier = 'other_firm' WHERE id = $1",
        "UPDATE readiness_evidence_records SET country_code = 'GB' WHERE id = $1",
        "UPDATE readiness_evidence_records SET expires_at = now() + interval '500 days' WHERE id = $1",
    ] {
        let err = sqlx::query(bad_sql)
            .bind(ev_a)
            .execute(&pool)
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("READINESS_EVIDENCE_IDENTITY_IMMUTABLE")
                || msg.contains("READINESS_EVIDENCE_EXPIRY_EXTENSION_PROHIBITED"),
            "unexpected error for {bad_sql}: {msg}"
        );
    }

    // 4. Audited replacement via `verified -> superseded` + new `verified` row (Section 4.2)
    // Attempting replacement while old row is still `verified` -> REJECTED
    let premature = sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, store_id, domain_id, country_code, gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at, supersedes_evidence_id
        ) VALUES (
            'SM-STORE-A-US-TAX-V2-PREMATURE', 'store_market', $1, 'domain_04_tax_invoicing', 'US', NULL,
            'external_specialist_opinion', 'verified', 'independent_tax_advisor', 'firm_a',
            'vault://tax/store-opinion-v2', $2, now() - interval '1 minute', now() + interval '180 days', $3
        )
        "#,
    )
    .bind(store_a.as_uuid())
    .bind("b".repeat(64))
    .bind(ev_a)
    .execute(&pool)
    .await;
    assert!(premature
        .unwrap_err()
        .to_string()
        .contains("READINESS_EVIDENCE_PARENT_NOT_RETIRED"));

    // Proper atomic replacement transaction
    let mut tx = pool.begin().await.unwrap();
    let corr_id = Uuid::new_v4();
    sqlx::query(
        "SELECT set_config('ferqora.audit_actor_type', 'compliance_reviewer', true), \
                set_config('ferqora.audit_actor_ref', 'reviewer:tax_lead', true), \
                set_config('ferqora.audit_correlation_id', $1, true)",
    )
    .bind(corr_id.to_string())
    .execute(&mut *tx)
    .await
    .unwrap();

    sqlx::query(
        "UPDATE readiness_evidence_records SET status = 'superseded', superseded_at = now() WHERE id = $1",
    )
    .bind(ev_a)
    .execute(&mut *tx)
    .await
    .expect("transition old verified -> superseded");

    // Cross-store supersession (Store B trying to supersede Store A's superseded row) -> REJECTED
    sqlx::query("SAVEPOINT sp_cross_store")
        .execute(&mut *tx)
        .await
        .unwrap();
    let cross_store = sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, store_id, domain_id, country_code, gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at, supersedes_evidence_id
        ) VALUES (
            'SM-CROSS-STORE-SUP', 'store_market', $1, 'domain_04_tax_invoicing', 'US', NULL,
            'external_specialist_opinion', 'verified', 'independent_tax_advisor', 'firm_b',
            'vault://tax/store-b-steal', $2, now() - interval '1 minute', now() + interval '180 days', $3
        )
        "#,
    )
    .bind(store_b.as_uuid())
    .bind("c".repeat(64))
    .bind(ev_a)
    .execute(&mut *tx)
    .await;
    assert!(cross_store
        .unwrap_err()
        .to_string()
        .contains("READINESS_EVIDENCE_SUPERSESSION_SCOPE_MISMATCH"));
    sqlx::query("ROLLBACK TO SAVEPOINT sp_cross_store")
        .execute(&mut *tx)
        .await
        .unwrap();

    // Valid Store A replacement -> SUCCEEDS!
    let ev_a_v2 = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            id, evidence_code, readiness_scope, store_id, domain_id, country_code, gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at, supersedes_evidence_id
        ) VALUES (
            $1, 'SM-STORE-A-US-TAX-V2', 'store_market', $2, 'domain_04_tax_invoicing', 'US', NULL,
            'external_specialist_opinion', 'verified', 'independent_tax_advisor', 'firm_a',
            'vault://tax/store-opinion-v2', $3, now() - interval '1 minute', now() + interval '180 days', $4
        )
        "#,
    )
    .bind(ev_a_v2)
    .bind(store_a.as_uuid())
    .bind("b".repeat(64))
    .bind(ev_a)
    .execute(&mut *tx)
    .await
    .expect("valid audited replacement after supersession");

    // Verify both audit events recorded in same tx with exact correlation_id
    let (sup_audits, ver_audits): (i64, i64) = sqlx::query_as(
        r#"
        SELECT
            (SELECT COUNT(*) FROM readiness_evidence_audits WHERE evidence_id = $1 AND event_kind = 'evidence_superseded' AND correlation_id = $3),
            (SELECT COUNT(*) FROM readiness_evidence_audits WHERE evidence_id = $2 AND event_kind = 'evidence_verified' AND correlation_id = $3)
        "#,
    )
    .bind(ev_a)
    .bind(ev_a_v2)
    .bind(corr_id)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(sup_audits, 1);
    assert_eq!(ver_audits, 1);
    tx.commit().await.unwrap();

    // Terminal state `superseded` cannot transition back to `verified`
    let resurrect = sqlx::query(
        "UPDATE readiness_evidence_records SET status = 'verified', superseded_at = NULL WHERE id = $1",
    )
    .bind(ev_a)
    .execute(&pool)
    .await
    .unwrap_err();
    assert!(resurrect
        .to_string()
        .contains("READINESS_EVIDENCE_INVALID_TRANSITION"));

    // Forking supersession on ev_a -> REJECTED
    let fork_ev = sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, store_id, domain_id, country_code, gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at, supersedes_evidence_id
        ) VALUES (
            'SM-STORE-A-US-TAX-FORK', 'store_market', $1, 'domain_04_tax_invoicing', 'US', NULL,
            'external_specialist_opinion', 'pending', 'independent_tax_advisor', 'firm_a',
            'vault://tax/store-opinion-fork', $2, NULL, NULL, $3
        )
        "#,
    )
    .bind(store_a.as_uuid())
    .bind("d".repeat(64))
    .bind(ev_a)
    .execute(&pool)
    .await;
    assert!(fork_ev
        .unwrap_err()
        .to_string()
        .contains("READINESS_EVIDENCE_SUPERSESSION_FORK"));

    drop_isolated_db(&db_name, pool).await;
}

#[tokio::test]
async fn p5_12g_01_all_14_r1_country_promotion_cases_and_post_promotion_expiry_revocation() {
    let (db_name, pool) = create_isolated_db("fq_p512g01_promo").await;
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .unwrap();

    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        "promo-check-store",
        "Promo Check Store",
        CurrencyCode::EUR,
    )
    .await
    .unwrap();
    // Allow DE in merchant sales policy so only platform readiness decides ALLOW vs REQUIRES_REVIEW
    PgMarketAccessRepository::upsert_merchant_policy(
        &pool,
        StoreScopeGuard::new(store_id),
        UserId::new(),
        RequestId::new(),
        &UpsertMerchantMarketPolicyInput {
            default_policy: MerchantDefaultRegionPolicy::AllowListedOnly,
            allowed_countries: vec!["DE".to_string()],
            blocked_countries: vec![],
            subdivision_restrictions: vec![],
            required_conditions: vec![],
            effective_from: None,
            effective_until: None,
        },
    )
    .await
    .unwrap();

    // Case 1: Direct SQL promotion with NULL approval -> REJECTED
    assert!(sqlx::query(
        "UPDATE platform_country_readiness SET readiness_state = 'supported' WHERE country_code = 'DE'",
    )
    .execute(&pool)
    .await
    .is_err());

    // Case 2: Wrong reviewer_role on Gate 2 (tax_and_invoicing_clearance) -> REJECTED by CHECK
    assert!(sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, store_id, domain_id, country_code, gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at
        ) VALUES (
            'BAD-ROLE-G2', 'platform_country', NULL, 'domain_04_tax_invoicing', 'DE',
            'tax_and_invoicing_clearance', 'country_promotion_gate', 'verified',
            'platform_engineering_verifier', 'eng', 'ref://bad-role', repeat('1', 64),
            now() - interval '1 minute', now() + interval '90 days'
        )
        "#,
    )
    .execute(&pool)
    .await
    .is_err());

    // Case 3: Future verified_at -> REJECTED by insert trigger
    assert!(sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, store_id, domain_id, country_code, gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at
        ) VALUES (
            'FUTURE-G2', 'platform_country', NULL, 'domain_04_tax_invoicing', 'DE',
            'tax_and_invoicing_clearance', 'country_promotion_gate', 'verified',
            'independent_tax_advisor', 'advisor', 'ref://future', repeat('2', 64),
            now() + interval '2 days', now() + interval '90 days'
        )
        "#,
    )
    .execute(&pool)
    .await
    .is_err());

    // Case 4: Audit table immutability, FK, scope consistency & PII rejection
    let any_audit_id: (Uuid,) = sqlx::query_as("SELECT id FROM readiness_evidence_audits LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(
        sqlx::query("UPDATE readiness_evidence_audits SET outcome = 'blocked' WHERE id = $1")
            .bind(any_audit_id.0)
            .execute(&pool)
            .await
            .unwrap_err()
            .to_string()
            .contains("READINESS_AUDIT_LOG_IMMUTABLE")
    );
    assert!(
        sqlx::query("DELETE FROM readiness_evidence_audits WHERE id = $1")
            .bind(any_audit_id.0)
            .execute(&pool)
            .await
            .unwrap_err()
            .to_string()
            .contains("READINESS_AUDIT_LOG_IMMUTABLE")
    );
    // Nonexistent evidence_id FK -> REJECTED
    assert!(sqlx::query(
        r#"
        INSERT INTO readiness_evidence_audits (
            event_kind, evidence_id, country_code, actor_type, actor_ref, outcome, correlation_id
        ) VALUES ('evidence_recorded', $1, 'DE', 'platform_admin', 'admin:1', 'recorded', $2)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .is_err());
    // PII key (`email`) or secret (`api_key`) in metadata_json -> REJECTED
    assert!(sqlx::query(
        r#"
        INSERT INTO readiness_evidence_audits (
            event_kind, country_code, actor_type, actor_ref, outcome, correlation_id, metadata_json
        ) VALUES (
            'country_promotion_rejected', 'DE', 'platform_admin', 'admin:1', 'rejected', $1,
            '{"nested": {"email": "pii@example.com"}}'::jsonb
        )
        "#,
    )
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap_err()
    .to_string()
    .contains("READINESS_AUDIT_PII_OR_SECRET_FORBIDDEN"));

    // All promotion negative & valid-rollback cases inside a single rollback-only transaction
    let mut tx = pool.begin().await.unwrap();
    let de_ap = insert_synthetic_a6b_approval_in_tx(&mut tx, "DE").await;

    // Case 5: 6 of 7 gates (missing Gate 7) -> REJECTED
    let mut six_gate_ids = Vec::new();
    for (idx, (gate_id, domain_id, reviewer_role)) in
        common::SEVEN_SYNTHETIC_GATES[..6].iter().enumerate()
    {
        let ev_id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO readiness_evidence_records (
                id, evidence_code, readiness_scope, store_id, domain_id, country_code,
                gate_id, evidence_kind, status, reviewer_role, reviewer_identifier,
                artifact_uri_or_ref, artifact_sha256, verified_at, expires_at
            ) VALUES (
                $1, $2, 'platform_country', NULL, $3, 'DE',
                $4, 'country_promotion_gate', 'verified', $5, 'synth_reviewer',
                'synthetic://de/gate', $6, now() - interval '2 minutes', now() + interval '180 days'
            )
            "#,
        )
        .bind(ev_id)
        .bind(format!("DE-6OF7-G{}", idx + 1))
        .bind(*domain_id)
        .bind(*gate_id)
        .bind(*reviewer_role)
        .bind(format!("{:064x}", idx + 1))
        .execute(&mut *tx)
        .await
        .unwrap();
        six_gate_ids.push(ev_id);
    }

    // Duplicate Gate 1 active verified row -> REJECTED by partial unique index
    sqlx::query("SAVEPOINT sp_dup_gate")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, store_id, domain_id, country_code,
            gate_id, evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at
        ) VALUES (
            'DE-DUP-G1', 'platform_country', NULL, 'domain_02_country_sanctions', 'DE',
            'sanctions_and_export_clearance', 'country_promotion_gate', 'verified',
            'independent_sanctions_counsel', 'synth_reviewer',
            'synthetic://de/g1-dup', repeat('9', 64), now() - interval '1 minute', now() + interval '180 days'
        )
        "#,
    )
    .execute(&mut *tx)
    .await
    .is_err());
    sqlx::query("ROLLBACK TO SAVEPOINT sp_dup_gate")
        .execute(&mut *tx)
        .await
        .unwrap();

    // 6 of 7 gates -> promotion REJECTED
    sqlx::query("SAVEPOINT sp_6of7")
        .execute(&mut *tx)
        .await
        .unwrap();
    let err_6of7 = sqlx::query(
        "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'SYNTH-DE' WHERE country_code = 'DE'",
    )
    .bind(de_ap)
    .execute(&mut *tx)
    .await
    .unwrap_err();
    assert!(err_6of7
        .to_string()
        .contains("COUNTRY_PROMOTION_INCOMPLETE_EVIDENCE"));
    sqlx::query("ROLLBACK TO SAVEPOINT sp_6of7")
        .execute(&mut *tx)
        .await
        .unwrap();

    // Case 6: 7th gate in `pending` (or `conditional`) status -> promotion REJECTED
    sqlx::query("SAVEPOINT sp_pending_g7")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, store_id, domain_id, country_code,
            gate_id, evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref
        ) VALUES (
            'DE-G7-PENDING', 'platform_country', NULL, 'domain_10_security_operations', 'DE',
            'security_and_operational_readiness', 'country_promotion_gate', 'pending',
            'independent_pentest_provider', 'pentest_firm', 'synthetic://de/g7-pending'
        )
        "#,
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    assert!(sqlx::query(
        "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'SYNTH-DE' WHERE country_code = 'DE'",
    )
    .bind(de_ap)
    .execute(&mut *tx)
    .await
    .is_err());
    sqlx::query("ROLLBACK TO SAVEPOINT sp_pending_g7")
        .execute(&mut *tx)
        .await
        .unwrap();

    // Case 7: 7th gate already EXPIRED (`expires_at <= now()`) -> promotion REJECTED
    sqlx::query("SAVEPOINT sp_expired_g7")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, store_id, domain_id, country_code,
            gate_id, evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at
        ) VALUES (
            'DE-G7-EXPIRED', 'platform_country', NULL, 'domain_10_security_operations', 'DE',
            'security_and_operational_readiness', 'country_promotion_gate', 'verified',
            'independent_pentest_provider', 'pentest_firm', 'synthetic://de/g7-exp',
            repeat('7', 64), now() - interval '30 days', now() - interval '1 minute'
        )
        "#,
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    assert!(sqlx::query(
        "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'SYNTH-DE' WHERE country_code = 'DE'",
    )
    .bind(de_ap)
    .execute(&mut *tx)
    .await
    .is_err());
    sqlx::query("ROLLBACK TO SAVEPOINT sp_expired_g7")
        .execute(&mut *tx)
        .await
        .unwrap();

    // Add valid unexpired 7th gate for DE
    let g7_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            id, evidence_code, readiness_scope, store_id, domain_id, country_code,
            gate_id, evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at
        ) VALUES (
            $1, 'DE-G7-VALID', 'platform_country', NULL, 'domain_10_security_operations', 'DE',
            'security_and_operational_readiness', 'country_promotion_gate', 'verified',
            'independent_pentest_provider', 'pentest_firm', 'synthetic://de/g7-valid',
            repeat('7', 64), now() - interval '2 minutes', now() + interval '180 days'
        )
        "#,
    )
    .bind(g7_id)
    .execute(&mut *tx)
    .await
    .unwrap();

    // Case 8: Cross-country mismatch (using DE's 7 gates + GB approval to promote GB) -> REJECTED
    sqlx::query("SAVEPOINT sp_cross_country_gb")
        .execute(&mut *tx)
        .await
        .unwrap();
    let gb_ap = insert_synthetic_a6b_approval_in_tx(&mut tx, "GB").await;
    assert!(sqlx::query(
        "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'SYNTH-GB' WHERE country_code = 'GB'",
    )
    .bind(gb_ap)
    .execute(&mut *tx)
    .await
    .is_err());
    sqlx::query("ROLLBACK TO SAVEPOINT sp_cross_country_gb")
        .execute(&mut *tx)
        .await
        .unwrap();

    // Case 9: Non-implication — A4 Option A or A6-A approval cannot promote DE -> REJECTED
    for (label, seeded_id) in [
        ("A4", "00000018-0000-4000-8000-000000000002"),
        ("A6-A", "00000018-0000-4000-8000-000000000005"),
    ] {
        sqlx::query("SAVEPOINT sp_wrong_ap")
            .execute(&mut *tx)
            .await
            .unwrap();
        let err = sqlx::query(
            "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1::uuid, owner_authorization_ref = $2 WHERE country_code = 'DE'",
        )
        .bind(seeded_id)
        .bind(label)
        .execute(&mut *tx)
        .await
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("COUNTRY_PROMOTION_INVALID_OWNER_APPROVAL"),
            "{label} must not authorize country promotion: {err}"
        );
        sqlx::query("ROLLBACK TO SAVEPOINT sp_wrong_ap")
            .execute(&mut *tx)
            .await
            .unwrap();
    }

    // Case 10: Active platform_hard_blocks row blocks DE promotion -> REJECTED
    sqlx::query("SAVEPOINT sp_hard_block")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO platform_hard_blocks (country_code, reason_code, policy_source, active) VALUES ('DE', 'SYNTH_SANCTIONS_BLOCK', 'test', true)",
    )
    .execute(&mut *tx)
    .await
    .unwrap();
    let hb_err = sqlx::query(
        "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'SYNTH-DE' WHERE country_code = 'DE'",
    )
    .bind(de_ap)
    .execute(&mut *tx)
    .await
    .unwrap_err();
    assert!(hb_err
        .to_string()
        .contains("COUNTRY_PROMOTION_BLOCKED_BY_HARD_BLOCK"));
    sqlx::query("ROLLBACK TO SAVEPOINT sp_hard_block")
        .execute(&mut *tx)
        .await
        .unwrap();

    // Case 11: Revoked A6-B approval blocks DE promotion -> REJECTED
    sqlx::query("SAVEPOINT sp_revoked_ap")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(
        r#"
        INSERT INTO owner_approval_records (
            decision_id, auth_id, country_code, scope_code, event_kind, status,
            approver_ref, source_doc_path, source_commit_sha, source_doc_sha256, supersedes_record_id
        ) VALUES (
            'A6-B', NULL, 'DE', 'platform_country_commercial_activation',
            'revoked', 'revoked', 'synthetic_test', 'tests/fixture.md',
            '0000000000000000000000000000000000000000',
            '0000000000000000000000000000000000000000000000000000000000000000',
            $1
        )
        "#,
    )
    .bind(de_ap)
    .execute(&mut *tx)
    .await
    .unwrap();
    let rev_ap_err = sqlx::query(
        "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'SYNTH-DE' WHERE country_code = 'DE'",
    )
    .bind(de_ap)
    .execute(&mut *tx)
    .await
    .unwrap_err();
    assert!(rev_ap_err
        .to_string()
        .contains("COUNTRY_PROMOTION_APPROVAL_SUPERSEDED_OR_REVOKED"));
    sqlx::query("ROLLBACK TO SAVEPOINT sp_revoked_ap")
        .execute(&mut *tx)
        .await
        .unwrap();

    // Case 12: Valid synthetic promotion SUCCEEDS inside rollback-only transaction!
    sqlx::query(
        "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'SYNTH-DE-A6B', policy_source = 'synthetic_rollback_only' WHERE country_code = 'DE'",
    )
    .bind(de_ap)
    .execute(&mut *tx)
    .await
    .expect("valid 7-gate + A6-B promotion must succeed");

    // Verify immediate read-only validity == TRUE now and FALSE after expiry (now + 400 days)
    // AND ZERO audit rows written by read-only validity checks!
    let (audits_before_reads, valid_now, valid_after_expiry): (i64, bool, bool) = sqlx::query_as(
        r#"
        SELECT
            (SELECT COUNT(*) FROM readiness_evidence_audits),
            is_platform_country_evidence_currently_valid('DE', now()),
            is_platform_country_evidence_currently_valid('DE', now() + interval '400 days')
        "#,
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(valid_now, "promoted DE must be currently valid");
    assert!(
        !valid_after_expiry,
        "promoted DE must immediately cease to be valid once evidence expires"
    );

    // MarketAccessPolicyEngine via PgMarketAccessRepository ALLOWS DE while evidence is valid
    let dec_valid = PgMarketAccessRepository::evaluate_items_in_tx(
        &mut tx,
        StoreScopeGuard::new(store_id),
        "DE",
        None,
        &[],
        &BTreeSet::new(),
        true,
        "trace-de-valid",
        None,
    )
    .await
    .unwrap();
    assert!(dec_valid.outcome.is_permitted());

    let (audits_after_reads,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM readiness_evidence_audits")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert_eq!(
        audits_before_reads, audits_after_reads,
        "Read-only evaluation must write ZERO readiness_evidence_audits rows"
    );

    // Section 4.6: Revoking Gate 7 AFTER promotion IMMEDIATELY fails closed both SQL validity
    // AND PgMarketAccessRepository::evaluate_items_in_tx WITHOUT any background job!
    sqlx::query("UPDATE readiness_evidence_records SET status = 'revoked', revoked_at = now() WHERE id = $1")
        .bind(g7_id)
        .execute(&mut *tx)
        .await
        .expect("revoke Gate 7 after promotion");

    let (valid_after_revoke,): (bool,) =
        sqlx::query_as("SELECT is_platform_country_evidence_currently_valid('DE', now())")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
    assert!(
        !valid_after_revoke,
        "revoking Gate 7 must immediately invalidate supported DE"
    );

    let dec_after_revoke = PgMarketAccessRepository::evaluate_items_in_tx(
        &mut tx,
        StoreScopeGuard::new(store_id),
        "DE",
        None,
        &[],
        &BTreeSet::new(),
        true,
        "trace-de-after-revoke",
        None,
    )
    .await
    .unwrap();
    assert!(
        !dec_after_revoke.outcome.is_permitted(),
        "MarketAccessPolicyEngine must NOT trust stale supported DE after Gate 7 revocation: {:?}",
        dec_after_revoke
    );

    // ROLLBACK synthetic promotion transaction and verify persistent COUNTRIES_MARKED_SUPPORTED == 0!
    tx.rollback().await.unwrap();
    let (persistent_supported,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        persistent_supported, 0,
        "COUNTRIES_MARKED_SUPPORTED must remain 0 after rollback-only synthetic test"
    );

    drop_isolated_db(&db_name, pool).await;
}

#[tokio::test]
async fn p5_12g_01_concurrent_governance_serialization_six_race_scenarios() {
    let (db_name, pool) = create_isolated_db("fq_p512g01_conc").await;
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .unwrap();

    // Helper: seed 7 valid gates + 1 A6-B approval for a given country (country remains pending_review)
    async fn seed_ready_candidate(pool: &PgPool, cc: &str) -> (Uuid, Vec<Uuid>) {
        let mut tx = pool.begin().await.unwrap();
        let ap_id = insert_synthetic_a6b_approval_in_tx(&mut tx, cc).await;
        let gate_ids = insert_seven_valid_gates_in_tx(&mut tx, cc).await;
        tx.commit().await.unwrap();
        (ap_id, gate_ids)
    }

    // -------------------------------------------------------------------------
    // Race 1: Country promotion vs. evidence revocation
    // -------------------------------------------------------------------------
    {
        let (ap_id, gate_ids) = seed_ready_candidate(&pool, "DE").await;
        let barrier = Arc::new(Barrier::new(2));

        let p1 = pool.clone();
        let b1 = barrier.clone();
        let g2 = gate_ids[1];
        let revoker = tokio::spawn(async move {
            let mut tx = p1.begin().await.unwrap();
            // Acquires unified governance advisory lock via BEFORE STATEMENT trigger on readiness_evidence_records
            sqlx::query("UPDATE readiness_evidence_records SET status = 'revoked', revoked_at = now() WHERE id = $1")
                .bind(g2)
                .execute(&mut *tx)
                .await
                .unwrap();
            b1.wait().await;
            tokio::time::sleep(Duration::from_millis(80)).await;
            tx.commit().await.unwrap();
        });

        let p2 = pool.clone();
        let b2 = barrier.clone();
        let promoter = tokio::spawn(async move {
            b2.wait().await;
            // Must block on advisory lock until revoker commits, then FAIL CLOSED!
            sqlx::query(
                "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'RACE-DE' WHERE country_code = 'DE'",
            )
            .bind(ap_id)
            .execute(&p2)
            .await
        });

        let (r1, r2) = tokio::join!(revoker, promoter);
        r1.unwrap();
        let promo_res = r2.unwrap();
        assert!(
            promo_res.is_err(),
            "Concurrent promotion MUST fail closed when evidence is revoked"
        );
    }

    // -------------------------------------------------------------------------
    // Race 2: Country promotion vs. evidence supersession (without replacement)
    // -------------------------------------------------------------------------
    {
        let (ap_id, gate_ids) = seed_ready_candidate(&pool, "FR").await;
        let barrier = Arc::new(Barrier::new(2));

        let p1 = pool.clone();
        let b1 = barrier.clone();
        let g3 = gate_ids[2];
        let superseder = tokio::spawn(async move {
            let mut tx = p1.begin().await.unwrap();
            sqlx::query("UPDATE readiness_evidence_records SET status = 'superseded', superseded_at = now() WHERE id = $1")
                .bind(g3)
                .execute(&mut *tx)
                .await
                .unwrap();
            b1.wait().await;
            tokio::time::sleep(Duration::from_millis(80)).await;
            tx.commit().await.unwrap();
        });

        let p2 = pool.clone();
        let b2 = barrier.clone();
        let promoter = tokio::spawn(async move {
            b2.wait().await;
            sqlx::query(
                "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'RACE-FR' WHERE country_code = 'FR'",
            )
            .bind(ap_id)
            .execute(&p2)
            .await
        });

        let (r1, r2) = tokio::join!(superseder, promoter);
        r1.unwrap();
        assert!(
            r2.unwrap().is_err(),
            "Concurrent promotion MUST fail closed when evidence is superseded without replacement"
        );
    }

    // -------------------------------------------------------------------------
    // Race 3: Country promotion vs. approval supersession/revocation
    // -------------------------------------------------------------------------
    {
        let (ap_id, _gate_ids) = seed_ready_candidate(&pool, "GB").await;
        let barrier = Arc::new(Barrier::new(2));

        let p1 = pool.clone();
        let b1 = barrier.clone();
        let ap_revoker = tokio::spawn(async move {
            let mut tx = p1.begin().await.unwrap();
            sqlx::query(
                r#"
                INSERT INTO owner_approval_records (
                    decision_id, auth_id, country_code, scope_code, event_kind, status,
                    approver_ref, source_doc_path, source_commit_sha, source_doc_sha256, supersedes_record_id
                ) VALUES (
                    'A6-B', NULL, 'GB', 'platform_country_commercial_activation',
                    'revoked', 'revoked', 'synthetic_race', 'tests/race.md',
                    '0000000000000000000000000000000000000000',
                    '0000000000000000000000000000000000000000000000000000000000000000',
                    $1
                )
                "#,
            )
            .bind(ap_id)
            .execute(&mut *tx)
            .await
            .unwrap();
            b1.wait().await;
            tokio::time::sleep(Duration::from_millis(80)).await;
            tx.commit().await.unwrap();
        });

        let p2 = pool.clone();
        let b2 = barrier.clone();
        let promoter = tokio::spawn(async move {
            b2.wait().await;
            sqlx::query(
                "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'RACE-GB' WHERE country_code = 'GB'",
            )
            .bind(ap_id)
            .execute(&p2)
            .await
        });

        let (r1, r2) = tokio::join!(ap_revoker, promoter);
        r1.unwrap();
        assert!(
            r2.unwrap().is_err(),
            "Concurrent promotion MUST fail closed when A6-B approval is revoked"
        );
    }

    // -------------------------------------------------------------------------
    // Race 4: Country promotion vs. platform hard-block insertion
    // -------------------------------------------------------------------------
    {
        let (ap_id, _gate_ids) = seed_ready_candidate(&pool, "JP").await;
        let barrier = Arc::new(Barrier::new(2));

        let p1 = pool.clone();
        let b1 = barrier.clone();
        let blocker = tokio::spawn(async move {
            let mut tx = p1.begin().await.unwrap();
            sqlx::query(
                "INSERT INTO platform_hard_blocks (country_code, reason_code, policy_source, active) VALUES ('JP', 'RACE_HARD_BLOCK', 'test_race', true)",
            )
            .execute(&mut *tx)
            .await
            .unwrap();
            b1.wait().await;
            tokio::time::sleep(Duration::from_millis(80)).await;
            tx.commit().await.unwrap();
        });

        let p2 = pool.clone();
        let b2 = barrier.clone();
        let promoter = tokio::spawn(async move {
            b2.wait().await;
            sqlx::query(
                "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'RACE-JP' WHERE country_code = 'JP'",
            )
            .bind(ap_id)
            .execute(&p2)
            .await
        });

        let (r1, r2) = tokio::join!(blocker, promoter);
        r1.unwrap();
        assert!(
            r2.unwrap().is_err(),
            "Concurrent promotion MUST fail closed when hard block is inserted"
        );
    }

    // -------------------------------------------------------------------------
    // Race 5: Two simultaneous country promotions (serialized, zero deadlocks)
    // -------------------------------------------------------------------------
    {
        let (ap_id, _gate_ids) = seed_ready_candidate(&pool, "SG").await;
        let barrier = Arc::new(Barrier::new(2));

        let p1 = pool.clone();
        let b1 = barrier.clone();
        let t1 = tokio::spawn(async move {
            b1.wait().await;
            sqlx::query(
                "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'RACE-SG-1' WHERE country_code = 'SG'",
            )
            .bind(ap_id)
            .execute(&p1)
            .await
        });

        let p2 = pool.clone();
        let b2 = barrier.clone();
        let t2 = tokio::spawn(async move {
            b2.wait().await;
            sqlx::query(
                "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'RACE-SG-2' WHERE country_code = 'SG'",
            )
            .bind(ap_id)
            .execute(&p2)
            .await
        });

        let (r1, r2) = tokio::join!(t1, t2);
        assert!(r1.unwrap().is_ok());
        assert!(r2.unwrap().is_ok());
        let (sg_valid,): (bool,) =
            sqlx::query_as("SELECT is_platform_country_evidence_currently_valid('SG', now())")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert!(sg_valid);
        // Reset SG back to pending_review inside this disposable test DB
        sqlx::query("UPDATE platform_country_readiness SET readiness_state = 'pending_review', owner_approval_id = NULL, owner_authorization_ref = NULL WHERE country_code = 'SG'")
            .execute(&pool)
            .await
            .unwrap();
    }

    // -------------------------------------------------------------------------
    // Race 6: Two simultaneous evidence replacements (exactly one succeeds, zero forks)
    // -------------------------------------------------------------------------
    {
        let (_ap_id, gate_ids) = seed_ready_candidate(&pool, "CA").await;
        let old_g1 = gate_ids[0];
        let barrier = Arc::new(Barrier::new(2));

        let run_replace = |p: PgPool, b: Arc<Barrier>, tag: &'static str| {
            tokio::spawn(async move {
                b.wait().await;
                let mut tx = p.begin().await?;
                sqlx::query("UPDATE readiness_evidence_records SET status = 'superseded', superseded_at = now() WHERE id = $1")
                    .bind(old_g1)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(
                    r#"
                    INSERT INTO readiness_evidence_records (
                        evidence_code, readiness_scope, store_id, domain_id, country_code,
                        gate_id, evidence_kind, status, reviewer_role, reviewer_identifier,
                        artifact_uri_or_ref, artifact_sha256, verified_at, expires_at, supersedes_evidence_id
                    ) VALUES (
                        $1, 'platform_country', NULL, 'domain_02_country_sanctions', 'CA',
                        'sanctions_and_export_clearance', 'country_promotion_gate', 'verified',
                        'independent_sanctions_counsel', 'synth_counsel_v2',
                        'synthetic://ca/g1-v2', repeat('e', 64),
                        now() - interval '1 minute', now() + interval '180 days', $2
                    )
                    "#,
                )
                .bind(format!("CA-G1-REPLACE-{tag}"))
                .bind(old_g1)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                Ok::<(), sqlx::Error>(())
            })
        };

        let (r1, r2) = tokio::join!(
            run_replace(pool.clone(), barrier.clone(), "A"),
            run_replace(pool.clone(), barrier.clone(), "B"),
        );
        let ok1 = r1.unwrap().is_ok();
        let ok2 = r2.unwrap().is_ok();
        assert_ne!(
            ok1, ok2,
            "Exactly ONE of two simultaneous replacements must succeed (ok1={ok1}, ok2={ok2})"
        );

        let (children_cnt, active_g1_cnt): (i64, i64) = sqlx::query_as(
            r#"
            SELECT
                (SELECT COUNT(*) FROM readiness_evidence_records WHERE supersedes_evidence_id = $1),
                (SELECT COUNT(*) FROM readiness_evidence_records WHERE country_code = 'CA' AND gate_id = 'sanctions_and_export_clearance' AND status = 'verified')
            "#,
        )
        .bind(old_g1)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(children_cnt, 1, "Zero supersession forks permitted");
        assert_eq!(active_g1_cnt, 1, "Exactly one active verified replacement");
    }

    // Verify ZERO countries remain supported in disposable DB
    let (supported_final,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(supported_final, 0);

    drop_isolated_db(&db_name, pool).await;
}

#[tokio::test]
async fn p5_12g_01_r1_country_code_immutability_and_full_column_promotion_revalidation() {
    let (db_name, pool) = create_isolated_db("fq_p512g01_r1_cc").await;
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .unwrap();

    let mut tx = pool.begin().await.unwrap();
    let de_ap = insert_synthetic_a6b_approval_in_tx(&mut tx, "DE").await;
    let de_gates = insert_seven_valid_gates_in_tx(&mut tx, "DE").await;

    // 1. Valid rollback-only promotion of DE
    sqlx::query(
        "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'SYNTH-DE-R1', policy_source = 'synthetic_r1_rollback_only' WHERE country_code = 'DE'",
    )
    .bind(de_ap)
    .execute(&mut *tx)
    .await
    .expect("valid synthetic promotion of DE must succeed");

    // 2. Attempt direct SQL country_code reassignment DE -> FR (must fail closed via immutable trigger)
    sqlx::query("SAVEPOINT sp_reassign_fr")
        .execute(&mut *tx)
        .await
        .unwrap();
    let reassign_err = sqlx::query(
        "UPDATE platform_country_readiness SET country_code = 'FR' WHERE country_code = 'DE'",
    )
    .execute(&mut *tx)
    .await
    .unwrap_err();
    assert!(
        reassign_err
            .to_string()
            .contains("PLATFORM_COUNTRY_READINESS_CODE_IMMUTABLE"),
        "expected PLATFORM_COUNTRY_READINESS_CODE_IMMUTABLE, got: {reassign_err}"
    );
    sqlx::query("ROLLBACK TO SAVEPOINT sp_reassign_fr")
        .execute(&mut *tx)
        .await
        .unwrap();

    // Verify original DE remains supported, FR remains pending_review, and zero FR promotion audits exist
    let (de_state, fr_state, fr_promo_audits): (String, String, i64) = sqlx::query_as(
        r#"
        SELECT
            (SELECT readiness_state FROM platform_country_readiness WHERE country_code = 'DE'),
            (SELECT readiness_state FROM platform_country_readiness WHERE country_code = 'FR'),
            (SELECT COUNT(*) FROM readiness_evidence_audits WHERE country_code = 'FR' AND event_kind = 'country_promotion_succeeded')
        "#,
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(de_state, "supported");
    assert_eq!(fr_state, "pending_review");
    assert_eq!(fr_promo_audits, 0);

    // 3. Defense-in-depth: revoke Gate 7 for DE, then attempt an unrelated column update (`notes`)
    //    on the still-supported row -> MUST be caught by full-row BEFORE UPDATE trigger!
    sqlx::query(
        "UPDATE readiness_evidence_records SET status = 'revoked', revoked_at = now() WHERE id = $1",
    )
    .bind(de_gates[6])
    .execute(&mut *tx)
    .await
    .unwrap();

    sqlx::query("SAVEPOINT sp_notes_bypass")
        .execute(&mut *tx)
        .await
        .unwrap();
    let notes_err = sqlx::query(
        "UPDATE platform_country_readiness SET notes = 'unrelated column update' WHERE country_code = 'DE'",
    )
    .execute(&mut *tx)
    .await
    .unwrap_err();
    assert!(
        notes_err
            .to_string()
            .contains("COUNTRY_PROMOTION_INCOMPLETE_EVIDENCE"),
        "expected full-row revalidation on supported row, got: {notes_err}"
    );
    sqlx::query("ROLLBACK TO SAVEPOINT sp_notes_bypass")
        .execute(&mut *tx)
        .await
        .unwrap();

    // Roll back all synthetic promotion data and verify persistent COUNTRIES_MARKED_SUPPORTED = 0
    tx.rollback().await.unwrap();
    let (persistent_supported,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(persistent_supported, 0);

    drop_isolated_db(&db_name, pool).await;
}

#[tokio::test]
async fn p5_12g_01_r1_canonical_action_semantics_and_provenance_enforcement() {
    let (db_name, pool) = create_isolated_db("fq_p512g01_r1_act").await;
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .unwrap();

    let mut tx = pool.begin().await.unwrap();
    let _de_gates = insert_seven_valid_gates_in_tx(&mut tx, "DE").await;

    // Helper: insert custom A6-B approval with specified permitted/prohibited JSON arrays & country
    async fn insert_custom_a6b(
        tx: &mut Transaction<'_, Postgres>,
        country: &str,
        permitted_json: &str,
        prohibited_json: &str,
        expires_offset: &str,
    ) -> Result<Uuid, sqlx::Error> {
        let id = Uuid::new_v4();
        sqlx::query(&format!(
            r#"
            INSERT INTO owner_approval_records (
                id, decision_id, auth_id, country_code, scope_code, event_kind, status,
                permitted_actions_json, prohibited_actions_json,
                approver_ref, approved_on, approved_at, expires_at,
                source_doc_path, source_commit_sha, source_doc_sha256
            ) VALUES (
                $1, 'A6-B', NULL, $2, 'platform_country_commercial_activation',
                'owner_approval_recorded', 'owner_approved',
                $3::jsonb, $4::jsonb,
                'synthetic_test_harness:action_check',
                (now() AT TIME ZONE 'UTC')::date - 1,
                NULL,
                now() + interval '{expires_offset}',
                'tests/synthetic_action_fixture.md',
                '0000000000000000000000000000000000000000',
                '0000000000000000000000000000000000000000000000000000000000000000'
            )
            "#
        ))
        .bind(id)
        .bind(country)
        .bind(permitted_json)
        .bind(prohibited_json)
        .execute(&mut **tx)
        .await?;
        Ok(id)
    }

    // 1. Empty permitted_actions_json -> REJECTED by both promotion trigger & read-only function
    sqlx::query("SAVEPOINT sp_empty_act")
        .execute(&mut *tx)
        .await
        .unwrap();
    let ap_empty = insert_custom_a6b(&mut tx, "DE", "[]", "[]", "30 days")
        .await
        .unwrap();
    let (fn_empty,): (bool,) = sqlx::query_as(
        "SELECT is_owner_approval_authorized_for_country_promotion($1, 'DE', now())",
    )
    .bind(ap_empty)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(!fn_empty);
    let err_empty = sqlx::query(
        "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'ACT-1' WHERE country_code = 'DE'",
    )
    .bind(ap_empty)
    .execute(&mut *tx)
    .await
    .unwrap_err();
    assert!(err_empty
        .to_string()
        .contains("COUNTRY_PROMOTION_ACTION_NOT_PERMITTED"));
    sqlx::query("ROLLBACK TO SAVEPOINT sp_empty_act")
        .execute(&mut *tx)
        .await
        .unwrap();

    // 2. Unrelated permission (missing `platform_country_promote_supported`) -> REJECTED
    sqlx::query("SAVEPOINT sp_unrelated_act")
        .execute(&mut *tx)
        .await
        .unwrap();
    let ap_unrel = insert_custom_a6b(
        &mut tx,
        "DE",
        r#"["read_only_market_audit"]"#,
        "[]",
        "30 days",
    )
    .await
    .unwrap();
    let (fn_unrel,): (bool,) = sqlx::query_as(
        "SELECT is_owner_approval_authorized_for_country_promotion($1, 'DE', now())",
    )
    .bind(ap_unrel)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(!fn_unrel);
    let err_unrel = sqlx::query(
        "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'ACT-2' WHERE country_code = 'DE'",
    )
    .bind(ap_unrel)
    .execute(&mut *tx)
    .await
    .unwrap_err();
    assert!(err_unrel
        .to_string()
        .contains("COUNTRY_PROMOTION_ACTION_NOT_PERMITTED"));
    sqlx::query("ROLLBACK TO SAVEPOINT sp_unrelated_act")
        .execute(&mut *tx)
        .await
        .unwrap();

    // 3a. Contradictory approval (canonical action in BOTH permitted and prohibited) -> INSERT REJECTED
    sqlx::query("SAVEPOINT sp_contradict")
        .execute(&mut *tx)
        .await
        .unwrap();
    let err_contra = insert_custom_a6b(
        &mut tx,
        "DE",
        r#"["platform_country_promote_supported"]"#,
        r#"["platform_country_promote_supported"]"#,
        "30 days",
    )
    .await
    .unwrap_err();
    assert!(err_contra
        .to_string()
        .contains("OWNER_APPROVAL_CONTRADICTORY_ACTION_SCOPE"));
    sqlx::query("ROLLBACK TO SAVEPOINT sp_contradict")
        .execute(&mut *tx)
        .await
        .unwrap();

    // 3b. Canonical action explicitly in prohibited_actions_json -> REJECTED
    sqlx::query("SAVEPOINT sp_prohibited")
        .execute(&mut *tx)
        .await
        .unwrap();
    let ap_proh = insert_custom_a6b(
        &mut tx,
        "DE",
        r#"["read_only_market_audit"]"#,
        r#"["platform_country_promote_supported"]"#,
        "30 days",
    )
    .await
    .unwrap();
    let (fn_proh,): (bool,) = sqlx::query_as(
        "SELECT is_owner_approval_authorized_for_country_promotion($1, 'DE', now())",
    )
    .bind(ap_proh)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(!fn_proh);
    let err_proh = sqlx::query(
        "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'ACT-3' WHERE country_code = 'DE'",
    )
    .bind(ap_proh)
    .execute(&mut *tx)
    .await
    .unwrap_err();
    assert!(err_proh
        .to_string()
        .contains("COUNTRY_PROMOTION_ACTION_PROHIBITED"));
    sqlx::query("ROLLBACK TO SAVEPOINT sp_prohibited")
        .execute(&mut *tx)
        .await
        .unwrap();

    // 4. Wrong-country action scope (GB approval carrying canonical action applied to DE) -> REJECTED
    sqlx::query("SAVEPOINT sp_wrong_country")
        .execute(&mut *tx)
        .await
        .unwrap();
    let ap_gb = insert_custom_a6b(
        &mut tx,
        "GB",
        r#"["platform_country_promote_supported"]"#,
        "[]",
        "30 days",
    )
    .await
    .unwrap();
    let (fn_gb_for_de,): (bool,) = sqlx::query_as(
        "SELECT is_owner_approval_authorized_for_country_promotion($1, 'DE', now())",
    )
    .bind(ap_gb)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(!fn_gb_for_de);
    assert!(sqlx::query(
        "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'ACT-4' WHERE country_code = 'DE'",
    )
    .bind(ap_gb)
    .execute(&mut *tx)
    .await
    .is_err());
    sqlx::query("ROLLBACK TO SAVEPOINT sp_wrong_country")
        .execute(&mut *tx)
        .await
        .unwrap();

    // 5. Wrong decision ID (seeded A4 Option A and A6-A) -> REJECTED by both function and trigger
    for seeded_id in [
        "00000018-0000-4000-8000-000000000002",
        "00000018-0000-4000-8000-000000000005",
    ] {
        let (fn_wrong_dec,): (bool,) = sqlx::query_as(
            "SELECT is_owner_approval_authorized_for_country_promotion($1::uuid, 'DE', now())",
        )
        .bind(seeded_id)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert!(!fn_wrong_dec);
    }

    // 6. Expired A6-B approval carrying canonical action -> REJECTED
    sqlx::query("SAVEPOINT sp_expired_ap")
        .execute(&mut *tx)
        .await
        .unwrap();
    let ap_exp = insert_custom_a6b(
        &mut tx,
        "DE",
        r#"["platform_country_promote_supported"]"#,
        "[]",
        "-1 minute",
    )
    .await
    .unwrap();
    let (fn_exp,): (bool,) = sqlx::query_as(
        "SELECT is_owner_approval_authorized_for_country_promotion($1, 'DE', now())",
    )
    .bind(ap_exp)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(!fn_exp);
    assert!(sqlx::query(
        "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'ACT-6' WHERE country_code = 'DE'",
    )
    .bind(ap_exp)
    .execute(&mut *tx)
    .await
    .is_err());
    sqlx::query("ROLLBACK TO SAVEPOINT sp_expired_ap")
        .execute(&mut *tx)
        .await
        .unwrap();

    // 7. Exact country-scoped A6-B approval carrying canonical action -> accepted in rollback-only test
    let ap_valid = insert_custom_a6b(
        &mut tx,
        "DE",
        r#"["platform_country_promote_supported"]"#,
        r#"["production_commercial_activation"]"#,
        "90 days",
    )
    .await
    .unwrap();
    let (fn_valid,): (bool,) = sqlx::query_as(
        "SELECT is_owner_approval_authorized_for_country_promotion($1, 'DE', now())",
    )
    .bind(ap_valid)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(fn_valid);

    sqlx::query(
        "UPDATE platform_country_readiness SET readiness_state = 'supported', owner_approval_id = $1, owner_authorization_ref = 'SYNTH-DE-CANONICAL', policy_source = 'synthetic_r1_action_test' WHERE country_code = 'DE'",
    )
    .bind(ap_valid)
    .execute(&mut *tx)
    .await
    .expect("exact canonical A6-B action must succeed in rollback-only test");

    let (currently_valid, audit_cnt): (bool, i64) = sqlx::query_as(
        r#"
        SELECT
            is_platform_country_evidence_currently_valid('DE', now()),
            (SELECT COUNT(*) FROM readiness_evidence_audits WHERE country_code = 'DE' AND owner_approval_id = $1 AND event_kind = 'country_promotion_succeeded')
        "#,
    )
    .bind(ap_valid)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert!(currently_valid);
    assert_eq!(audit_cnt, 1);

    tx.rollback().await.unwrap();
    let (persistent_supported,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(persistent_supported, 0);

    drop_isolated_db(&db_name, pool).await;
}

#[tokio::test]
async fn p5_12g_01_r1_least_privilege_runtime_vs_projection_role_enforcement() {
    let (db_name, pool) = create_isolated_db("fq_p512g01_r1_acl").await;
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .unwrap();

    let suffix = &Uuid::new_v4().simple().to_string()[..12];
    let rt_user = format!("fq_rt_{suffix}");
    let proj_user = format!("fq_proj_{suffix}");
    let test_pass = format!("p512g01r1_{suffix}");

    // Provision disposable non-superuser runtime & owner-projection login roles
    sqlx::raw_sql(&format!(
        r#"
        CREATE ROLE {rt_user} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION INHERIT PASSWORD '{test_pass}';
        GRANT CONNECT ON DATABASE "{db_name}" TO {rt_user};
        GRANT ferqora_runtime_role TO {rt_user};

        CREATE ROLE {proj_user} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION INHERIT PASSWORD '{test_pass}';
        GRANT CONNECT ON DATABASE "{db_name}" TO {proj_user};
        GRANT ferqora_owner_projection_role TO {proj_user};
        "#
    ))
    .execute(&pool)
    .await
    .expect("create disposable least-privilege test roles");

    let base = base_db_url();
    let host_part = base
        .split('@')
        .nth(1)
        .expect("DATABASE_URL must contain @host:port/db")
        .rsplit_once('/')
        .expect("DATABASE_URL must contain /db")
        .0;
    let rt_url = format!("postgres://{rt_user}:{test_pass}@{host_part}/{db_name}");
    let proj_url = format!("postgres://{proj_user}:{test_pass}@{host_part}/{db_name}");

    let rt_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&rt_url)
        .await
        .expect("connect as least-privilege runtime role");
    let proj_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&proj_url)
        .await
        .expect("connect as controlled owner-projection role");

    // 1. Runtime role CAN SELECT owner_approval_records, call read-only validity functions,
    //    and perform normal commerce writes (`stores`).
    let (oa_cnt, valid_de): (i64, bool) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM owner_approval_records), is_platform_country_evidence_currently_valid('DE', now())",
    )
    .fetch_one(&rt_pool)
    .await
    .expect("runtime role must read owner_approval_records and call validity function");
    assert_eq!(oa_cnt, 16);
    assert!(!valid_de);

    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &rt_pool,
        "runtime-role-store",
        "Runtime Role Store",
        CurrencyCode::USD,
    )
    .await
    .expect("runtime role must perform normal commerce writes");
    assert_ne!(store_id.as_uuid(), Uuid::nil());

    // 2. Runtime role CANNOT INSERT, UPDATE, DELETE, or TRUNCATE owner_approval_records (SQLSTATE 42501)
    let rt_ins = sqlx::query(
        r#"
        INSERT INTO owner_approval_records (
            decision_id, auth_id, country_code, scope_code, event_kind, status,
            permitted_actions_json, prohibited_actions_json,
            approver_ref, approved_on, source_doc_path, source_commit_sha, source_doc_sha256
        ) VALUES (
            'A6-B', NULL, 'DE', 'platform_country_commercial_activation',
            'owner_approval_recorded', 'owner_approved',
            '["platform_country_promote_supported"]'::jsonb, '[]'::jsonb,
            'forged_runtime_app', DATE '2026-11-27',
            'forged.md', repeat('a', 40), repeat('b', 64)
        )
        "#,
    )
    .execute(&rt_pool)
    .await
    .unwrap_err();
    assert!(
        rt_ins.to_string().contains("permission denied"),
        "runtime INSERT on owner_approval_records must fail with permission denied, got: {rt_ins}"
    );

    let rt_upd = sqlx::query(
        "UPDATE owner_approval_records SET status = 'owner_approved' WHERE auth_id = 'AUTH-01'",
    )
    .execute(&rt_pool)
    .await
    .unwrap_err();
    assert!(rt_upd.to_string().contains("permission denied"));

    let rt_del = sqlx::query("DELETE FROM owner_approval_records WHERE auth_id = 'AUTH-01'")
        .execute(&rt_pool)
        .await
        .unwrap_err();
    assert!(rt_del.to_string().contains("permission denied"));

    // Runtime role CANNOT tamper with schema_version or delete/mutate audit logs or delete evidence
    assert!(sqlx::query(
        "INSERT INTO schema_version (version, name, checksum_sha256) VALUES (999, 'fake', repeat('0', 64))",
    )
    .execute(&rt_pool)
    .await
    .unwrap_err()
    .to_string()
    .contains("permission denied"));
    assert!(sqlx::query("DELETE FROM readiness_evidence_audits")
        .execute(&rt_pool)
        .await
        .unwrap_err()
        .to_string()
        .contains("permission denied"));
    assert!(sqlx::query("DELETE FROM readiness_evidence_records")
        .execute(&rt_pool)
        .await
        .unwrap_err()
        .to_string()
        .contains("permission denied"));

    // 3. Controlled projection role CAN append a valid owner_approval_records row (with same-tx audit)
    //    inside a rollback-only tx, and STILL CANNOT UPDATE or DELETE!
    let mut proj_tx = proj_pool.begin().await.unwrap();
    let proj_ap_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO owner_approval_records (
            id, decision_id, auth_id, country_code, scope_code, event_kind, status,
            permitted_actions_json, prohibited_actions_json,
            approver_ref, approved_on, source_doc_path, source_commit_sha, source_doc_sha256
        ) VALUES (
            $1, 'A6-B', NULL, 'DE', 'platform_country_commercial_activation',
            'owner_approval_recorded', 'owner_approved',
            '["platform_country_promote_supported"]'::jsonb, '["production_commercial_activation"]'::jsonb,
            'controlled_projection_test', DATE '2026-11-27',
            'tests/controlled_projection.md', repeat('a', 40), repeat('b', 64)
        )
        "#,
    )
    .bind(proj_ap_id)
    .execute(&mut *proj_tx)
    .await
    .expect("controlled projection role must append verified owner approval rows");

    let (proj_audit_cnt,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM readiness_evidence_audits WHERE owner_approval_id = $1",
    )
    .bind(proj_ap_id)
    .fetch_one(&mut *proj_tx)
    .await
    .unwrap();
    assert_eq!(proj_audit_cnt, 1);

    sqlx::query("SAVEPOINT sp_proj_upd")
        .execute(&mut *proj_tx)
        .await
        .unwrap();
    assert!(
        sqlx::query("UPDATE owner_approval_records SET status = 'revoked' WHERE id = $1",)
            .bind(proj_ap_id)
            .execute(&mut *proj_tx)
            .await
            .unwrap_err()
            .to_string()
            .contains("permission denied")
    );
    sqlx::query("ROLLBACK TO SAVEPOINT sp_proj_upd")
        .execute(&mut *proj_tx)
        .await
        .unwrap();
    proj_tx.rollback().await.unwrap();

    rt_pool.close().await;
    proj_pool.close().await;
    drop_isolated_db(&db_name, pool).await;

    // Clean up disposable cluster-level login roles
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_db_url(&base))
        .await
        .unwrap();
    let _ = sqlx::raw_sql(&format!(
        "DROP ROLE IF EXISTS {rt_user}; DROP ROLE IF EXISTS {proj_user};"
    ))
    .execute(&admin)
    .await;
    admin.close().await;
}

#[tokio::test]
async fn p5_12g_01_r2_production_runtime_db_identity_guard_all_cases() {
    let (db_name, pool) = create_isolated_db("fq_p512g01_r2_id").await;
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .unwrap();

    let suffix = &Uuid::new_v4().simple().to_string()[..12];
    let ok_user = format!("fq_r2_ok_{suffix}");
    let proj_user = format!("fq_r2_proj_{suffix}");
    let both_user = format!("fq_r2_both_{suffix}");
    let plain_user = format!("fq_r2_plain_{suffix}");
    let write_oa_user = format!("fq_r2_woa_{suffix}");
    let write_sv_user = format!("fq_r2_wsv_{suffix}");
    let secret_pass = format!("r2secretpass_{suffix}");

    sqlx::raw_sql(&format!(
        r#"
        CREATE ROLE {ok_user} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION INHERIT PASSWORD '{secret_pass}';
        GRANT CONNECT ON DATABASE "{db_name}" TO {ok_user};
        GRANT ferqora_runtime_role TO {ok_user};

        CREATE ROLE {proj_user} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION INHERIT PASSWORD '{secret_pass}';
        GRANT CONNECT ON DATABASE "{db_name}" TO {proj_user};
        GRANT ferqora_owner_projection_role TO {proj_user};

        CREATE ROLE {both_user} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION INHERIT PASSWORD '{secret_pass}';
        GRANT CONNECT ON DATABASE "{db_name}" TO {both_user};
        GRANT ferqora_runtime_role TO {both_user};
        GRANT ferqora_owner_projection_role TO {both_user};

        CREATE ROLE {plain_user} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION INHERIT PASSWORD '{secret_pass}';
        GRANT CONNECT ON DATABASE "{db_name}" TO {plain_user};
        GRANT USAGE ON SCHEMA public TO {plain_user};
        GRANT SELECT ON TABLE owner_approval_records, schema_version TO {plain_user};

        CREATE ROLE {write_oa_user} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION INHERIT PASSWORD '{secret_pass}';
        GRANT CONNECT ON DATABASE "{db_name}" TO {write_oa_user};
        GRANT ferqora_runtime_role TO {write_oa_user};
        GRANT INSERT ON TABLE owner_approval_records TO {write_oa_user};

        CREATE ROLE {write_sv_user} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION INHERIT PASSWORD '{secret_pass}';
        GRANT CONNECT ON DATABASE "{db_name}" TO {write_sv_user};
        GRANT ferqora_runtime_role TO {write_sv_user};
        GRANT INSERT ON TABLE schema_version TO {write_sv_user};
        "#
    ))
    .execute(&pool)
    .await
    .expect("create R2 identity test roles");

    let base = base_db_url();
    let host_part = base
        .split('@')
        .nth(1)
        .expect("DATABASE_URL must contain @host:port/db")
        .rsplit_once('/')
        .expect("DATABASE_URL must contain /db")
        .0;

    let connect_as = |user: &str| {
        let url = format!("postgres://{user}:{secret_pass}@{host_part}/{db_name}");
        async move {
            PgPoolOptions::new()
                .max_connections(2)
                .connect(&url)
                .await
                .expect("connect test role")
        }
    };

    // 1. Correct least-privilege runtime identity -> PASS
    let ok_pool = connect_as(&ok_user).await;
    let verified = verify_production_runtime_db_identity(&ok_pool)
        .await
        .expect("least-privilege runtime user must pass identity verification");
    assert_eq!(verified.current_user, ok_user);
    assert!(!verified.is_superuser);
    assert!(verified.has_runtime_role);
    assert!(!verified.has_owner_projection_role);
    assert!(!verified.can_write_owner_approvals);
    assert!(!verified.can_write_schema_version);
    assert!(!verified.owns_governance_tables);
    ok_pool.close().await;

    // 2. Superuser / bootstrap migration connection (`pool`) -> BLOCK
    let su_err = verify_production_runtime_db_identity(&pool)
        .await
        .unwrap_err();
    let su_msg = su_err.to_string();
    assert!(
        su_msg.contains("PRODUCTION_DB_SUPERUSER_FORBIDDEN"),
        "expected PRODUCTION_DB_SUPERUSER_FORBIDDEN, got: {su_msg}"
    );
    assert!(!su_msg.contains(&secret_pass));

    // 3. Projection-only user (missing runtime role) -> BLOCK
    let proj_pool = connect_as(&proj_user).await;
    let proj_err = verify_production_runtime_db_identity(&proj_pool)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        proj_err.contains("PRODUCTION_DB_MISSING_RUNTIME_ROLE"),
        "expected PRODUCTION_DB_MISSING_RUNTIME_ROLE, got: {proj_err}"
    );
    proj_pool.close().await;

    // 4. User holding BOTH runtime role AND owner projection role -> BLOCK
    let both_pool = connect_as(&both_user).await;
    let both_err = verify_production_runtime_db_identity(&both_pool)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        both_err.contains("PRODUCTION_DB_PROJECTION_ROLE_FORBIDDEN"),
        "expected PRODUCTION_DB_PROJECTION_ROLE_FORBIDDEN, got: {both_err}"
    );
    both_pool.close().await;

    // 5. Plain non-superuser user missing ferqora_runtime_role -> BLOCK
    let plain_pool = connect_as(&plain_user).await;
    let plain_err = verify_production_runtime_db_identity(&plain_pool)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        plain_err.contains("PRODUCTION_DB_MISSING_RUNTIME_ROLE"),
        "expected PRODUCTION_DB_MISSING_RUNTIME_ROLE, got: {plain_err}"
    );
    plain_pool.close().await;

    // 6. Runtime user with extra INSERT privilege on owner_approval_records -> BLOCK
    let woa_pool = connect_as(&write_oa_user).await;
    let woa_err = verify_production_runtime_db_identity(&woa_pool)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        woa_err.contains("PRODUCTION_DB_APPROVAL_WRITE_PRIVILEGE_FORBIDDEN"),
        "expected PRODUCTION_DB_APPROVAL_WRITE_PRIVILEGE_FORBIDDEN, got: {woa_err}"
    );
    woa_pool.close().await;

    // 7. Runtime user with extra INSERT privilege on schema_version -> BLOCK
    let wsv_pool = connect_as(&write_sv_user).await;
    let wsv_err = verify_production_runtime_db_identity(&wsv_pool)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        wsv_err.contains("PRODUCTION_DB_SCHEMA_WRITE_PRIVILEGE_FORBIDDEN"),
        "expected PRODUCTION_DB_SCHEMA_WRITE_PRIVILEGE_FORBIDDEN, got: {wsv_err}"
    );
    wsv_pool.close().await;

    // 8. Non-superuser role that owns a governance table (`schema_version`) -> BLOCK
    let owner_user = format!("fq_r2_owner_{suffix}");
    sqlx::raw_sql(&format!(
        r#"
        CREATE ROLE {owner_user} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION INHERIT PASSWORD '{secret_pass}';
        GRANT CONNECT ON DATABASE "{db_name}" TO {owner_user};
        GRANT ferqora_runtime_role TO {owner_user};
        ALTER TABLE public.schema_version OWNER TO {owner_user};
        "#
    ))
    .execute(&pool)
    .await
    .expect("create governance table owner test role");
    let owner_pool = connect_as(&owner_user).await;
    let owner_err = verify_production_runtime_db_identity(&owner_pool)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        owner_err.contains("PRODUCTION_DB_TABLE_OWNER_FORBIDDEN"),
        "expected PRODUCTION_DB_TABLE_OWNER_FORBIDDEN, got: {owner_err}"
    );
    owner_pool.close().await;

    // 9. Compiled `ferqora-api` binary under FERQORA_ENV=production MUST refuse superuser DB URL
    //    (even with a production-strength password) AND refuse FERQORA_RUN_MIGRATIONS_ON_STARTUP=true
    //    before binding any TCP port!
    let su_user = format!("fq_r2_su_{suffix}");
    sqlx::raw_sql(&format!(
        "CREATE ROLE {su_user} LOGIN SUPERUSER PASSWORD '{secret_pass}';"
    ))
    .execute(&pool)
    .await
    .expect("create temporary superuser role for binary guard test");
    let api_bin = env!("CARGO_BIN_EXE_ferqora-api");
    let su_db_url = format!("postgres://{su_user}:{secret_pass}@{host_part}/{db_name}");
    let out_api_su = std::process::Command::new(api_bin)
        .env("FERQORA_ENV", "production")
        .env("FERQORA_BIND_ADDR", "127.0.0.1:0")
        .env("DATABASE_URL", &su_db_url)
        .env(
            "FERQORA_MASTER_KEY",
            "prod_master_key_with_high_entropy_more_than_32_chars",
        )
        .env(
            "FERQORA_SESSION_SECRET",
            "prod_session_secret_with_high_entropy_over_32_chars",
        )
        .env(
            "FERQORA_STRIPE_WEBHOOK_SECRET",
            "whsec_live_high_entropy_signing_key_99887766",
        )
        .env("FERQORA_RUN_MIGRATIONS_ON_STARTUP", "false")
        .output()
        .expect("run ferqora-api binary with superuser");
    assert!(!out_api_su.status.success());
    let su_bin_out = format!(
        "{}{}",
        String::from_utf8_lossy(&out_api_su.stdout),
        String::from_utf8_lossy(&out_api_su.stderr)
    );
    assert!(
        su_bin_out.contains("PRODUCTION_DB_SUPERUSER_FORBIDDEN"),
        "expected ferqora-api binary to emit PRODUCTION_DB_SUPERUSER_FORBIDDEN, got: {su_bin_out}"
    );
    assert!(!su_bin_out.contains(&secret_pass));

    let ok_db_url = format!("postgres://{ok_user}:{secret_pass}@{host_part}/{db_name}");
    let out_api_mig = std::process::Command::new(api_bin)
        .env("FERQORA_ENV", "production")
        .env("FERQORA_BIND_ADDR", "127.0.0.1:0")
        .env("DATABASE_URL", &ok_db_url)
        .env(
            "FERQORA_MASTER_KEY",
            "prod_master_key_with_high_entropy_more_than_32_chars",
        )
        .env(
            "FERQORA_SESSION_SECRET",
            "prod_session_secret_with_high_entropy_over_32_chars",
        )
        .env(
            "FERQORA_STRIPE_WEBHOOK_SECRET",
            "whsec_live_high_entropy_signing_key_99887766",
        )
        .env("FERQORA_RUN_MIGRATIONS_ON_STARTUP", "true")
        .output()
        .expect("run ferqora-api binary with startup migrations enabled");
    assert!(!out_api_mig.status.success());
    let mig_bin_out = format!(
        "{}{}",
        String::from_utf8_lossy(&out_api_mig.stdout),
        String::from_utf8_lossy(&out_api_mig.stderr)
    );
    assert!(
        mig_bin_out.contains("PRODUCTION_MIGRATIONS_ON_STARTUP_FORBIDDEN"),
        "expected PRODUCTION_MIGRATIONS_ON_STARTUP_FORBIDDEN, got: {mig_bin_out}"
    );
    assert!(!mig_bin_out.contains(&secret_pass));

    drop_isolated_db(&db_name, pool).await;

    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_db_url(&base))
        .await
        .unwrap();
    let _ = sqlx::raw_sql(&format!(
        "DROP ROLE IF EXISTS {ok_user}; DROP ROLE IF EXISTS {proj_user}; DROP ROLE IF EXISTS {both_user}; DROP ROLE IF EXISTS {plain_user}; DROP ROLE IF EXISTS {write_oa_user}; DROP ROLE IF EXISTS {write_sv_user}; DROP ROLE IF EXISTS {owner_user}; DROP ROLE IF EXISTS {su_user};"
    ))
    .execute(&admin)
    .await;
    admin.close().await;
}
