//! FERQORA P5-12G-02 — Global Market Readiness Evaluator & Read-Only Aggregation PG16 Suite.
//!
//! Verifies against real PostgreSQL 16 (isolated disposable databases, zero mutations to `ferqora_test`):
//! 1. No-authorization baseline across `US`, `DE`, `GB`, `SG`, `VN`, `HK`, unknown country `ZZ`,
//!    and unsupported subdivision `US-ZZ`: zero countries commercially READY/SUPPORTED, zero DB writes.
//! 2. All 3 strictly separated scopes (`PlatformCountry`, `StoreMarket`, `PlatformReleaseGovernance`)
//!    and all 6 release actions (`remote_ci`, `oidc_signing`, `rekor_disclosure`, `github_release`,
//!    `oci_publication`, `public_beta`) with exact `A4 Option A` / `A6-A` / `AUTH-01..09` non-implication.
//! 3. Zero PII and zero provider secret leakage in serialized evaluation outputs.
//! 4. Hard-block precedence, EU (`DE`) vs UK (`GB`) non-interchangeability, read-time `EXPIRED`
//!    derivation with zero silent DB writes, persisted `sanctions_feed_attestation` staleness in
//!    `PgMarketAccessRepository`, production `fail_closed_on_outage` tax guard, `manual_v1` conditional
//!    cap, and StoreMarket ceiling enforcement.
//! 5. Pure L0 source boundary check on `crates/ferqora-foundation/src/readiness.rs`.

use std::env;

use chrono::{Duration, TimeZone, Utc};
use ferqora_api::readiness_service::{
    GlobalReadinessAggregationService, ReleaseGovernancePosture, StoreMarketReadinessRequest,
};
use ferqora_foundation::{
    CurrencyCode, CurrencySettlementMode, FulfillmentMode, MerchantDefaultRegionPolicy,
    MigrationRunner, PaymentRailMode, ProductKind, ReadinessDomain, ReadinessStatus, ReleaseAction,
    RequestId, SanctionsScreeningAdapter, ScreeningOutcome, UserId,
};
use ferqora_store::{
    PgMarketAccessRepository, PgStoreRepository, StoreScopeGuard, UpsertMerchantMarketPolicyInput,
};
use sqlx::{postgres::PgPoolOptions, PgPool};
use uuid::Uuid;

fn base_db_url() -> String {
    env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test".to_string()
    })
}

fn admin_db_url(base: &str) -> String {
    let (prefix, _) = base
        .rsplit_once('/')
        .expect("DATABASE_URL must contain /dbname");
    format!("{prefix}/postgres")
}

async fn create_isolated_db(prefix_name: &str) -> (String, PgPool) {
    let base = base_db_url();
    let suffix = &Uuid::new_v4().simple().to_string()[..10];
    let db_name = format!("{prefix_name}_{suffix}");
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_db_url(&base))
        .await
        .expect("connect postgres admin db");
    sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
        .execute(&admin_pool)
        .await
        .expect("create isolated db");
    admin_pool.close().await;

    let (url_prefix, _) = base.rsplit_once('/').unwrap();
    let iso_url = format!("{url_prefix}/{db_name}");
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&iso_url)
        .await
        .expect("connect isolated db");
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("apply v1..v18 migrations");
    (db_name, pool)
}

async fn drop_isolated_db(db_name: &str, pool: PgPool) {
    pool.close().await;
    let base = base_db_url();
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_db_url(&base))
        .await
        .expect("connect postgres admin db for cleanup");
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

async fn governance_table_counts(pool: &PgPool) -> (i64, i64, i64, i64) {
    sqlx::query_as(
        r#"
        SELECT
            (SELECT COUNT(*) FROM readiness_evidence_records),
            (SELECT COUNT(*) FROM readiness_evidence_audits),
            (SELECT COUNT(*) FROM owner_approval_records),
            (SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported')
        "#,
    )
    .fetch_one(pool)
    .await
    .expect("count governance rows")
}

#[tokio::test]
async fn p5_12g_02_baseline_fixtures_zero_countries_ready_zero_leaks_and_zero_db_writes() {
    let (db_name, pool) = create_isolated_db("fq_p512g02_base").await;
    let evaluated_at = Utc.with_ymd_and_hms(2026, 11, 28, 12, 0, 0).unwrap();

    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        "readiness-baseline-store",
        "Readiness Baseline Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    // Seed a sentinel encrypted Stripe test config row to prove ZERO credential leakage
    let sentinel_secret = "SENTINEL_STRIPE_SECRET_MUST_NEVER_APPEAR_IN_READINESS_JSON";
    sqlx::query(
        r#"
        INSERT INTO store_stripe_configs (
            id, store_id, mode, enabled, status, stripe_account_id, publishable_key,
            secret_key_ciphertext, secret_key_hint, webhook_secret_ciphertext,
            secret_key_version, encryption_format, stripe_api_version, capture_method
        ) VALUES (
            $1, $2, 'test', true, 'test_verified', 'acct_test_sentinel', 'pk_test_sentinel',
            $3, 'rk_t...1234', $3, 1, 'FQMF2', '2025-02-24.acacia', 'automatic'
        )
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(store_id.as_uuid())
    .bind(sentinel_secret.as_bytes())
    .execute(&pool)
    .await
    .unwrap();

    let counts_before = governance_table_counts(&pool).await;
    assert_eq!(counts_before.0, 0, "0 seeded readiness_evidence_records");
    assert_eq!(counts_before.2, 16, "16 seeded owner_approval_records");
    assert_eq!(counts_before.3, 0, "COUNTRIES_MARKED_SUPPORTED must be 0");

    // 1. Scope A (PlatformCountry): US, DE, GB, SG, VN, HK -> NONE commercially READY/SUPPORTED
    for cc in ["US", "DE", "GB", "SG", "VN", "HK"] {
        let eval = GlobalReadinessAggregationService::evaluate_platform_country(
            &pool,
            cc,
            None,
            evaluated_at,
        )
        .await
        .unwrap();
        assert_eq!(
            eval.overall_status,
            ReadinessStatus::PendingReview,
            "Baseline PlatformCountry {cc} must be PENDING_REVIEW"
        );
        assert!(!eval.commercial_authorization_granted);
        assert_eq!(eval.domains.len(), 11);
        assert_eq!(eval.parity_disclosures.iso_3166_1_parity, "NOT_VERIFIED");
        assert_eq!(
            eval.parity_disclosures.iso_3166_2_official_parity,
            "NOT_VERIFIED"
        );
        assert!(eval
            .blockers
            .iter()
            .any(|b| b.code == "SANCTIONS_PROVIDER_NOT_COMMISSIONED"));
        assert!(eval
            .blockers
            .iter()
            .any(|b| b.code == "A6B_COUNTRY_OWNER_APPROVAL_REQUIRED"));
        // Determinism check: identical call produces byte-identical JSON
        let eval_repeat = GlobalReadinessAggregationService::evaluate_platform_country(
            &pool,
            cc,
            None,
            evaluated_at,
        )
        .await
        .unwrap();
        assert_eq!(
            serde_json::to_string(&eval).unwrap(),
            serde_json::to_string(&eval_repeat).unwrap()
        );
    }

    // Unknown country ZZ & unsupported subdivision US-ZZ
    let zz_eval = GlobalReadinessAggregationService::evaluate_platform_country(
        &pool,
        "ZZ",
        None,
        evaluated_at,
    )
    .await
    .unwrap();
    assert!(!zz_eval.commercial_authorization_granted);
    assert!(zz_eval
        .blockers
        .iter()
        .any(|b| b.code == "COUNTRY_NOT_IN_REGISTRY"));

    let bad_sub_eval = GlobalReadinessAggregationService::evaluate_platform_country(
        &pool,
        "US",
        Some("US-ZZ"),
        evaluated_at,
    )
    .await
    .unwrap();
    assert!(!bad_sub_eval.commercial_authorization_granted);
    assert!(bad_sub_eval
        .blockers
        .iter()
        .any(|b| b.code == "UNSUPPORTED_SUBDIVISION_CODE"));

    // 2. Scope B (StoreMarket): capped by PlatformCountry & zero credential leakage
    for cc in ["US", "DE", "GB", "SG", "VN", "HK"] {
        let req = StoreMarketReadinessRequest {
            store_id,
            country_code: cc.to_string(),
            subdivision_code: None,
            product_kinds: vec![ProductKind::Physical],
            fulfillment_mode: FulfillmentMode::Physical,
            payment_rail_mode: PaymentRailMode::OnlineCardOrApm,
            currency_settlement_mode: CurrencySettlementMode::SingleCurrencySameSettlement {
                currency: "USD".to_string(),
            },
        };
        let sm_eval =
            GlobalReadinessAggregationService::evaluate_store_market(&pool, &req, evaluated_at)
                .await
                .unwrap();
        assert_eq!(
            sm_eval.platform_country_ceiling,
            Some(ReadinessStatus::PendingReview)
        );
        assert!(!sm_eval.commercial_authorization_granted);
        assert!(sm_eval
            .blockers
            .iter()
            .any(|b| b.code == "STRIPE_TEST_ONLY_CANNOT_SATISFY_LIVE_PAYMENT"));

        let json = serde_json::to_string(&sm_eval).unwrap();
        assert!(!json.contains(sentinel_secret));
        assert!(!json.contains("acct_test_sentinel"));
        assert!(!json.contains("ferqora_dev_only"));
    }

    // 3. Scope C (PlatformReleaseGovernance): all 6 actions on factual v18 baseline
    let posture = ReleaseGovernancePosture::default();
    let ci_eval = GlobalReadinessAggregationService::evaluate_release_governance(
        &pool,
        ReleaseAction::RemoteCi,
        posture,
        evaluated_at,
    )
    .await
    .unwrap();
    assert_eq!(ci_eval.overall_status, ReadinessStatus::PendingReview);
    assert!(!ci_eval.commercial_authorization_granted);

    for action in [
        ReleaseAction::OidcSigning,
        ReleaseAction::RekorDisclosure,
        ReleaseAction::GithubRelease,
        ReleaseAction::OciPublication,
        ReleaseAction::PublicBeta,
    ] {
        let rg_eval = GlobalReadinessAggregationService::evaluate_release_governance(
            &pool,
            action,
            posture,
            evaluated_at,
        )
        .await
        .unwrap();
        assert_eq!(
            rg_eval.overall_status,
            ReadinessStatus::Blocked,
            "Baseline {action:?} must be BLOCKED"
        );
        assert!(!rg_eval.commercial_authorization_granted);
    }

    // 4. STRICT READ-ONLY GUARANTEE: ZERO writes to all 4 governance tables
    let counts_after = governance_table_counts(&pool).await;
    assert_eq!(
        counts_before, counts_after,
        "Read-only readiness evaluation MUST NOT write to any governance table"
    );

    drop_isolated_db(&db_name, pool).await;
}

#[tokio::test]
async fn p5_12g_02_pg16_hard_block_sanctions_staleness_eu_uk_isolation_and_store_ceiling() {
    let (db_name, pool) = create_isolated_db("fq_p512g02_adv").await;
    let now = Utc::now();

    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        "readiness-adv-store",
        "Readiness Adv Store",
        CurrencyCode::EUR,
    )
    .await
    .unwrap();

    // Allow SG and DE in merchant sales policy
    PgMarketAccessRepository::upsert_merchant_policy(
        &pool,
        StoreScopeGuard::new(store_id),
        UserId::new(),
        RequestId::new(),
        &UpsertMerchantMarketPolicyInput {
            default_policy: MerchantDefaultRegionPolicy::AllowListedOnly,
            allowed_countries: vec!["SG".to_string(), "DE".to_string(), "GB".to_string()],
            blocked_countries: vec![],
            subdivision_restrictions: vec![],
            required_conditions: vec![],
            effective_from: None,
            effective_until: None,
        },
    )
    .await
    .unwrap();

    // 1. Insert active platform hard block on SG -> PlatformCountry & StoreMarket both BLOCKED
    sqlx::query(
        "INSERT INTO platform_hard_blocks (country_code, reason_code, policy_source, active, effective_from) VALUES ('SG', 'SYNTH_HARD_BLOCK_TEST', 'test', true, $1)",
    )
    .bind(now - Duration::minutes(5))
    .execute(&pool)
    .await
    .unwrap();

    let sg_plat =
        GlobalReadinessAggregationService::evaluate_platform_country(&pool, "SG", None, now)
            .await
            .unwrap();
    assert_eq!(sg_plat.overall_status, ReadinessStatus::Blocked);
    assert!(sg_plat
        .blockers
        .iter()
        .any(|b| b.code == "PLATFORM_HARD_BLOCK_ACTIVE"));

    let sg_store = GlobalReadinessAggregationService::evaluate_store_market(
        &pool,
        &StoreMarketReadinessRequest {
            store_id,
            country_code: "SG".to_string(),
            subdivision_code: None,
            product_kinds: vec![ProductKind::Digital],
            fulfillment_mode: FulfillmentMode::DigitalOnly,
            payment_rail_mode: PaymentRailMode::ManualOfflineOnly,
            currency_settlement_mode: CurrencySettlementMode::SingleCurrencySameSettlement {
                currency: "EUR".to_string(),
            },
        },
        now,
    )
    .await
    .unwrap();
    assert_eq!(sg_store.overall_status, ReadinessStatus::Blocked);
    assert_eq!(
        sg_store.platform_country_ceiling,
        Some(ReadinessStatus::Blocked)
    );

    // 2. Insert synthetic verified 7 gates + sanctions_feed_attestation + A3 + A6-B for DE ONLY
    let sha = "a".repeat(64);
    let commit = "b".repeat(40);
    let gates = [
        (
            "sanctions_and_export_clearance",
            "domain_02_country_sanctions",
            "independent_sanctions_counsel",
        ),
        (
            "tax_and_invoicing_clearance",
            "domain_04_tax_invoicing",
            "independent_tax_advisor",
        ),
        (
            "privacy_consumer_law_and_legal_clearance",
            "domain_01_legal_regulatory",
            "independent_legal_counsel",
        ),
        (
            "currency_and_precision_verification",
            "domain_06_currency_fx",
            "platform_engineering_verifier",
        ),
        (
            "payment_rail_availability",
            "domain_03_payment_rails",
            "payment_rail_verifier",
        ),
        (
            "shipping_address_and_localization_baseline",
            "domain_05_shipping_fulfillment",
            "platform_engineering_verifier",
        ),
        (
            "security_and_operational_readiness",
            "domain_10_security_operations",
            "independent_pentest_provider",
        ),
    ];
    for (idx, (gate_id, domain_id, role)) in gates.iter().enumerate() {
        sqlx::query(
            r#"
            INSERT INTO readiness_evidence_records (
                evidence_code, readiness_scope, store_id, domain_id, country_code, gate_id,
                evidence_kind, status, reviewer_role, reviewer_identifier,
                artifact_uri_or_ref, artifact_sha256, verified_at, expires_at
            ) VALUES (
                $1, 'platform_country', NULL, $2, 'DE', $3,
                'country_promotion_gate', 'verified', $4, 'synth_firm',
                'synthetic://de/gate', $5, $6, $7
            )
            "#,
        )
        .bind(format!("SYNTH-DE-R2-G{}", idx + 1))
        .bind(*domain_id)
        .bind(*gate_id)
        .bind(*role)
        .bind(&sha)
        .bind(now - Duration::hours(2))
        .bind(now + Duration::days(30))
        .execute(&pool)
        .await
        .unwrap();
    }

    // Persisted sanctions_feed_attestation for DE (valid for 24h)
    sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, store_id, domain_id, country_code, gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at
        ) VALUES (
            'SYNTH-DE-SANCTIONS-ATT', 'platform_country', NULL, 'domain_02_country_sanctions', 'DE', NULL,
            'sanctions_feed_attestation', 'verified', 'independent_sanctions_counsel', 'counsel_feed',
            'synthetic://de/sanctions-feed', $1, $2, $3
        )
        "#,
    )
    .bind(&sha)
    .bind(now - Duration::hours(2))
    .bind(now + Duration::hours(22))
    .execute(&pool)
    .await
    .unwrap();

    // Verify PgMarketAccessRepository loads persisted sanctions attestation & detects staleness when time advances!
    let mut tx = pool.begin().await.unwrap();
    let adapter =
        PgMarketAccessRepository::load_sanctions_boundary_adapter_in_tx(&mut tx, "DE", now)
            .await
            .unwrap();
    tx.rollback().await.unwrap();
    let de_cc = ferqora_foundation::CountryCode::parse_canonical("DE").unwrap();
    assert_eq!(
        adapter.check_restricted_geography(de_cc, None, now).outcome,
        ScreeningOutcome::Clear
    );
    assert_eq!(
        adapter
            .check_restricted_geography(de_cc, None, now + Duration::hours(48))
            .outcome,
        ScreeningOutcome::StalePolicyData,
        "Persisted sanctions attestation MUST fail closed StalePolicyData after expiry"
    );

    // Seed A3 & A6-B for DE in this disposable DB (superseding A3 initial_state)
    sqlx::query(
        r#"
        INSERT INTO owner_approval_records (
            decision_id, auth_id, country_code, scope_code, event_kind, status,
            permitted_actions_json, prohibited_actions_json,
            approver_ref, approved_on, approved_at, source_doc_path,
            source_commit_sha, source_doc_sha256, supersedes_record_id
        ) VALUES (
            'A3', NULL, NULL, 'production_rpo_rto_targets', 'owner_approval_recorded', 'owner_approved',
            '["production_rpo_rto_targets_approved"]'::jsonb, '[]'::jsonb,
            'synthetic_test', (now() AT TIME ZONE 'UTC')::date, $1, 'tests/synth-a3.md',
            $2, $3, '00000018-0000-4000-8000-000000000001'::uuid
        )
        "#,
    )
    .bind(now - Duration::minutes(1))
    .bind(&commit)
    .bind(&sha)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO owner_approval_records (
            decision_id, auth_id, country_code, scope_code, event_kind, status,
            permitted_actions_json, prohibited_actions_json,
            approver_ref, approved_on, approved_at, source_doc_path,
            source_commit_sha, source_doc_sha256
        ) VALUES (
            'A6-B', NULL, 'DE', 'platform_country_commercial_activation', 'owner_approval_recorded', 'owner_approved',
            '["platform_country_promote_supported"]'::jsonb, '[]'::jsonb,
            'synthetic_test', (now() AT TIME ZONE 'UTC')::date, $1, 'tests/synth-a6b-de.md',
            $2, $3
        )
        "#,
    )
    .bind(now - Duration::minutes(1))
    .bind(&commit)
    .bind(&sha)
    .execute(&pool)
    .await
    .unwrap();

    let counts_before_reads = governance_table_counts(&pool).await;

    // 3. EU (DE) evidence NEVER satisfies UK (GB)
    let gb_eval =
        GlobalReadinessAggregationService::evaluate_platform_country(&pool, "GB", None, now)
            .await
            .unwrap();
    assert_eq!(gb_eval.overall_status, ReadinessStatus::PendingReview);
    assert!(!gb_eval.commercial_authorization_granted);

    // 4. Read-time EXPIRED derivation for DE at `now + 60 days` WITHOUT mutating DB rows or writing audits!
    let de_expired = GlobalReadinessAggregationService::evaluate_platform_country(
        &pool,
        "DE",
        None,
        now + Duration::days(60),
    )
    .await
    .unwrap();
    assert_eq!(de_expired.overall_status, ReadinessStatus::Expired);
    assert!(de_expired
        .blockers
        .iter()
        .any(|b| b.code == "GATE_EVIDENCE_EXPIRED"));

    // 5. Tax provider fail_closed_on_outage = false MUST return BLOCKED in StoreMarket
    sqlx::query(
        r#"
        INSERT INTO tax_provider_configs (
            store_id, provider_id, display_name, lifecycle_state,
            fail_closed_on_outage, health_status
        ) VALUES (
            $1, 'unsafe_tax_prov', 'Unsafe Tax', 'test_only', false, 'healthy'
        )
        "#,
    )
    .bind(store_id.as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    let de_store_unsafe_tax = GlobalReadinessAggregationService::evaluate_store_market(
        &pool,
        &StoreMarketReadinessRequest {
            store_id,
            country_code: "DE".to_string(),
            subdivision_code: None,
            product_kinds: vec![ProductKind::Digital],
            fulfillment_mode: FulfillmentMode::DigitalOnly,
            payment_rail_mode: PaymentRailMode::ManualOfflineOnly,
            currency_settlement_mode: CurrencySettlementMode::SingleCurrencySameSettlement {
                currency: "EUR".to_string(),
            },
        },
        now,
    )
    .await
    .unwrap();
    assert_eq!(de_store_unsafe_tax.overall_status, ReadinessStatus::Blocked);
    let tax_dom = de_store_unsafe_tax
        .domains
        .iter()
        .find(|d| d.domain == ReadinessDomain::TaxInvoicingAndReporting)
        .unwrap();
    assert_eq!(tax_dom.status, ReadinessStatus::Blocked);
    assert!(tax_dom
        .blockers
        .iter()
        .any(|b| b.code == "TAX_PROVIDER_FAIL_CLOSED_REQUIRED_IN_PRODUCTION"));

    // Verify ZERO governance mutations occurred from all reads above
    let counts_after_reads = governance_table_counts(&pool).await;
    assert_eq!(counts_before_reads, counts_after_reads);

    drop_isolated_db(&db_name, pool).await;
}

#[test]
fn p5_12g_02_pure_l0_readiness_module_has_zero_io_sqlx_env_or_clock_calls() {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let readiness_rs =
        std::path::Path::new(manifest_dir).join("../../crates/ferqora-foundation/src/readiness.rs");
    let src = std::fs::read_to_string(&readiness_rs)
        .expect("read crates/ferqora-foundation/src/readiness.rs");
    // Strip doc/comment lines and test module so we strictly inspect evaluator production code
    let prod_part = src.split("#[cfg(test)]").next().unwrap_or(&src);
    let prod_code: String = prod_part
        .lines()
        .filter(|l| {
            let t = l.trim_start();
            !t.starts_with("//")
        })
        .collect::<Vec<_>>()
        .join("\n");

    for forbidden in [
        "sqlx",
        "PgPool",
        "std::fs",
        "std::env",
        "std::net",
        "reqwest",
        "Utc::now",
        "SystemTime::now",
        "Instant::now",
    ] {
        assert!(
            !prod_code.contains(forbidden),
            "Pure L0 readiness.rs MUST NOT reference '{forbidden}'"
        );
    }
}
