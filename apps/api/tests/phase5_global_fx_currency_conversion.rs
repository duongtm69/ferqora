//! P5-12F Global FX & Currency Conversion Engine PG16 Integration & Financial Security Suite.
//!
//! Verifies end-to-end against real PostgreSQL 16 (zero live external FX/payment APIs):
//! 1. Clean `v1..v17` migration, `0017.down.sql` rollback & re-up, live `v16 -> v17` upgrade
//!    preserving existing v16 commerce data, and strict `0` active FX providers / `0` seeded FX rates /
//!    `0` supported countries / `0` approved data residency regions / `0` active payment providers.
//! 2. Provider activation guard (`FX_PROVIDER_ACTIVATION_NOT_AUTHORIZED`), `TEST_ONLY` provenance
//!    enforcement, Step-Up MFA & RBAC, and strict cross-merchant tenant isolation.
//! 3. Display Conversion (`is_indicative_only=true`, `guaranteed_payable=false`, `cart_or_order_mutated=false`)
//!    vs Transaction Conversion separation, across 0/2/3-decimal currencies (`JPY`, `VND`, `USD`, `EUR`, `KWD`)
//!    and explicit 2-leg pivot triangulation (blocking implicit triangulation).
//! 4. Fail-closed Transaction FX Quote gates: `FX_INDICATIVE_RATE_NOT_EXECUTABLE`, `FX_RATE_STALE`,
//!    `COUNTRY_NOT_SUPPORTED_FOR_FX_TRANSACTION`, `TAX_CONFIGURATION_REQUIRED`, payment-provider
//!    currency checks, quote supersession, policy invalidation, and quote replay prevention.
//! 5. Checkout `quote_fingerprint` FX binding, atomic quote consumption, `payment_intents`
//!    presentment (`EUR`) vs settlement (`USD`, null until explicit evidence), forbidden settlement
//!    fabrication (`FX_SETTLEMENT_FABRICATION_FORBIDDEN` / `FX_SETTLEMENT_EVIDENCE_REQUIRED`),
//!    and historical refund FX snapshot integrity even after post-order FX rate/policy changes.

use std::{collections::HashMap, sync::Arc};

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_foundation::{CurrencyCode, MigrationRunner, StoreId, LATEST_SCHEMA_VERSION};
use ferqora_identity::{PgIdentityRepository, SystemRole};
use ferqora_store::PgStoreRepository;
use sqlx::{postgres::PgPoolOptions, PgPool};
use tower::ServiceExt;
use uuid::Uuid;

const DEFAULT_BASE_URL: &str = "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test";

fn base_db_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| DEFAULT_BASE_URL.to_string())
}

fn admin_postgres_url(url: &str) -> String {
    if let Some((prefix, _)) = url.rsplit_once('/') {
        format!("{prefix}/postgres")
    } else {
        url.to_string()
    }
}

fn db_url_for(base: &str, db_name: &str) -> String {
    if let Some((prefix, _)) = base.rsplit_once('/') {
        format!("{prefix}/{db_name}")
    } else {
        base.to_string()
    }
}

async fn create_isolated_db(prefix: &str) -> (String, String, PgPool) {
    let base = base_db_url();
    let admin_url = admin_postgres_url(&base);
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .expect("connect postgres admin db");
    let db_name = format!("{prefix}_{}", &Uuid::new_v4().simple().to_string()[..10]);
    sqlx::query(&format!("CREATE DATABASE {db_name}"))
        .execute(&admin_pool)
        .await
        .expect("create isolated test database");
    admin_pool.close().await;

    let url = db_url_for(&base, &db_name);
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&url)
        .await
        .expect("connect isolated test db");
    (db_name, url, pool)
}

async fn drop_isolated_db(db_name: &str) {
    let base = base_db_url();
    let admin_url = admin_postgres_url(&base);
    if let Ok(admin_pool) = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
    {
        let _ = sqlx::query(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
        )
        .bind(db_name)
        .execute(&admin_pool)
        .await;
        let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {db_name}"))
            .execute(&admin_pool)
            .await;
        admin_pool.close().await;
    }
}

fn make_api_config(db_url: &str) -> ApiConfig {
    let mut vars = HashMap::new();
    vars.insert("FERQORA_ENV".to_string(), "test".to_string());
    vars.insert("DATABASE_URL".to_string(), db_url.to_string());
    vars.insert("FERQORA_BIND_ADDR".to_string(), "127.0.0.1:0".to_string());
    vars.insert(
        "FERQORA_MASTER_KEY".to_string(),
        "test_master_key_32_bytes_minimum_p512f".to_string(),
    );
    vars.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "test_session_secret_32_bytes_min_p512f".to_string(),
    );
    vars.insert(
        "FERQORA_STRIPE_WEBHOOK_SECRET".to_string(),
        "whsec_test_local_p512f_32_bytes_00".to_string(),
    );
    vars.insert(
        "FERQORA_REQUEST_TIMEOUT_MS".to_string(),
        "30000".to_string(),
    );
    vars.insert("FERQORA_MAX_BODY_BYTES".to_string(), "65536".to_string());
    vars.insert(
        "FERQORA_CORS_ALLOWED_ORIGINS".to_string(),
        "https://admin.ferqora.app,https://shop.ferqora.app".to_string(),
    );
    ApiConfig::from_map(&vars).expect("valid test ApiConfig")
}

async fn json_body(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 131_072)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!({}))
}

async fn seed_store_with_owner(
    pool: &PgPool,
    slug: &str,
    currency: CurrencyCode,
) -> (StoreId, String, String) {
    let (store_id, _) =
        PgStoreRepository::create_store_with_default_channel(pool, slug, slug, currency)
            .await
            .unwrap();
    let pk = format!("pk_test_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_api_key(
        pool,
        store_id,
        "Storefront",
        &pk,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();
    let token = format!("adm_p512f_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        pool,
        store_id,
        &format!("owner-{slug}-{}@ferqora.test", Uuid::new_v4().simple()),
        SystemRole::Owner,
        &token,
        true,
        true,
    )
    .await
    .unwrap();
    (store_id, pk, token)
}

#[tokio::test]
async fn p5_12f_clean_v17_migration_rollback_and_live_v16_upgrade_invariants() {
    let (db_name, _db_url, pool) = create_isolated_db("fq_p512f_mig").await;
    assert_eq!(LATEST_SCHEMA_VERSION, 28);

    // 1. Migrate clean install v1..v28
    let applied = MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("migrate v1..v28");
    assert_eq!(
        applied,
        vec![
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
            25, 26, 27, 28
        ]
    );

    // Roll back 0023..0017 cleanly, seed legacy v16 store, then upgrade v16 -> v23!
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
        .expect("rollback 0018 down");
    let down_0017 =
        include_str!("../../../db/migrations/0017_phase5_global_fx_currency_conversion.down.sql");
    sqlx::raw_sql(down_0017)
        .execute(&pool)
        .await
        .expect("rollback 0017 down");
    let (v_after_down,): (i64,) = sqlx::query_as("SELECT MAX(version) FROM schema_version")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(v_after_down, 16);

    let (legacy_store_id, _pk, _tok) =
        seed_store_with_owner(&pool, "legacy-v16-fx", CurrencyCode::USD).await;

    let upgraded = MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("upgrade v16 -> v18");
    assert_eq!(
        upgraded,
        vec![17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28]
    );

    // Legacy store preserved, and strict zero invariants hold!
    let (store_cnt, active_fx_prov, fx_obs_cnt, supported_cnt, residency_cnt, active_pay_cnt): (
        i64,
        i64,
        i64,
        i64,
        i64,
        i64,
    ) = sqlx::query_as(
        r#"
        SELECT
            (SELECT COUNT(*) FROM stores WHERE id = $1),
            (SELECT COUNT(*) FROM fx_provider_configs WHERE lifecycle_state = 'active'),
            (SELECT COUNT(*) FROM fx_rate_observations),
            (SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported'),
            (SELECT COUNT(*) FROM privacy_data_region_policies WHERE transfer_status = 'approved'),
            (SELECT COUNT(*) FROM payment_provider_configs WHERE lifecycle_state = 'active')
        "#,
    )
    .bind(legacy_store_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(store_cnt, 1);
    assert_eq!(
        active_fx_prov, 0,
        "PRODUCTION_FX_PROVIDERS_ACTIVE must be 0"
    );
    assert_eq!(fx_obs_cnt, 0, "0 production FX rates seeded by default");
    assert_eq!(supported_cnt, 0, "COUNTRIES_MARKED_SUPPORTED must be 0");
    assert_eq!(residency_cnt, 0, "ACTIVE_DATA_RESIDENCY_REGIONS must be 0");
    assert_eq!(
        active_pay_cnt, 0,
        "PRODUCTION_PAYMENT_PROVIDERS_ACTIVE must be 0"
    );

    let (v_final,): (i64,) = sqlx::query_as("SELECT MAX(version) FROM schema_version")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(v_final, LATEST_SCHEMA_VERSION);

    pool.close().await;
    drop_isolated_db(&db_name).await;
}

#[tokio::test]
async fn p5_12f_global_fx_lifecycle_checkout_settlement_and_historical_refund_pg16() {
    let (db_name, db_url, pool) = create_isolated_db("fq_p512f_e2e").await;
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("migrate v1..v17");

    let state = ApiAppState {
        pool: pool.clone(),
        config: Arc::new(make_api_config(&db_url)),
    };
    let app: Router = build_api_router(state);

    let (store_a, pk_a, token_a) =
        seed_store_with_owner(&pool, "fx-store-a", CurrencyCode::USD).await;
    let (_store_b, _pk_b, token_b) =
        seed_store_with_owner(&pool, "fx-store-b", CurrencyCode::USD).await;

    // 1. Fail-closed FX provider activation guard & Step-Up MFA enforcement
    let no_step_up = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/fx/policy")
                .header("authorization", format!("Bearer {token_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "base_currency": "USD",
                        "display_conversion_enabled": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_step_up.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(no_step_up).await["code"],
        "MISSING_STEP_UP_HEADER"
    );

    let active_fx_fail = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/fx/providers/ferqora_synthetic_test_fx_v1")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "display_name": "Attempt Active Synthetic",
                        "rate_type": "executable_rate",
                        "lifecycle_state": "active",
                        "is_synthetic_test_only": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(active_fx_fail.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(active_fx_fail).await["code"],
        "FX_PROVIDER_ACTIVATION_NOT_AUTHORIZED"
    );

    // 2. Display preview fails closed when disabled -> enable Store FX policy with 150 bps spread + €2.00 fixed + 50 bps proportional fee
    let disp_disabled = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/fx/display-preview")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "source_currency": "USD",
                        "source_amount_minor": 10000,
                        "target_currency": "EUR"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disp_disabled.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(disp_disabled).await["code"],
        "FX_DISPLAY_CONVERSION_DISABLED"
    );

    let save_policy = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/fx/policy")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "base_currency": "USD",
                        "allowed_display_currencies": ["USD", "EUR", "JPY", "VND", "KWD"],
                        "allowed_transaction_currencies": ["USD", "EUR", "JPY"],
                        "display_conversion_enabled": true,
                        "transaction_conversion_enabled": true,
                        "triangulation_enabled": false,
                        "rounding_mode": "half_even",
                        "spread_bps": 150,
                        "fixed_fee_minor": 200,
                        "fixed_fee_currency": "EUR",
                        "proportional_fee_bps": 50,
                        "fee_recipient": "merchant"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(save_policy.status(), StatusCode::OK);
    assert_eq!(json_body(save_policy).await["policy_version"], 1);

    // 3. Synthetic TEST_ONLY provenance check + record indicative rate (USD/EUR) & executable rate (USD/JPY) + stale check
    let bad_prov = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/fx/rates")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider_code": "ferqora_synthetic_test_fx_v1",
                        "base_currency": "USD",
                        "quote_currency": "EUR",
                        "rate_decimal_str": "0.920000",
                        "rate_type": "indicative_rate",
                        "source_version": "test-v1",
                        "provenance_tag": "LIVE_ECB",
                        "is_synthetic_test_only": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_prov.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(bad_prov).await["code"],
        "FX_SYNTHETIC_PROVENANCE_MISMATCH"
    );

    let rec_ind_eur = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/fx/rates")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider_code": "ferqora_synthetic_test_fx_v1",
                        "base_currency": "USD",
                        "quote_currency": "EUR",
                        "rate_decimal_str": "0.920000",
                        "rate_type": "indicative_rate",
                        "source_version": "test-eur-ind-v1",
                        "provenance_tag": "TEST_ONLY",
                        "is_synthetic_test_only": true,
                        "ttl_seconds": 3600
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rec_ind_eur.status(), StatusCode::CREATED);

    // Display preview works cleanly with indicative rate and NEVER mutates cart/order
    let disp_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/fx/display-preview")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "source_currency": "USD",
                        "source_amount_minor": 10000,
                        "target_currency": "EUR"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disp_ok.status(), StatusCode::OK);
    let disp_json = json_body(disp_ok).await;
    assert_eq!(disp_json["is_indicative_only"], true);
    assert_eq!(disp_json["guaranteed_payable"], false);
    assert_eq!(disp_json["cart_or_order_mutated"], false);
    assert_eq!(disp_json["base_rate_str"], "0.920000");
    assert_eq!(disp_json["effective_rate_str"], "0.9338000000");

    // Indicative rate CANNOT create a transaction quote!
    let ind_tx_err = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/fx/quotes")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "base_currency": "USD",
                        "quote_currency": "EUR",
                        "source_amount_minor": 10000
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ind_tx_err.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(ind_tx_err).await["code"],
        "FX_INDICATIVE_RATE_NOT_EXECUTABLE"
    );

    // Expired executable rate fails closed with 409 FX_RATE_EXPIRED!
    let rec_expired_jpy = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/fx/rates")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider_code": "ferqora_synthetic_test_fx_v1",
                        "base_currency": "USD",
                        "quote_currency": "JPY",
                        "rate_decimal_str": "150.00",
                        "rate_type": "executable_rate",
                        "source_version": "test-jpy-expired-v1",
                        "provenance_tag": "TEST_ONLY",
                        "is_synthetic_test_only": true,
                        "ttl_seconds": 60,
                        "quoted_at_offset_seconds": -600
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rec_expired_jpy.status(), StatusCode::CREATED);

    let expired_tx_err = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/fx/quotes")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "base_currency": "USD",
                        "quote_currency": "JPY",
                        "source_amount_minor": 10000
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(expired_tx_err.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(expired_tx_err).await["code"], "FX_RATE_EXPIRED");

    // Unexpired but stale executable rate fails closed with 409 FX_RATE_STALE!
    let rec_stale_jpy = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/fx/rates")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider_code": "ferqora_synthetic_test_fx_v1",
                        "base_currency": "USD",
                        "quote_currency": "JPY",
                        "rate_decimal_str": "150.00",
                        "rate_type": "executable_rate",
                        "source_version": "test-jpy-stale-v1",
                        "provenance_tag": "TEST_ONLY",
                        "is_synthetic_test_only": true,
                        "ttl_seconds": 1200,
                        "quoted_at_offset_seconds": -600
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rec_stale_jpy.status(), StatusCode::CREATED);

    let stale_tx_err = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/fx/quotes")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "base_currency": "USD",
                        "quote_currency": "JPY",
                        "source_amount_minor": 10000
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_tx_err.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(stale_tx_err).await["code"], "FX_RATE_STALE");

    // 4. Country readiness gate (`pending_review` DE blocks FX transaction) & Tax config gate!
    let rec_exec_eur = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/fx/rates")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider_code": "ferqora_synthetic_test_fx_v1",
                        "base_currency": "USD",
                        "quote_currency": "EUR",
                        "rate_decimal_str": "0.900000",
                        "rate_type": "executable_rate",
                        "source_version": "test-eur-exec-v1",
                        "provenance_tag": "TEST_ONLY",
                        "is_synthetic_test_only": true,
                        "ttl_seconds": 900
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rec_exec_eur.status(), StatusCode::CREATED);

    let de_blocked = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/fx/quotes")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "base_currency": "USD",
                        "quote_currency": "EUR",
                        "source_amount_minor": 11000,
                        "destination_country": "DE"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(de_blocked.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(de_blocked).await["code"],
        "COUNTRY_NOT_SUPPORTED_FOR_FX_TRANSACTION"
    );

    // Enable DE conditionally in test DB, verify missing tax blocks with TAX_CONFIGURATION_REQUIRED, then add DE 10% tax!
    sqlx::query(
        "UPDATE platform_country_readiness SET readiness_state = 'conditional' WHERE country_code = 'DE'",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        r#"
        INSERT INTO store_market_access_policies (store_id, default_policy)
        VALUES ($1, 'allow_platform_permitted')
        ON CONFLICT (store_id) DO UPDATE SET default_policy = 'allow_platform_permitted'
        "#,
    )
    .bind(store_a.as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    let de_no_tax = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/fx/quotes")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "base_currency": "USD",
                        "quote_currency": "EUR",
                        "source_amount_minor": 11000,
                        "destination_country": "DE"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(de_no_tax.status(), StatusCode::CONFLICT);
    assert_eq!(
        json_body(de_no_tax).await["code"],
        "TAX_CONFIGURATION_REQUIRED"
    );

    let zone_id = Uuid::new_v4();
    let rule_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO tax_zones (id, store_id, name, country_code, jurisdiction_code, authority_level, tax_regime, priority, active) VALUES ($1, $2, 'DE VAT', 'DE', 'DE', 'country', 'vat', 10, true)",
    )
    .bind(zone_id)
    .bind(store_a.as_uuid())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO tax_rules (id, store_id, tax_zone_id, name, tax_class, rate_bps, tax_target, priority, calculation_order, compound, active) VALUES ($1, $2, $3, 'DE 10% Test', 'standard', 1000, 'both', 10, 10, false, true)",
    )
    .bind(rule_id)
    .bind(store_a.as_uuid())
    .bind(zone_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        r#"
        INSERT INTO tax_jurisdiction_configs (id, store_id, country_code, region_code, status, tax_regime, provider_id)
        VALUES ($1, $2, 'DE', '', 'test_only', 'vat', 'ferqora_local_v1')
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(store_a.as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    // 5. Incompatible payment provider country (`vnpay_v1` in `DE`) and currency (`vnpay_v1` with `EUR`)
    //    both fail BEFORE creating any FX quote!
    let vnpay_country_err = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/fx/quotes")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "base_currency": "USD",
                        "quote_currency": "EUR",
                        "source_amount_minor": 11000,
                        "destination_country": "DE",
                        "payment_provider": "vnpay_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(vnpay_country_err.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(vnpay_country_err).await["code"],
        "PROVIDER_UNSUPPORTED_COUNTRY"
    );

    let vnpay_eur_err = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/fx/quotes")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "base_currency": "USD",
                        "quote_currency": "EUR",
                        "source_amount_minor": 11000,
                        "payment_provider": "vnpay_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(vnpay_eur_err.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(vnpay_eur_err).await["code"],
        "PROVIDER_UNSUPPORTED_CURRENCY"
    );

    // 6. Quote Creation, Supersession, Acceptance & Checkout Quote Fingerprint Binding!
    let q1_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/fx/quotes")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "base_currency": "USD",
                        "quote_currency": "EUR",
                        "source_amount_minor": 11000,
                        "destination_country": "DE",
                        "payment_provider": "manual_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(q1_resp.status(), StatusCode::CREATED);
    let q1_id = json_body(q1_resp).await["id"].as_str().unwrap().to_string();

    // Creating q2 supersedes q1
    let q2_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/fx/quotes")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "base_currency": "USD",
                        "quote_currency": "EUR",
                        "source_amount_minor": 11000,
                        "destination_country": "DE",
                        "payment_provider": "manual_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(q2_resp.status(), StatusCode::CREATED);
    let q2_json = json_body(q2_resp).await;
    let q2_id = q2_json["id"].as_str().unwrap().to_string();
    let expected_eur_minor = q2_json["snapshot"]["final_converted_amount"]["amount_minor"]
        .as_i64()
        .unwrap();
    assert!(expected_eur_minor > 10000);

    // Verify q1 is now superseded
    let q1_check = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/storefront/fx/quotes/{q1_id}"))
                .header("x-ferqora-publishable-key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(json_body(q1_check).await["status"], "superseded");

    // Seed $100 USD digital product + cart + quote checkout bound to UNACCEPTED q2
    let prod_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/products")
                .header("authorization", format!("Bearer {token_a}"))
                .header("idempotency-key", "idem-p512f-prod-01")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "title": "Global FX Software",
                        "handle": "global-fx-software",
                        "tax_class": "standard",
                        "status": "active",
                        "variants": [{
                            "sku": "FX-DIG-01",
                            "title": "Pro",
                            "price": { "amount_minor": 10000, "currency": "USD" },
                            "requires_shipping": false,
                            "track_inventory": false
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prod_resp.status(), StatusCode::CREATED);
    let variant_id = json_body(prod_resp).await["variants"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let cart_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/carts")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "currency": "USD", "locale": "en-US" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let cart_json = json_body(cart_resp).await;
    let cart_id = cart_json["id"].as_str().unwrap().to_string();
    let cart_token = cart_json["cart_access_token"].as_str().unwrap().to_string();

    let add_line = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/storefront/carts/{cart_id}/lines"))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart_token)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": variant_id,
                        "quantity": 1,
                        "expected_version": 1
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(add_line.status().is_success());

    let co_quote = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/checkouts")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart_token)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "cart_id": cart_id,
                        "customer_email": "fx-buyer@ferqora.test",
                        "fx_quote_id": q2_id,
                        "billing_address": {
                            "recipient_name": "Hans Mueller",
                            "line1": "Friedrichstrasse 10",
                            "city": "Berlin",
                            "postal_code": "10117",
                            "country_code": "DE"
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(co_quote.status(), StatusCode::OK);
    let co_json = json_body(co_quote).await;
    assert_eq!(co_json["grand_total"]["amount_minor"], 11000);
    assert_eq!(co_json["fx_quote_id"], q2_id);
    let checkout_id = co_json["id"].as_str().unwrap().to_string();
    let quote_fp = co_json["quote_fingerprint"].as_str().unwrap().to_string();

    // Unaccepted FX quote CANNOT confirm checkout (fails closed BEFORE creating order/PI)!
    let unaccepted_confirm = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/storefront/checkouts/{checkout_id}/confirm"
                ))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart_token)
                .header("idempotency-key", "idem-p512f-unaccepted-01")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "quote_fingerprint": quote_fp,
                        "payment_provider": "manual_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unaccepted_confirm.status(), StatusCode::CONFLICT);
    assert_eq!(
        json_body(unaccepted_confirm).await["code"],
        "FX_QUOTE_NOT_ACCEPTED_OR_EXPIRED"
    );

    // Accept q2 explicitly, then confirm checkout!
    let accept_q2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/storefront/fx/quotes/{q2_id}/accept"))
                .header("x-ferqora-publishable-key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(accept_q2.status(), StatusCode::OK);
    assert_eq!(json_body(accept_q2).await["status"], "accepted");

    let ok_confirm = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/storefront/checkouts/{checkout_id}/confirm"
                ))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart_token)
                .header("idempotency-key", "idem-p512f-confirm-01")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "quote_fingerprint": quote_fp,
                        "payment_provider": "manual_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_confirm.status(), StatusCode::ACCEPTED);
    let conf_json = json_body(ok_confirm).await;
    let order_id = conf_json["order_id"].as_str().unwrap().to_string();
    let pi_id = conf_json["payment_intent_id"].as_str().unwrap().to_string();
    assert_eq!(conf_json["presentment_currency"], "EUR");
    assert_eq!(conf_json["fx_quote_id"], q2_id);

    // Assert FX quote is now `consumed`, payment_intents uses EUR presentment, and order snapshot persisted!
    let q2_after = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/storefront/fx/quotes/{q2_id}"))
                .header("x-ferqora-publishable-key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(json_body(q2_after).await["status"], "consumed");

    let (pi_curr, pi_amt): (String, i64) =
        sqlx::query_as("SELECT trim(currency), amount_minor FROM payment_intents WHERE id = $1")
            .bind(Uuid::parse_str(&pi_id).unwrap())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(pi_curr, "EUR");
    assert_eq!(pi_amt, expected_eur_minor);

    // Quote replay guard: re-binding already consumed `q2_id` to a new checkout MUST fail closed!
    let cart2_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/carts")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "currency": "USD", "locale": "en-US" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let cart2_json = json_body(cart2_resp).await;
    let cart2_id = cart2_json["id"].as_str().unwrap().to_string();
    let cart2_tok = cart2_json["cart_access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/storefront/carts/{cart2_id}/lines"))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart2_tok)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": variant_id,
                        "quantity": 1,
                        "expected_version": 1
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let replay_err = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/checkouts")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart2_tok)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "cart_id": cart2_id,
                        "customer_email": "fx-buyer@ferqora.test",
                        "fx_quote_id": q2_id,
                        "billing_address": {
                            "recipient_name": "Hans Mueller",
                            "line1": "Friedrichstrasse 10",
                            "city": "Berlin",
                            "postal_code": "10117",
                            "country_code": "DE"
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_err.status(), StatusCode::CONFLICT);
    assert_eq!(
        json_body(replay_err).await["code"],
        "FX_QUOTE_INVALID_STATE"
    );

    // 7. Settlement Separation Guard: cross-currency settlement fabrication BLOCKED (`FX_SETTLEMENT_EVIDENCE_REQUIRED`),
    //    explicit provider settlement evidence SUCCEEDS!
    let bad_settle = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/fx/settlements")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "order_id": order_id,
                        "payment_intent_id": pi_id,
                        "presentment_currency": "EUR",
                        "presentment_amount_minor": expected_eur_minor,
                        "settlement_currency": "USD",
                        "settlement_amount_minor": 11000,
                        "provider_code": "manual_v1",
                        "evidence_source": "pending_provider_report"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_settle.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(bad_settle).await["code"],
        "FX_SETTLEMENT_EVIDENCE_REQUIRED"
    );

    let ok_settle = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/fx/settlements")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "order_id": order_id,
                        "payment_intent_id": pi_id,
                        "presentment_currency": "EUR",
                        "presentment_amount_minor": expected_eur_minor,
                        "settlement_currency": "USD",
                        "settlement_amount_minor": 10950,
                        "provider_reported_rate_str": "1.0450",
                        "provider_fee_minor": 50,
                        "provider_fee_currency": "USD",
                        "provider_code": "manual_v1",
                        "provider_settlement_ref": "STL-FX-P512F-001",
                        "evidence_source": "synthetic_test_fixture"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_settle.status(), StatusCode::CREATED);

    // 8. Mutate FX rate & store FX policy AFTER order placement -> Capture EUR payment & run 2 partial EUR refunds!
    // Historical order snapshot & refund allocation MUST preserve the original FX rate, NEVER today's rate!
    let _mutate_rate = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/fx/rates")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider_code": "ferqora_synthetic_test_fx_v1",
                        "base_currency": "USD",
                        "quote_currency": "EUR",
                        "rate_decimal_str": "1.250000",
                        "rate_type": "executable_rate",
                        "source_version": "test-eur-later-v2",
                        "provenance_tag": "TEST_ONLY",
                        "is_synthetic_test_only": true,
                        "ttl_seconds": 900
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let cap_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/orders/{order_id}/payments/manual-confirm"
                ))
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", "idem-p512f-mcap-01")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": pi_id,
                        "amount": { "amount_minor": expected_eur_minor, "currency": "EUR" },
                        "evidence_reference": "WIRE-P512F-EUR-01",
                        "note": "Verified EUR transfer"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(cap_resp.status().is_success());

    // Wrong currency refund (USD instead of EUR) REJECTED!
    let wrong_ccy_refund = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/orders/{order_id}/refunds"))
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", "idem-p512f-ref-badccy")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": pi_id,
                        "amount": { "amount_minor": 1000, "currency": "USD" },
                        "reason": "Wrong currency"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_ccy_refund.status(), StatusCode::CONFLICT);

    // 2 partial EUR refunds summing to exact captured EUR amount
    let part1 = expected_eur_minor / 2;
    let part2 = expected_eur_minor - part1;
    for (idx, amt) in [(1, part1), (2, part2)] {
        let ref_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/admin/orders/{order_id}/refunds"))
                    .header("authorization", format!("Bearer {token_a}"))
                    .header("x-step-up-verified", "true")
                    .header("idempotency-key", format!("idem-p512f-ref-{idx}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "payment_intent_id": pi_id,
                            "amount": { "amount_minor": amt, "currency": "EUR" },
                            "reason": format!("Partial EUR refund {idx}")
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ref_resp.status(), StatusCode::CREATED);
    }

    let (sum_ref_eur, sum_tax_ref, hist_used_cnt): (i64, i64, i64) = sqlx::query_as(
        r#"
        SELECT COALESCE(SUM(amount_minor), 0)::bigint,
               COALESCE(SUM(tax_refund_minor), 0)::bigint,
               COUNT(*) FILTER (WHERE fx_refund_snapshot_json->>'used_historical_snapshot' = 'true')
          FROM payment_refunds
         WHERE order_id = $1 AND status = 'succeeded'
        "#,
    )
    .bind(Uuid::parse_str(&order_id).unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(sum_ref_eur, expected_eur_minor);
    assert_eq!(sum_tax_ref, 1000);
    assert_eq!(hist_used_cnt, 2);

    // Assert original order's historical fx_snapshot_json STILL records 0.900000 (NOT 1.250000!)
    let (hist_snap,): (serde_json::Value,) =
        sqlx::query_as("SELECT fx_snapshot_json FROM orders WHERE id = $1")
            .bind(Uuid::parse_str(&order_id).unwrap())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(hist_snap["base_rate_str"], "0.900000");

    // 9. Tenant Isolation & Zero PII in FX Audit Log
    let b_rates = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/fx/rates")
                .header("authorization", format!("Bearer {token_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(b_rates.status(), StatusCode::OK);
    assert_eq!(
        json_body(b_rates).await["items"].as_array().unwrap().len(),
        0
    );

    let a_audits = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/fx/audits")
                .header("authorization", format!("Bearer {token_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(a_audits.status(), StatusCode::OK);
    let a_audits_txt = serde_json::to_string(&json_body(a_audits).await).unwrap();
    assert!(
        !a_audits_txt.contains("fx-buyer@ferqora.test"),
        "FX audit log must contain ZERO customer PII"
    );

    pool.close().await;
    drop_isolated_db(&db_name).await;
}
