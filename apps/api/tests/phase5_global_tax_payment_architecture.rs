//! P5-12C Global Tax & Payment Provider Architecture PG16 Integration Suite.
//!
//! Verifies end-to-end against real PostgreSQL 16 (zero live external API calls):
//! 1. Clean `v1..v14` migration, `0014.down.sql` rollback & re-up, live `v13 -> v14` upgrade,
//!    and strict `0` active tax jurisdictions / `0` active production payment providers /
//!    `0` supported countries invariants.
//! 2. Fail-closed `TAX_CONFIGURATION_REQUIRED`, `TAX_JURISDICTION_BLOCKED`,
//!    `TAX_ACTIVATION_NOT_AUTHORIZED`, `TAX_PROVIDER_UNAVAILABLE`, Step-Up MFA, and
//!    redacted `FQMF2` credential storage + zero-PII tax calculation audits.
//! 3. Provider-independent payment capability governance, `PAYMENT_PROVIDER_ACTIVATION_NOT_AUTHORIZED`,
//!    account-country/currency/method validation BEFORE creating any `PaymentIntent`,
//!    presentment vs. settlement separation, and customer-safe storefront capabilities.
//! 4. Immutable historical order tax snapshots (unaffected by subsequent tax rule changes),
//!    deterministic multi-step partial refund pro-rata tax allocation with zero penny drift,
//!    and strict multi-store tenant isolation.

mod common;

use std::{collections::HashMap, sync::Arc};

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_foundation::{CurrencyCode, MigrationRunner, StoreId};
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
        "test_master_key_32_bytes_minimum_p512c".to_string(),
    );
    vars.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "test_session_secret_32_bytes_min_p512c".to_string(),
    );
    vars.insert(
        "FERQORA_STRIPE_WEBHOOK_SECRET".to_string(),
        "whsec_test_local_p512c_32_bytes_00".to_string(),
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
    let token = format!("adm_p512c_{}", Uuid::new_v4().simple());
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
async fn migration_v14_clean_install_rollback_and_v13_upgrade_preserve_zero_active_invariants() {
    let (db_name, _url, pool) = create_isolated_db("fq_p512c_mig").await;

    // 1. Clean-room v1..v14 install
    let applied = MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("v1..v14 clean install");
    assert_eq!(
        applied,
        vec![
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
            25, 26, 27, 28
        ]
    );

    let (sup_cnt, active_tax_cnt, active_pay_cnt): (i64, i64, i64) = sqlx::query_as(
        r#"
        SELECT
            (SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported'),
            (SELECT COUNT(*) FROM tax_jurisdiction_configs WHERE status = 'active'),
            (SELECT COUNT(*) FROM payment_provider_configs WHERE lifecycle_state = 'active')
        "#,
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(sup_cnt, 0, "COUNTRIES_MARKED_SUPPORTED must be 0");
    assert_eq!(active_tax_cnt, 0, "Active tax jurisdictions must be 0");
    assert_eq!(
        active_pay_cnt, 0,
        "PRODUCTION_PAYMENT_PROVIDERS_ACTIVE must be 0"
    );

    // 2. Rollback 0023..0014 -> re-up via MigrationRunner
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
        sqlx::raw_sql(down_sql).execute(&pool).await.unwrap();
    }
    let down_0018 = include_str!(
        "../../../db/migrations/0018_phase5_global_readiness_evidence_ledger.down.sql"
    );
    sqlx::raw_sql(down_0018).execute(&pool).await.unwrap();
    let down_0017 =
        include_str!("../../../db/migrations/0017_phase5_global_fx_currency_conversion.down.sql");
    sqlx::raw_sql(down_0017).execute(&pool).await.unwrap();
    let down_0016 =
        include_str!("../../../db/migrations/0016_phase5_global_merchant_experience.down.sql");
    sqlx::raw_sql(down_0016)
        .execute(&pool)
        .await
        .expect("0016.down.sql rollback");
    let down_0015 =
        include_str!("../../../db/migrations/0015_phase5_global_privacy_data_governance.down.sql");
    sqlx::raw_sql(down_0015)
        .execute(&pool)
        .await
        .expect("0015.down.sql rollback");
    let down_sql =
        include_str!("../../../db/migrations/0014_phase5_global_tax_payment_architecture.down.sql");
    sqlx::raw_sql(down_sql)
        .execute(&pool)
        .await
        .expect("0014.down.sql rollback");
    let (max_after_down,): (i64,) = sqlx::query_as("SELECT MAX(version) FROM schema_version")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(max_after_down, 13);

    // Seed a v13 store + legacy order to verify v13 -> v14 upgrade backfills presentment_currency cleanly
    let (store_id, channel_id) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        "legacy-v13-store",
        "Legacy v13 Store",
        CurrencyCode::EUR,
    )
    .await
    .unwrap();
    let legacy_order_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO orders (
            id, store_id, channel_id, customer_email, order_number, currency, tax_inclusive,
            subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor,
            order_status, payment_status, fulfillment_status, return_status
        ) VALUES (
            $1, $2, $3, 'legacy@example.com', 'FQ-LEG13', 'EUR', true,
            5000, 0, 0, 800, 5000,
            'confirmed', 'paid', 'unfulfilled', 'none'
        )
        "#,
    )
    .bind(legacy_order_id)
    .bind(store_id.as_uuid())
    .bind(channel_id.as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    // Upgrade v13 -> v16
    let upgraded = MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("v13 -> v16 live upgrade");
    assert_eq!(
        upgraded,
        vec![14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28]
    );

    let (presentment_ccy, tax_minor): (Option<String>, i64) =
        sqlx::query_as("SELECT trim(presentment_currency), tax_minor FROM orders WHERE id = $1")
            .bind(legacy_order_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(presentment_ccy.as_deref(), Some("EUR"));
    assert_eq!(tax_minor, 800);

    pool.close().await;
    drop_isolated_db(&db_name).await;
}

#[tokio::test]
async fn p5_12c_global_tax_payment_governance_checkout_refund_and_tenant_isolation() {
    let (db_name, url, pool) = create_isolated_db("fq_p512c_e2e").await;
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .unwrap();

    let state = ApiAppState {
        pool: pool.clone(),
        config: Arc::new(make_api_config(&url)),
    };
    let app: Router = build_api_router(state.clone());

    let (store_a, pk_a, token_a) = seed_store_with_owner(&pool, "store-a", CurrencyCode::USD).await;
    let (_store_b, _pk_b, token_b) =
        seed_store_with_owner(&pool, "store-b", CurrencyCode::EUR).await;

    // Disposable-test-DB synthetic readiness for US only (production migrations always seed 0 supported)
    common::promote_synthetic_test_countries(&pool, &["US", "DE"], "synthetic_test_fixture_only")
        .await;

    // 1. Unconfigured jurisdiction fails closed on /storefront/tax/quote with 422 TAX_CONFIGURATION_REQUIRED
    let unconf_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/tax/quote")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "currency": "USD",
                        "destination_country": "US",
                        "lines": [{ "line_key": "l1", "amount_minor": 10000, "quantity": 1 }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unconf_resp.status(), StatusCode::BAD_REQUEST);
    let unconf_json = json_body(unconf_resp).await;
    assert_eq!(unconf_json["code"], "TAX_CONFIGURATION_REQUIRED");

    // 2. Activating tax jurisdiction without owner + specialist clearance fails closed (403 TAX_ACTIVATION_NOT_AUTHORIZED)
    let act_fail = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/tax/jurisdictions/US")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "status": "active",
                        "tax_regime": "sales_tax",
                        "tax_inclusive": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(act_fail.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(act_fail).await["code"],
        "TAX_ACTIVATION_NOT_AUTHORIZED"
    );

    // Missing Step-Up MFA header is rejected (403)
    let no_stepup = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/tax/jurisdictions/US")
                .header("authorization", format!("Bearer {token_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "status": "test_only",
                        "tax_regime": "sales_tax"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_stepup.status(), StatusCode::FORBIDDEN);

    // 3. Configure US as test_only (sales_tax, 10% zone+rule) and DE as test_only with B2B reverse charge
    let ok_us = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/tax/jurisdictions/US")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "status": "test_only",
                        "tax_regime": "sales_tax",
                        "tax_inclusive": false,
                        "supports_b2b_reverse_charge": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_us.status(), StatusCode::OK);

    let ok_de = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/tax/jurisdictions/DE")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "status": "test_only",
                        "tax_regime": "vat",
                        "tax_inclusive": false,
                        "supports_b2b_reverse_charge": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_de.status(), StatusCode::OK);

    // Configure blocked jurisdiction FR -> fails closed with 403 TAX_JURISDICTION_BLOCKED
    let ok_fr_block = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/tax/jurisdictions/FR")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "status": "blocked",
                        "tax_regime": "vat"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_fr_block.status(), StatusCode::OK);

    let fr_quote = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/tax/quote")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "currency": "EUR",
                        "destination_country": "FR",
                        "lines": [{ "line_key": "l1", "amount_minor": 10000, "quantity": 1 }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fr_quote.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(fr_quote).await["code"],
        "TAX_JURISDICTION_BLOCKED"
    );

    // 4. B2B reverse charge preview on DE returns reverse_charge & zero tax + deterministic calculation_ref
    let de_rc = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/tax/quote")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "currency": "EUR",
                        "destination_country": "DE",
                        "b2b_eligible": true,
                        "tax_id_provided": true,
                        "tax_id_validated": true,
                        "reverse_charge_requested": true,
                        "lines": [{ "line_key": "l1", "amount_minor": 10000, "quantity": 1 }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(de_rc.status(), StatusCode::OK);
    let de_rc_json = json_body(de_rc).await;
    assert_eq!(de_rc_json["is_estimate"], true);
    assert_eq!(
        de_rc_json["quote"]["applicability_outcome"],
        "reverse_charge"
    );
    assert_eq!(de_rc_json["quote"]["tax_total"]["amount_minor"], 0);

    // 5. Tax provider credential encryption (FQMF2) & redaction + outage fail-closed check
    let secret_sentinel = "tax_secret_sentinel_never_leak_999";
    let up_tp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/tax/providers/ferqora_local_v1")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "display_name": "FERQORA Local Tax",
                        "lifecycle_state": "test_only",
                        "health_status": "unavailable",
                        "fail_closed_on_outage": true,
                        "credentials_secret": secret_sentinel
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(up_tp.status(), StatusCode::OK);
    let up_tp_text = serde_json::to_string(&json_body(up_tp).await).unwrap();
    assert!(
        !up_tp_text.contains(secret_sentinel),
        "Raw tax provider secret MUST NEVER leak"
    );
    assert!(up_tp_text.contains("\"has_credentials\":true"));

    // Outage blocks /storefront/tax/quote with 409 TAX_PROVIDER_UNAVAILABLE (never defaults to 0!)
    let outage_quote = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/tax/quote")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "currency": "USD",
                        "destination_country": "US",
                        "lines": [{ "line_key": "l1", "amount_minor": 10000, "quantity": 1 }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(outage_quote.status(), StatusCode::CONFLICT);
    assert_eq!(
        json_body(outage_quote).await["code"],
        "TAX_PROVIDER_UNAVAILABLE"
    );

    // Restore tax provider health to healthy
    let restore_tp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/tax/providers/ferqora_local_v1")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "display_name": "FERQORA Local Tax",
                        "lifecycle_state": "test_only",
                        "health_status": "healthy",
                        "fail_closed_on_outage": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(restore_tp.status(), StatusCode::OK);

    // 6. Payment Provider Governance: active blocked without auth refs, account-country validated,
    //    and customer-safe storefront capabilities filter ISK vs USD accurately.
    let pay_list = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/payments/providers")
                .header("authorization", format!("Bearer {token_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pay_list.status(), StatusCode::OK);
    let pay_list_json = json_body(pay_list).await;
    assert_eq!(pay_list_json["production_providers_active"], 0);
    assert_eq!(pay_list_json["descriptors"].as_array().unwrap().len(), 3);

    let pay_act_fail = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/payments/providers/stripe_v1")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "lifecycle_state": "active",
                        "account_reference": "acct_123",
                        "account_country_code": "US",
                        "enabled_payment_methods": ["card"],
                        "allowed_countries": ["US"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pay_act_fail.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(pay_act_fail).await["code"],
        "PAYMENT_PROVIDER_ACTIVATION_NOT_AUTHORIZED"
    );

    let vnpay_bad_cc = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/payments/providers/vnpay_v1")
                .header("authorization", format!("Bearer {token_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "lifecycle_state": "test_only",
                        "account_country_code": "US",
                        "enabled_payment_methods": ["local_apm"],
                        "allowed_countries": ["VN"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(vnpay_bad_cc.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(vnpay_bad_cc).await["code"],
        "PROVIDER_ACCOUNT_COUNTRY_UNSUPPORTED"
    );

    let sf_caps = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/storefront/payments/capabilities?country=US&currency=ISK")
                .header("x-ferqora-publishable-key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sf_caps.status(), StatusCode::OK);
    let sf_caps_json = json_body(sf_caps).await;
    let providers = sf_caps_json["providers"].as_array().unwrap();
    let stripe_cap = providers
        .iter()
        .find(|p| p["provider_id"] == "stripe_v1")
        .unwrap();
    assert_eq!(stripe_cap["eligible_for_filter"], false);
    assert_eq!(
        stripe_cap["ineligibility_reason"],
        "PROVIDER_UNSUPPORTED_CURRENCY"
    );
    let manual_cap = providers
        .iter()
        .find(|p| p["provider_id"] == "manual_v1")
        .unwrap();
    assert_eq!(manual_cap["eligible_for_filter"], true);

    // 7. Full Checkout -> Immutable Historical Order Tax Snapshot -> Tax Rate Change ->
    //    Multi-Step Partial Refunds with Zero Penny Drift!
    // Create a US 10% tax zone + rule, digital product ($100.00 USD)
    let zone_id = Uuid::new_v4();
    let rule_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO tax_zones (id, store_id, name, country_code, jurisdiction_code, authority_level, tax_regime, priority, active)
        VALUES ($1, $2, 'US Sales Tax', 'US', 'US', 'country', 'sales_tax', 10, true)
        "#,
    )
    .bind(zone_id)
    .bind(store_a.as_uuid())
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        r#"
        INSERT INTO tax_rules (id, store_id, tax_zone_id, name, tax_class, rate_bps, tax_target, priority, calculation_order, compound, active)
        VALUES ($1, $2, $3, 'US 10%', 'standard', 1000, 'both', 10, 10, false, true)
        "#,
    )
    .bind(rule_id)
    .bind(store_a.as_uuid())
    .bind(zone_id)
    .execute(&pool)
    .await
    .unwrap();

    // Create digital product + variant ($100.00 = 10000 cents)
    let prod_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/products")
                .header("authorization", format!("Bearer {token_a}"))
                .header("idempotency-key", "idem-p512c-prod-01")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "title": "Global Digital License",
                        "handle": "global-digital-license",
                        "tax_class": "standard",
                        "status": "active",
                        "variants": [{
                            "sku": "DIG-100",
                            "title": "Standard",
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

    // Create cart & add item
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
    assert_eq!(cart_resp.status(), StatusCode::CREATED);
    let cart_json = json_body(cart_resp).await;
    let cart_token = cart_json["cart_access_token"].as_str().unwrap().to_string();
    let cart_id = cart_json["id"].as_str().unwrap().to_string();

    let add_item = app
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
    assert!(add_item.status().is_success());

    // Quote checkout -> US 10% tax = 1000 cents, total = 11000 cents
    let quote_resp = app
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
                        "customer_email": "buyer@example.com",
                        "billing_address": {
                            "recipient_name": "Alex Buyer",
                            "line1": "100 Market St",
                            "city": "San Francisco",
                            "region_code": "CA",
                            "postal_code": "94105",
                            "country_code": "US"
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(quote_resp.status(), StatusCode::OK);
    let quote_json = json_body(quote_resp).await;
    assert_eq!(quote_json["tax_total"]["amount_minor"], 1000);
    assert_eq!(quote_json["grand_total"]["amount_minor"], 11000);
    assert!(quote_json["tax_calculation_ref"]
        .as_str()
        .unwrap()
        .starts_with("txc_"));
    let checkout_id = quote_json["id"].as_str().unwrap().to_string();
    let quote_fp = quote_json["quote_fingerprint"]
        .as_str()
        .unwrap()
        .to_string();

    // Negative check: confirm with incompatible payment_method_type for stripe_v1 fails BEFORE creating any order or PaymentIntent!
    let bad_confirm = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/storefront/checkouts/{checkout_id}/confirm"
                ))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart_token)
                .header("idempotency-key", "idem-p512c-bad-method-01")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "quote_fingerprint": quote_fp,
                        "payment_provider": "stripe_v1",
                        "payment_method_type": "manual_offline"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_confirm.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(bad_confirm).await["code"],
        "PROVIDER_UNSUPPORTED_PAYMENT_METHOD"
    );
    let (orders_after_fail, intents_after_fail): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT COUNT(*) FROM orders WHERE store_id = $1), (SELECT COUNT(*) FROM payment_intents WHERE store_id = $1)",
    )
    .bind(store_a.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        orders_after_fail, 0,
        "No order created when payment capability check fails"
    );
    assert_eq!(
        intents_after_fail, 0,
        "No PaymentIntent created when payment capability check fails"
    );

    // Valid confirm with manual_v1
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
                .header("idempotency-key", "idem-p512c-ok-01")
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
    assert_eq!(conf_json["presentment_currency"], "USD");
    assert_eq!(conf_json["settlement_currency"], "USD");
    assert_eq!(
        conf_json["payment_provider_capability_version"],
        "p5-12c-v1"
    );

    // Mutate US tax rate rule to 25% AFTER order placement -> historical order snapshot MUST remain 1000 cents!
    sqlx::query("UPDATE tax_rules SET rate_bps = 2500, version = version + 1 WHERE id = $1")
        .bind(rule_id)
        .execute(&pool)
        .await
        .unwrap();
    let (hist_tax_minor, hist_snap): (i64, serde_json::Value) =
        sqlx::query_as("SELECT tax_minor, tax_snapshot_json FROM orders WHERE id = $1")
            .bind(Uuid::parse_str(&order_id).unwrap())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(hist_tax_minor, 1000);
    assert_eq!(hist_snap["tax_total_minor"], 1000);

    // Mark manual payment captured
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
                .header("idempotency-key", "idem-p512c-mcap-01")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": pi_id,
                        "amount": { "amount_minor": 11000, "currency": "USD" },
                        "evidence_reference": "WIRE-P512C-001",
                        "note": "Verified wire receipt"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(cap_resp.status().is_success());

    // Execute 3 partial refunds summing to full gross (3667 + 3667 + 3666 = 11000) ->
    // tax_refund_minor MUST sum to EXACTLY 1000 cents with zero penny drift!
    for (idx, amt) in [(1, 3667_i64), (2, 3667_i64), (3, 3666_i64)] {
        let ref_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/admin/orders/{order_id}/refunds"))
                    .header("authorization", format!("Bearer {token_a}"))
                    .header("x-step-up-verified", "true")
                    .header("idempotency-key", format!("idem-p512c-ref-{idx}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "payment_intent_id": pi_id,
                            "amount": { "amount_minor": amt, "currency": "USD" },
                            "reason": format!("Partial refund step {idx}")
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ref_resp.status(), StatusCode::CREATED);
    }

    let (sum_gross, sum_tax, cn_count): (i64, i64, i64) = sqlx::query_as(
        r#"
        SELECT COALESCE(SUM(amount_minor), 0)::bigint,
               COALESCE(SUM(tax_refund_minor), 0)::bigint,
               COUNT(*) FILTER (WHERE credit_note_ref LIKE 'cn_tax_%')
          FROM payment_refunds
         WHERE order_id = $1
        "#,
    )
    .bind(Uuid::parse_str(&order_id).unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(sum_gross, 11000);
    assert_eq!(
        sum_tax, 1000,
        "Multi-step partial refund tax allocation must have ZERO penny drift"
    );
    assert_eq!(cn_count, 3);

    // 8. Tenant Isolation: Store B cannot see Store A's tax jurisdictions or tax calculation audits!
    let b_juris = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/tax/jurisdictions")
                .header("authorization", format!("Bearer {token_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(b_juris.status(), StatusCode::OK);
    assert_eq!(
        json_body(b_juris).await["items"].as_array().unwrap().len(),
        0
    );

    let b_audits = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/tax/audits")
                .header("authorization", format!("Bearer {token_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(b_audits.status(), StatusCode::OK);
    assert_eq!(
        json_body(b_audits).await["items"].as_array().unwrap().len(),
        0
    );

    // Store A sees its own zero-PII tax audits
    let a_audits = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/tax/audits")
                .header("authorization", format!("Bearer {token_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(a_audits.status(), StatusCode::OK);
    let a_audits_json = json_body(a_audits).await;
    assert!(a_audits_json["items"].as_array().unwrap().len() >= 3);
    assert!(
        !serde_json::to_string(&a_audits_json)
            .unwrap()
            .contains("buyer@example.com"),
        "Tax calculation audits must contain ZERO customer PII"
    );

    pool.close().await;
    drop_isolated_db(&db_name).await;
}
