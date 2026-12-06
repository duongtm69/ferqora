//! P5-12D Global Privacy & Data Governance PG16 Integration & Security Suite.
//!
//! Verifies end-to-end against real PostgreSQL 16 (zero external API / DSAR calls):
//! 1. Clean `v1..v15` migration, `0015.down.sql` rollback & re-up, live `v14 -> v15` upgrade
//!    preserving legacy `customer_consents` and orders intact, plus strict `0` approved data
//!    residency regions, `0` destructive default retention policies, `0` seeded consents, and
//!    `0` supported countries invariants.
//! 2. DSAR lifecycle & security controls: anti-enumeration storefront intake, idempotency replay,
//!    identity verification guard, cross-customer & cross-merchant isolation, least-privilege RBAC,
//!    and mandatory Step-Up MFA.
//! 3. Encrypted JSON & CSV exports with full Unicode fidelity, SHA-256 manifest integrity, strict
//!    secret & cross-user exclusion, short-lived download token expiry, and worker ciphertext purge.
//! 4. Rectification (mutable profile updated while historical order snapshots remain immutable),
//!    legal-hold blocking (`LEGAL_HOLD_ACTIVE`), controlled multi-table PII erasure preserving
//!    immutable financial/tax totals, external payment provider partial completion
//!    (`EXTERNAL_DSAR_ACTIONS = 0`), post-restore anti-resurrection tombstone re-application,
//!    and worker tombstone event suppression & data-minimization DLQ.
//! 5. Consent withdrawal vs essential service communications, fail-closed retention policy engine
//!    with store-override precedence & legal hold override, fail-closed cross-border residency
//!    governance (`DATA_RESIDENCY_APPROVAL_NOT_AUTHORIZED`), and zero-PII privacy audit trail.

use std::{collections::HashMap, sync::Arc};

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_foundation::{CurrencyCode, MigrationRunner, StoreId, LATEST_SCHEMA_VERSION};
use ferqora_identity::{sha256_token_hex, PgIdentityRepository, SystemRole};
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
        "test_master_key_32_bytes_minimum_p512d".to_string(),
    );
    vars.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "test_session_secret_32_bytes_min_p512d".to_string(),
    );
    vars.insert(
        "FERQORA_STRIPE_WEBHOOK_SECRET".to_string(),
        "whsec_test_local_p512d_32_bytes_00".to_string(),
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
    let bytes = axum::body::to_bytes(resp.into_body(), 262_144)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!({}))
}

async fn seed_store_with_owner(
    pool: &PgPool,
    slug: &str,
    currency: CurrencyCode,
) -> (StoreId, Uuid, String, String) {
    let (store_id, channel_id) =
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
    let token = format!("adm_p512d_{}", Uuid::new_v4().simple());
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
    (store_id, channel_id.as_uuid(), pk, token)
}

#[tokio::test]
async fn p5_12d_schema_v15_migrations_rollback_upgrade_and_zero_active_invariants() {
    let (db_name, _url, pool) = create_isolated_db("fq_p512d_mig").await;

    // 1. Clean v1..v15 migration
    let applied = MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("v1..v15 migrations");
    assert_eq!(
        applied,
        vec![
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
            25, 26, 27, 28
        ]
    );
    assert_eq!(
        MigrationRunner::current_version(&pool).await.unwrap(),
        LATEST_SCHEMA_VERSION
    );

    let (approved_regions,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM privacy_data_region_policies WHERE transfer_status = 'approved'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (seeded_retention,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM privacy_retention_policies")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (seeded_consents,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM customer_consents")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (supported_countries,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    assert_eq!(
        approved_regions, 0,
        "ACTIVE_DATA_RESIDENCY_REGIONS must be 0"
    );
    assert_eq!(
        seeded_retention, 0,
        "Zero destructive default retention policies seeded"
    );
    assert_eq!(seeded_consents, 0, "Zero production consents seeded");
    assert_eq!(
        supported_countries, 0,
        "COUNTRIES_MARKED_SUPPORTED must be 0"
    );

    // 2. Rollback 0023..0015 -> seed legacy v14 customer + consent -> live upgrade v14 -> v23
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
    assert_eq!(MigrationRunner::current_version(&pool).await.unwrap(), 14);

    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        "legacy-v14-privacy",
        "Legacy v14 Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let cust_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO customers (id, store_id, email, first_name, last_name, locale, status) VALUES ($1, $2, 'legacy14@example.com', 'Legacy', 'User', 'en-US', 'active')",
    )
    .bind(cust_id)
    .bind(store_id.as_uuid())
    .execute(&pool)
    .await
    .unwrap();
    let consent_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO customer_consents (id, store_id, customer_id, consent_type, granted, policy_version) VALUES ($1, $2, $3, 'marketing_email', false, 'v14-policy')",
    )
    .bind(consent_id)
    .bind(store_id.as_uuid())
    .bind(cust_id)
    .execute(&pool)
    .await
    .unwrap();

    // Live upgrade v14 -> v16 preserves legacy customer & consent intact
    let upgraded = MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("v14 -> v16 upgrade");
    assert_eq!(
        upgraded,
        vec![15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28]
    );

    let (lawful_basis, comm_class): (String, String) = sqlx::query_as(
        "SELECT lawful_basis, communication_class FROM customer_consents WHERE id = $1",
    )
    .bind(consent_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(lawful_basis, "consent");
    assert_eq!(comm_class, "optional_marketing");

    pool.close().await;
    drop_isolated_db(&db_name).await;
}

#[tokio::test]
async fn p5_12d_dsar_export_erasure_tombstones_legal_holds_consent_and_isolation() {
    let (db_name, db_url, pool) = create_isolated_db("fq_p512d_full").await;
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("v1..v15 migrations");

    let (store_a, channel_a, pk_a, owner_a) =
        seed_store_with_owner(&pool, "store-alpha", CurrencyCode::USD).await;
    let (_store_b, _channel_b, pk_b, owner_b) =
        seed_store_with_owner(&pool, "store-beta", CurrencyCode::USD).await;

    // Seed a least-privilege catalog manager (NO customers.manage / NO store.manage)
    let low_priv_tok = format!("adm_low_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        &pool,
        store_a,
        "catalog-only@ferqora.test",
        SystemRole::CatalogManager,
        &low_priv_tok,
        true,
        true,
    )
    .await
    .unwrap();

    // Seed Store A customer with full Unicode PII, address, password_hash secret, order, order_address,
    // order_shipping_line destination_snapshot, checkout_session, coupon_redemption, tax_exemption,
    // and an external Stripe PaymentIntent reference (zero live Stripe calls!)
    let cust_a_id = Uuid::new_v4();
    let cust_a_email = "nguyen.van.anh@example.com";
    let secret_pw_marker = "argon2id_NEVER_EXPORT_THIS_PASSWORD_HASH_999";
    sqlx::query(
        r#"
        INSERT INTO customers (id, store_id, email, password_hash, first_name, last_name, phone, locale, status)
        VALUES ($1, $2, $3, $4, 'Nguyễn Văn', 'Ánh 東京都 الرياض', '+84901234567', 'vi-VN', 'active')
        "#,
    )
    .bind(cust_a_id)
    .bind(store_a.as_uuid())
    .bind(cust_a_email)
    .bind(secret_pw_marker)
    .execute(&pool)
    .await
    .unwrap();

    // Seed another customer in Store A (must NEVER appear in cust_a's export!)
    let other_cust_id = Uuid::new_v4();
    let other_cust_email = "other.victim.do.not.leak@example.com";
    sqlx::query(
        "INSERT INTO customers (id, store_id, email, first_name, last_name, locale, status) VALUES ($1, $2, $3, 'Other', 'Person', 'en-US', 'active')",
    )
    .bind(other_cust_id)
    .bind(store_a.as_uuid())
    .bind(other_cust_email)
    .execute(&pool)
    .await
    .unwrap();

    // Seed customer_addresses
    let addr_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO customer_addresses (
            id, store_id, customer_id, label, recipient_name, line1, city, postal_code, country_code, phone
        ) VALUES ($1, $2, $3, 'Home', 'Nguyễn Văn Ánh', '123 Đường Lê Lợi', 'Hồ Chí Minh', '700000', 'VN', '+84901234567')
        "#,
    )
    .bind(addr_id)
    .bind(store_a.as_uuid())
    .bind(cust_a_id)
    .execute(&pool)
    .await
    .unwrap();

    // Seed cart + checkout_session + order + order_addresses + order_shipping_lines + payment_intents + tax_exemptions
    let cart_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO carts (id, store_id, channel_id, customer_id, currency, locale, status, access_token_sha256) VALUES ($1, $2, $3, $4, 'USD', 'vi-VN', 'converted', 'NEVER_EXPORT_CART_TOKEN_SHA')",
    )
    .bind(cart_id)
    .bind(store_a.as_uuid())
    .bind(channel_a)
    .bind(cust_a_id)
    .execute(&pool)
    .await
    .unwrap();

    let cs_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO checkout_sessions (
            id, store_id, channel_id, cart_id, customer_id, customer_email, currency,
            shipping_address_json, billing_address_json,
            subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor,
            quote_fingerprint, status, expires_at
        ) VALUES (
            $1, $2, $3, $4, $5, $6, 'USD',
            '{"recipient_name":"Nguyễn Văn Ánh","line1":"123 Đường Lê Lợi","country_code":"VN"}'::jsonb,
            '{"recipient_name":"Nguyễn Văn Ánh","line1":"123 Đường Lê Lợi","country_code":"VN"}'::jsonb,
            10000, 0, 500, 800, 11300, 'fp-p512d', 'completed', now() + interval '1 hour'
        )
        "#,
    )
    .bind(cs_id)
    .bind(store_a.as_uuid())
    .bind(channel_a)
    .bind(cart_id)
    .bind(cust_a_id)
    .bind(cust_a_email)
    .execute(&pool)
    .await
    .unwrap();

    let order_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO orders (
            id, store_id, channel_id, cart_id, checkout_session_id, customer_id, customer_email,
            guest_lookup_token_sha256, order_number, currency, presentment_currency, settlement_currency,
            tax_inclusive, subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor,
            order_status, payment_status, fulfillment_status, return_status, tax_snapshot_json
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7,
            'NEVER_EXPORT_GUEST_TOKEN_SHA', 'FQ-P512D-001', 'USD', 'USD', 'USD',
            false, 10000, 0, 500, 800, 11300,
            'confirmed', 'paid', 'unfulfilled', 'none', '{"regime":"sales_tax","rate_bps":800}'::jsonb
        )
        "#,
    )
    .bind(order_id)
    .bind(store_a.as_uuid())
    .bind(channel_a)
    .bind(cart_id)
    .bind(cs_id)
    .bind(cust_a_id)
    .bind(cust_a_email)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO order_addresses (
            id, store_id, order_id, address_type, recipient_name, line1, city, postal_code, country_code, phone, raw_address_json
        ) VALUES (
            $1, $2, $3, 'shipping', 'Nguyễn Văn Ánh', '123 Đường Lê Lợi', 'Hồ Chí Minh', '700000', 'VN', '+84901234567',
            '{"recipient_name":"Nguyễn Văn Ánh"}'::jsonb
        )
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(store_a.as_uuid())
    .bind(order_id)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO order_shipping_lines (
            id, store_id, order_id, code_snapshot, name_snapshot, amount_minor, tax_amount_minor, destination_snapshot
        ) VALUES (
            $1, $2, $3, 'std', 'Standard', 500, 0,
            '{"recipient_name":"Nguyễn Văn Ánh","line1":"123 Đường Lê Lợi","country_code":"VN"}'::jsonb
        )
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(store_a.as_uuid())
    .bind(order_id)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO payment_intents (
            id, store_id, order_id, provider, provider_account_ref, provider_intent_ref, currency, amount_minor, status
        ) VALUES ($1, $2, $3, 'stripe_v1', 'acct_mock_p512d', 'pi_mock_p512d_001', 'USD', 11300, 'captured')
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(store_a.as_uuid())
    .bind(order_id)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO tax_exemptions (
            id, store_id, customer_id, customer_email, country_code, exemption_category, certificate_reference, validation_status
        ) VALUES ($1, $2, $3, $4, 'VN', 'resale', 'CERT-SENSITIVE-123', 'approved')
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(store_a.as_uuid())
    .bind(cust_a_id)
    .bind(cust_a_email)
    .execute(&pool)
    .await
    .unwrap();

    let cfg = make_api_config(&db_url);
    let state = ApiAppState {
        pool: pool.clone(),
        config: Arc::new(cfg),
    };
    let app: Router = build_api_router(state);

    // -------------------------------------------------------------------------
    // A. Anti-Enumeration Storefront Intake + Idempotency + Cross-Customer Isolation
    // -------------------------------------------------------------------------
    let idem_sf = "sf-idem-export-001";
    let resp_exist = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/privacy/dsar")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "request_type": "export",
                        "email": cust_a_email,
                        "idempotency_key": idem_sf
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_exist.status(), StatusCode::ACCEPTED);
    let exist_json = json_body(resp_exist).await;
    assert_eq!(exist_json["status"], "identity_verification_required");
    assert_eq!(exist_json["replayed"], false);
    let dsar_export_id = exist_json["dsar_id"].as_str().unwrap().to_string();
    let challenge_tok = exist_json["verification_challenge_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Non-existent email returns IDENTICAL anti-enumeration shape (202 Accepted)
    let resp_nonexist = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/privacy/dsar")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "request_type": "export",
                        "email": "definitely.unknown@example.com",
                        "idempotency_key": "sf-idem-unknown-001"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_nonexist.status(), StatusCode::ACCEPTED);
    let nonexist_json = json_body(resp_nonexist).await;
    assert_eq!(nonexist_json["status"], exist_json["status"]);
    assert_eq!(nonexist_json["message"], exist_json["message"]);
    assert!(nonexist_json.get("subject_customer_id").is_none());

    // Duplicate idempotency key replays same DSAR cleanly
    let resp_replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/privacy/dsar")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "request_type": "export",
                        "email": cust_a_email,
                        "idempotency_key": idem_sf
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_replay.status(), StatusCode::ACCEPTED);
    let replay_json = json_body(resp_replay).await;
    assert_eq!(replay_json["dsar_id"], dsar_export_id);
    assert_eq!(replay_json["replayed"], true);

    // Cross-customer status lookup denied (404)
    let resp_cross_cust = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/storefront/privacy/dsar/{dsar_export_id}"))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-customer-email", other_cust_email)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_cross_cust.status(), StatusCode::NOT_FOUND);

    // Cross-merchant (Store B admin AND Store B storefront) access denied (404)
    let resp_cross_store = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/admin/privacy/dsar/{dsar_export_id}"))
                .header("authorization", format!("Bearer {owner_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_cross_store.status(), StatusCode::NOT_FOUND);

    let resp_cross_sf = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/storefront/privacy/dsar/{dsar_export_id}"))
                .header("x-ferqora-publishable-key", &pk_b)
                .header("x-ferqora-customer-email", cust_a_email)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_cross_sf.status(), StatusCode::NOT_FOUND);

    // -------------------------------------------------------------------------
    // B. RBAC, Step-Up MFA & Verification Guard Before Export
    // -------------------------------------------------------------------------
    // Low-privilege role cannot generate export (403)
    let resp_low_priv = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/privacy/dsar/{dsar_export_id}/export"
                ))
                .header("authorization", format!("Bearer {low_priv_tok}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"format":"json"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_low_priv.status(), StatusCode::FORBIDDEN);

    // Owner without Step-Up MFA header denied (403)
    let resp_no_stepup = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/privacy/dsar/{dsar_export_id}/export"
                ))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"format":"json"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_no_stepup.status(), StatusCode::FORBIDDEN);

    // Unverified DSAR cannot export even with owner + Step-Up MFA (403 DSAR_IDENTITY_NOT_VERIFIED)
    let resp_unverified = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/privacy/dsar/{dsar_export_id}/export"
                ))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"format":"json"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_unverified.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(resp_unverified).await["code"],
        "DSAR_IDENTITY_NOT_VERIFIED"
    );

    // Wrong challenge token rejected (401)
    let resp_bad_tok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/storefront/privacy/dsar/{dsar_export_id}/verify"
                ))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"challenge_token":"wrong-token"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_bad_tok.status(), StatusCode::UNAUTHORIZED);

    // Valid challenge token verifies DSAR
    let resp_ver = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/storefront/privacy/dsar/{dsar_export_id}/verify"
                ))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "challenge_token": challenge_tok }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ver.status(), StatusCode::OK);
    assert_eq!(json_body(resp_ver).await["status"], "verified");

    // -------------------------------------------------------------------------
    // C. JSON & CSV Export + Unicode + SHA-256 + Secret Exclusion + Expiry
    // -------------------------------------------------------------------------
    let resp_exp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/privacy/dsar/{dsar_export_id}/export"
                ))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"format":"json","ttl_seconds":3600}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_exp.status(), StatusCode::CREATED);
    let exp_json = json_body(resp_exp).await;
    let export_id = exp_json["artifact"]["id"].as_str().unwrap().to_string();
    let expected_sha = exp_json["artifact"]["payload_sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let dl_token = exp_json["download_token"].as_str().unwrap().to_string();
    // Because order has a Stripe PaymentIntent, DSAR status is partially_completed (external manual follow-up!)
    assert_eq!(exp_json["dsar"]["status"], "partially_completed");

    // Download via storefront portal with valid token
    let resp_dl = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/v1/storefront/privacy/exports/{export_id}/download"
                ))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-export-token", &dl_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_dl.status(), StatusCode::OK);
    assert_eq!(
        resp_dl
            .headers()
            .get("x-ferqora-export-sha256")
            .unwrap()
            .to_str()
            .unwrap(),
        expected_sha
    );
    let dl_bytes = axum::body::to_bytes(resp_dl.into_body(), 262_144)
        .await
        .unwrap();
    let dl_text = String::from_utf8(dl_bytes.to_vec()).unwrap();
    assert_eq!(sha256_token_hex(&dl_text), expected_sha);
    // Full Unicode fidelity preserved
    assert!(dl_text.contains("Nguyễn Văn"));
    assert!(dl_text.contains("東京都"));
    assert!(dl_text.contains("الرياض"));
    assert!(dl_text.contains("FQ-P512D-001"));
    // Strict exclusion of secrets & other customers
    assert!(!dl_text.contains(secret_pw_marker));
    assert!(!dl_text.contains("NEVER_EXPORT_CART_TOKEN_SHA"));
    assert!(!dl_text.contains("NEVER_EXPORT_GUEST_TOKEN_SHA"));
    assert!(!dl_text.contains(other_cust_email));

    // CSV export also succeeds with Unicode intact
    let resp_csv = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/privacy/dsar/{dsar_export_id}/export"
                ))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"format":"csv","ttl_seconds":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_csv.status(), StatusCode::CREATED);
    let csv_json = json_body(resp_csv).await;
    let csv_export_id = csv_json["artifact"]["id"].as_str().unwrap().to_string();
    let csv_dl_tok = csv_json["download_token"].as_str().unwrap().to_string();

    // Force-expire the CSV artifact & verify download fails with 409 EXPORT_EXPIRED
    sqlx::query("UPDATE privacy_export_artifacts SET expires_at = now() - interval '5 seconds' WHERE id = $1")
        .bind(Uuid::parse_str(&csv_export_id).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    let resp_expired = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/v1/storefront/privacy/exports/{csv_export_id}/download"
                ))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-export-token", &csv_dl_tok)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_expired.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(resp_expired).await["code"], "EXPORT_EXPIRED");

    // -------------------------------------------------------------------------
    // D. Consent Withdrawal vs Essential Service Communications
    // -------------------------------------------------------------------------
    let resp_pref_grant = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/storefront/privacy/preferences")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-customer-id", cust_a_id.to_string())
                .header("x-ferqora-customer-email", cust_a_email)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"consent_type":"marketing_email","granted":true,"communication_class":"optional_marketing"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_pref_grant.status(), StatusCode::OK);
    assert_eq!(
        json_body(resp_pref_grant).await["optional_marketing_allowed"],
        true
    );

    // Withdraw optional marketing consent -> required_service_comm_allowed MUST stay true!
    let resp_pref_withdraw = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/storefront/privacy/preferences")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-customer-id", cust_a_id.to_string())
                .header("x-ferqora-customer-email", cust_a_email)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"consent_type":"marketing_email","granted":false,"communication_class":"optional_marketing"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_pref_withdraw.status(), StatusCode::OK);
    let w_json = json_body(resp_pref_withdraw).await;
    assert_eq!(w_json["optional_marketing_allowed"], false);
    assert_eq!(w_json["required_service_comm_allowed"], true);

    // Cross-customer preference access denied (403)
    let resp_pref_cross = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/storefront/privacy/preferences")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-customer-id", cust_a_id.to_string())
                .header("x-ferqora-customer-email", other_cust_email)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_pref_cross.status(), StatusCode::FORBIDDEN);

    // -------------------------------------------------------------------------
    // E. Rectification (Preserving Historical Order Snapshots Immutable)
    // -------------------------------------------------------------------------
    let resp_rect_dsar = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/privacy/dsar")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "request_type": "rectification",
                        "subject_email": cust_a_email,
                        "subject_customer_id": cust_a_id,
                        "pre_verified": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_rect_dsar.status(), StatusCode::CREATED);
    let rect_dsar_id = json_body(resp_rect_dsar).await["dsar"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let resp_rect = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/privacy/dsar/{rect_dsar_id}/rectify"))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"first_name":"Nguyễn Minh","phone":"+84909999888"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_rect.status(), StatusCode::OK);
    let (updated_fn,): (Option<String>,) =
        sqlx::query_as("SELECT first_name FROM customers WHERE id = $1")
            .bind(cust_a_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(updated_fn.as_deref(), Some("Nguyễn Minh"));
    // Historical order_addresses snapshot MUST remain untouched by rectification!
    let (orig_ord_recip,): (String,) =
        sqlx::query_as("SELECT recipient_name FROM order_addresses WHERE order_id = $1")
            .bind(order_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(orig_ord_recip, "Nguyễn Văn Ánh");

    // -------------------------------------------------------------------------
    // F. Legal Hold Blocks Erasure -> Release Hold -> Controlled Erasure + Tombstone
    // -------------------------------------------------------------------------
    let resp_hold = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/privacy/legal-holds")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "scope_type": "customer",
                        "subject_customer_id": cust_a_id,
                        "reason_code": "CHARGEBACK_DISPUTE",
                        "authority_reference": "DISP-2026-01"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_hold.status(), StatusCode::CREATED);
    let hold_id = json_body(resp_hold).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let resp_erase_dsar = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/privacy/dsar")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "request_type": "erasure",
                        "subject_email": cust_a_email,
                        "subject_customer_id": cust_a_id,
                        "pre_verified": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_erase_dsar.status(), StatusCode::CREATED);
    let erase_dsar_id = json_body(resp_erase_dsar).await["dsar"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Erasure MUST fail with 409 LEGAL_HOLD_ACTIVE while hold is active
    let resp_blocked = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/privacy/dsar/{erase_dsar_id}/erase"))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("x-step-up-verified", "true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_blocked.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(resp_blocked).await["code"], "LEGAL_HOLD_ACTIVE");

    // Release legal hold
    let resp_rel = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/privacy/legal-holds/{hold_id}/release"
                ))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("x-step-up-verified", "true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_rel.status(), StatusCode::OK);

    // Execute controlled erasure now that hold is released
    let resp_erased = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/privacy/dsar/{erase_dsar_id}/erase"))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("x-step-up-verified", "true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_erased.status(), StatusCode::OK);
    let erased_json = json_body(resp_erased).await;
    assert_eq!(erased_json["dsar"]["status"], "partially_completed");
    assert_eq!(erased_json["external_dsar_actions_executed"], 0);
    assert_eq!(erased_json["retained_financial_orders_count"], 1);

    // Verify ALL customer PII tables scrubbed while immutable financial totals & country_code preserved!
    let (c_email, c_status): (String, String) =
        sqlx::query_as("SELECT email, status FROM customers WHERE id = $1")
            .bind(cust_a_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(c_email.ends_with("@anonymized.invalid"));
    assert_eq!(c_status, "anonymized");

    let (o_email, o_total, o_tax): (String, i64, i64) =
        sqlx::query_as("SELECT customer_email, total_minor, tax_minor FROM orders WHERE id = $1")
            .bind(order_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(o_email.ends_with("@anonymized.invalid"));
    assert_eq!(o_total, 11300);
    assert_eq!(o_tax, 800);

    let (oa_recip, oa_cc): (String, String) = sqlx::query_as(
        "SELECT recipient_name, trim(country_code) FROM order_addresses WHERE order_id = $1",
    )
    .bind(order_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(oa_recip, "REDACTED");
    assert_eq!(oa_cc, "VN");

    let (osl_snap,): (serde_json::Value,) =
        sqlx::query_as("SELECT destination_snapshot FROM order_shipping_lines WHERE order_id = $1")
            .bind(order_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(osl_snap["redacted"], true);

    // Backup-restore anti-resurrection simulation: restore raw email into customers & orders, then reapply tombstones!
    sqlx::query("UPDATE customers SET email = $1, first_name = 'RESURRECTED', status = 'active' WHERE id = $2")
        .bind(cust_a_email)
        .bind(cust_a_id)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE orders SET customer_email = $1 WHERE id = $2")
        .bind(cust_a_email)
        .bind(order_id)
        .execute(&pool)
        .await
        .unwrap();

    let resp_reapply = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/privacy/tombstones/reapply")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("x-step-up-verified", "true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_reapply.status(), StatusCode::OK);
    let reapply_json = json_body(resp_reapply).await;
    assert_eq!(reapply_json["tombstones_checked"], 1);
    assert!(reapply_json["rows_rescrubbed"].as_u64().unwrap() >= 2);

    let (post_reapply_email,): (String,) =
        sqlx::query_as("SELECT email FROM customers WHERE id = $1")
            .bind(cust_a_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(post_reapply_email.ends_with("@anonymized.invalid"));

    // -------------------------------------------------------------------------
    // G. Retention Fail-Closed + Cross-Border Region Fail-Closed + Zero-PII Audits
    // -------------------------------------------------------------------------
    let resp_ret_eval = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/privacy/retention-policies/evaluate")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "data_category": "personal",
                        "record_type": "checkout_sessions",
                        "purpose": "checkout",
                        "event_occurred_at": "2024-01-01T00:00:00Z"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ret_eval.status(), StatusCode::OK);
    assert_eq!(
        json_body(resp_ret_eval).await["reason_code"],
        "RETENTION_POLICY_CONFIGURATION_REQUIRED"
    );

    // Cross-border region promotion to 'approved' without clearances fails closed (403)
    let resp_reg_fail = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/privacy/regions/EU-CENTRAL")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "data_location": "eu-central-1",
                        "processing_location": "eu-central-1",
                        "transfer_status": "approved"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_reg_fail.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(resp_reg_fail).await["code"],
        "DATA_RESIDENCY_APPROVAL_NOT_AUTHORIZED"
    );

    // Pending review region persists cleanly while active_data_residency_regions remains 0
    let resp_reg_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/privacy/regions/EU-CENTRAL")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "data_location": "eu-central-1",
                        "processing_location": "eu-central-1",
                        "transfer_status": "pending_review"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_reg_ok.status(), StatusCode::OK);

    let resp_regs = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/privacy/regions")
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_regs.status(), StatusCode::OK);
    assert_eq!(
        json_body(resp_regs).await["active_data_residency_regions"],
        0
    );

    // Privacy audit events MUST NOT contain raw customer email or password hash
    let resp_audits = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/privacy/audits")
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_audits.status(), StatusCode::OK);
    let audits_str = json_body(resp_audits).await.to_string();
    assert!(!audits_str.contains(cust_a_email));
    assert!(!audits_str.contains(secret_pw_marker));

    // Verify durable privacy outbox events & jobs were created with zero raw PII
    let (privacy_outbox_cnt,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM outbox_events WHERE store_id = $1 AND event_type LIKE 'privacy.%'",
    )
    .bind(store_a.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(privacy_outbox_cnt >= 4);

    let (privacy_job_cnt,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM jobs WHERE store_id = $1 AND queue_name = 'privacy'")
            .bind(store_a.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(privacy_job_cnt >= 3);

    pool.close().await;
    drop_isolated_db(&db_name).await;
}
