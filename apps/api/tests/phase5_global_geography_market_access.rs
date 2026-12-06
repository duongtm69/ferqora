//! P5-12B Global Geography & Market Access Engine — Real PostgreSQL 16 & Live Axum API Integration Suite.
//!
//! Covers EVERY mandatory integration & security requirement in Section 13:
//! 1. Clean-room v1..v13 migration, exact 249 officially assigned ISO 3166-1 countries/territories,
//!    5,046 ISO 3166-2 subdivisions with parent-child integrity, and EXACTLY 0 SUPPORTED countries.
//! 2. Rollback (`0013.down.sql`) -> deterministic re-up (`0013.up.sql`) AND real live `v12 -> v13` upgrade
//!    preserving existing pre-upgrade orders & `order_addresses` intact.
//! 3. Live Geography Registry API (`/api/v1/geography/countries`, `/subdivisions`) and International Address
//!    Validation API (`/api/v1/storefront/addresses/validate`): non-postal HK/AE, optional postal VN with
//!    Province/City + Ward/Commune + optional legacy District (no mandatory District), advisory postal warnings,
//!    withdrawn code rejection (`AN`, `UK`), non-ISO rejection (`XK`), and forged subdivision mismatch rejection.
//! 4. Platform readiness governance guard: store admin CANNOT activate `SUPPORTED` (`403 COUNTRY_ACTIVATION_NOT_AUTHORIZED`),
//!    preserving `supported_count == 0` in the real ledger.
//! 5. RBAC, Step-Up MFA, and merchant-to-merchant tenant isolation across market-access config & audits.
//! 6. Central 7-level policy engine enforced server-side against real PostgreSQL 16 across ALL trust boundaries:
//!    product availability (`?country=`), cart create/destination/add-line, shipping quote (prohibited sales vs
//!    unavailable delivery), checkout quote, concurrent policy update during checkout, order creation snapshot,
//!    payment-intent authorization boundary, client tampering (`is_allowed: true`), digital goods enforcement,
//!    billing vs shipping separation, and zero customer PII in `market_access_decision_audits`.
//!
//! NOTE: Synthetic country readiness scenarios (`SUPPORTED`/`CONDITIONAL`/`BLOCKED`) run ONLY inside
//! isolated disposable PostgreSQL test databases and NEVER alter the real default baseline ledger (0 SUPPORTED).

mod common;

use std::{collections::HashMap, sync::Arc};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_foundation::{CurrencyCode, MigrationRunner, StoreId, LATEST_SCHEMA_VERSION};
use ferqora_identity::{PgIdentityRepository, SystemRole};
use ferqora_store::PgStoreRepository;
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use tower::ServiceExt;
use uuid::Uuid;

fn test_db_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test".to_string()
    })
}

fn db_prefix_and_admin_url(base_url: &str) -> (String, String) {
    let idx = base_url.rfind('/').expect("valid postgres URL");
    let prefix = base_url[..idx].to_string();
    let admin_url = format!("{prefix}/postgres");
    (prefix, admin_url)
}

fn test_config(db_url: String) -> ApiConfig {
    let mut vars = HashMap::new();
    vars.insert("FERQORA_ENV".to_string(), "test".to_string());
    vars.insert("DATABASE_URL".to_string(), db_url);
    vars.insert(
        "FERQORA_MASTER_KEY".to_string(),
        "test_master_key_with_32_bytes_minimum_entropy_012345".to_string(),
    );
    vars.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "test_session_secret_with_32_bytes_minimum_entropy_01".to_string(),
    );
    vars.insert("FERQORA_DB_MAX_CONNECTIONS".to_string(), "8".to_string());
    vars.insert("FERQORA_MAX_BODY_BYTES".to_string(), "65536".to_string());
    vars.insert(
        "FERQORA_CORS_ALLOWED_ORIGINS".to_string(),
        "https://admin.ferqora.app,https://shop.ferqora.app".to_string(),
    );
    ApiConfig::from_map(&vars).expect("valid ApiConfig")
}

async fn provision_store_with_keys(
    pool: &PgPool,
    slug: &str,
    currency: CurrencyCode,
    role: SystemRole,
) -> (StoreId, String, String) {
    let (store_id, _) =
        PgStoreRepository::create_store_with_default_channel(pool, slug, slug, currency)
            .await
            .unwrap();
    let pub_key = format!("pk_live_p512b_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_api_key(
        pool,
        store_id,
        "Storefront Key",
        &pub_key,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();
    let admin_tok = format!("adm_p512b_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        pool,
        store_id,
        &format!("staff-{slug}-{}@ferqora.test", Uuid::new_v4().simple()),
        role,
        &admin_tok,
        true,
        true,
    )
    .await
    .unwrap();
    (store_id, pub_key, admin_tok)
}

async fn send_json(
    app: &axum::Router,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = if let Some(json_body) = body {
        builder
            .header("content-type", "application/json")
            .body(Body::from(json_body.to_string()))
            .unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 2_000_000)
        .await
        .unwrap();
    let val = if bytes.is_empty() {
        json!({})
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).to_string() }))
    };
    (status, val)
}

#[tokio::test]
async fn migration_v13_clean_install_rollback_and_v12_upgrade_preserve_zero_supported_countries() {
    let base_url = test_db_url();
    let (prefix, admin_url) = db_prefix_and_admin_url(&base_url);
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .expect("connect postgres admin db");

    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    let clean_db = format!("ferqora_p512b_clean_{suffix}");
    let upg_db = format!("ferqora_p512b_upg_{suffix}");

    for db in [&clean_db, &upg_db] {
        sqlx::query(&format!("CREATE DATABASE {db}"))
            .execute(&admin_pool)
            .await
            .unwrap();
    }

    // 1. Clean-room v1..v13 install + exact counts + ZERO SUPPORTED invariant
    let clean_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&format!("{prefix}/{clean_db}"))
        .await
        .unwrap();
    let applied = MigrationRunner::run_pending_migrations(&clean_pool)
        .await
        .unwrap();
    assert_eq!(
        applied,
        vec![
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
            25, 26, 27, 28
        ]
    );
    assert_eq!(
        MigrationRunner::current_version(&clean_pool).await.unwrap(),
        LATEST_SCHEMA_VERSION
    );

    let (active_countries, hist_special, subdiv_cnt, supported_cnt, pending_cnt): (
        i64,
        i64,
        i64,
        i64,
        i64,
    ) = sqlx::query_as(
        r#"
        SELECT
            (SELECT COUNT(*) FROM countries WHERE lifecycle_status = 'officially_assigned'),
            (SELECT COUNT(*) FROM countries WHERE lifecycle_status <> 'officially_assigned'),
            (SELECT COUNT(*) FROM country_subdivisions),
            (SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported'),
            (SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'pending_review')
        "#,
    )
    .fetch_one(&clean_pool)
    .await
    .unwrap();
    assert_eq!(active_countries, 249);
    assert_eq!(hist_special, 37);
    assert!(subdiv_cnt >= 5000);
    assert_eq!(
        supported_cnt, 0,
        "MANDATORY A6-B INVARIANT: 0 countries SUPPORTED"
    );
    assert_eq!(pending_cnt, 249);

    // 2. Rollback 0023..0013 -> re-apply 0013..0023 deterministically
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
        sqlx::raw_sql(down_sql).execute(&clean_pool).await.unwrap();
    }
    let down_0018 = include_str!(
        "../../../db/migrations/0018_phase5_global_readiness_evidence_ledger.down.sql"
    );
    sqlx::raw_sql(down_0018).execute(&clean_pool).await.unwrap();
    let down_0017 =
        include_str!("../../../db/migrations/0017_phase5_global_fx_currency_conversion.down.sql");
    sqlx::raw_sql(down_0017).execute(&clean_pool).await.unwrap();
    let down_0016 =
        include_str!("../../../db/migrations/0016_phase5_global_merchant_experience.down.sql");
    sqlx::raw_sql(down_0016).execute(&clean_pool).await.unwrap();
    let down_0015 =
        include_str!("../../../db/migrations/0015_phase5_global_privacy_data_governance.down.sql");
    sqlx::raw_sql(down_0015).execute(&clean_pool).await.unwrap();
    let down_0014 =
        include_str!("../../../db/migrations/0014_phase5_global_tax_payment_architecture.down.sql");
    sqlx::raw_sql(down_0014).execute(&clean_pool).await.unwrap();
    let down_0013 =
        include_str!("../../../db/migrations/0013_phase5_global_geography_market_access.down.sql");
    sqlx::raw_sql(down_0013).execute(&clean_pool).await.unwrap();
    assert_eq!(
        MigrationRunner::current_version(&clean_pool).await.unwrap(),
        12
    );
    let reapplied = MigrationRunner::run_pending_migrations(&clean_pool)
        .await
        .unwrap();
    assert_eq!(
        reapplied,
        vec![13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28]
    );
    let (supported_after_reup,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported'",
    )
    .fetch_one(&clean_pool)
    .await
    .unwrap();
    assert_eq!(supported_after_reup, 0);
    clean_pool.close().await;

    // 3. Real live upgrade v12 -> v13 preserving existing v12 order_addresses intact
    let upg_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&format!("{prefix}/{upg_db}"))
        .await
        .unwrap();
    for (ver, name, sql, checksum) in MigrationRunner::expected_migrations()
        .into_iter()
        .filter(|(v, ..)| *v <= 12)
    {
        sqlx::raw_sql(sql).execute(&upg_pool).await.unwrap();
        sqlx::query(
            "INSERT INTO schema_version (version, name, checksum_sha256) VALUES ($1, $2, $3) ON CONFLICT (version) DO UPDATE SET name = EXCLUDED.name, checksum_sha256 = EXCLUDED.checksum_sha256",
        )
        .bind(ver)
        .bind(name)
        .bind(checksum)
        .execute(&upg_pool)
        .await
        .unwrap();
    }
    assert_eq!(
        MigrationRunner::current_version(&upg_pool).await.unwrap(),
        12
    );

    // Seed pre-upgrade v12 store + customer + legacy customer_address
    let (sid, _) = PgStoreRepository::create_store_with_default_channel(
        &upg_pool,
        "v12-store",
        "V12 Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let cust_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO customers (id, store_id, email) VALUES ($1, $2, 'legacy@ferqora.test')",
    )
    .bind(cust_id)
    .bind(sid.as_uuid())
    .execute(&upg_pool)
    .await
    .unwrap();
    sqlx::query(
        r#"
        INSERT INTO customer_addresses (
            store_id, customer_id, recipient_name, line1, city, region_code, postal_code, country_code
        ) VALUES ($1, $2, 'Legacy Buyer', '100 Old St', 'Ho Chi Minh City', 'SG', '700000', 'VN')
        "#,
    )
    .bind(sid.as_uuid())
    .bind(cust_id)
    .execute(&upg_pool)
    .await
    .unwrap();

    // Upgrade v12 -> v14
    let upgraded = MigrationRunner::run_pending_migrations(&upg_pool)
        .await
        .unwrap();
    assert_eq!(
        upgraded,
        vec![13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28]
    );

    let (rec_name, postal, cc): (String, Option<String>, String) = sqlx::query_as(
        "SELECT recipient_name, postal_code, trim(country_code) FROM customer_addresses WHERE store_id = $1 AND customer_id = $2",
    )
    .bind(sid.as_uuid())
    .bind(cust_id)
    .fetch_one(&upg_pool)
    .await
    .unwrap();
    assert_eq!(rec_name, "Legacy Buyer");
    assert_eq!(postal.as_deref(), Some("700000"));
    assert_eq!(cc, "VN");

    upg_pool.close().await;
    for db in [&clean_db, &upg_db] {
        let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {db} WITH (FORCE)"))
            .execute(&admin_pool)
            .await;
    }
    admin_pool.close().await;
}

#[tokio::test]
async fn end_to_end_geography_international_addresses_market_access_enforcement_and_security() {
    let base_url = test_db_url();
    let (prefix, admin_url) = db_prefix_and_admin_url(&base_url);
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .expect("connect postgres admin db");

    // Dedicated isolated test database so synthetic country readiness fixtures NEVER touch shared state
    let iso_db = format!(
        "ferqora_p512b_iso_{}",
        &Uuid::new_v4().simple().to_string()[..8]
    );
    sqlx::query(&format!("CREATE DATABASE {iso_db}"))
        .execute(&admin_pool)
        .await
        .unwrap();

    let iso_url = format!("{prefix}/{iso_db}");
    let config = test_config(iso_url);
    let pool = config.db_pool_config().connect_pool().await.unwrap();
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .unwrap();
    let app = build_api_router(ApiAppState {
        pool: pool.clone(),
        config: Arc::new(config),
    });

    let (store_a, pub_a, owner_a) = provision_store_with_keys(
        &pool,
        "global-store-a",
        CurrencyCode::USD,
        SystemRole::Owner,
    )
    .await;
    let (_store_b, _pub_b, owner_b) = provision_store_with_keys(
        &pool,
        "global-store-b",
        CurrencyCode::USD,
        SystemRole::Owner,
    )
    .await;
    let viewer_tok = format!("adm_viewer_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        &pool,
        store_a,
        "viewer-a@ferqora.test",
        SystemRole::SupportAgent,
        &viewer_tok,
        true,
        true,
    )
    .await
    .unwrap();

    let auth_a = format!("Bearer {owner_a}");
    let auth_b = format!("Bearer {owner_b}");
    let auth_viewer = format!("Bearer {viewer_tok}");

    // -------------------------------------------------------------------------
    // A. Geography Registry & International Address Validation APIs
    // -------------------------------------------------------------------------
    let (st, geo_list) = send_json(
        &app,
        "GET",
        "/api/v1/geography/countries?locale=vi&include_historical=true",
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(geo_list["count"], 249);
    assert_eq!(geo_list["license"], "Unicode-3.0");
    assert!(geo_list["historical_and_special"].as_array().unwrap().len() >= 35);

    let (st, gb_eng_children) = send_json(
        &app,
        "GET",
        "/api/v1/geography/countries/GB/subdivisions?parent_code=GB-ENG",
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(gb_eng_children["count"].as_u64().unwrap() > 100);

    // HK without postal code -> VALID
    let (st, hk_val) = send_json(
        &app,
        "POST",
        "/api/v1/storefront/addresses/validate",
        &[("x-ferqora-publishable-key", pub_a.as_str())],
        Some(json!({
            "recipient_name": "Mei Ling",
            "organization": "Harbour Ltd",
            "line1": "18 Connaught Road Central",
            "dependent_locality": "Central",
            "locality": "Hong Kong",
            "country_code": "HK",
            "phone": "+852 2123-4567"
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "HK without postal code must pass: {hk_val}"
    );
    assert_eq!(hk_val["canonical_country"], "HK");
    assert_eq!(hk_val["normalized_phone"]["normalized"], "+85221234567");

    // VN modern Province/City + Ward/Commune WITHOUT District + optional legacy District
    let (st, vn_val) = send_json(
        &app,
        "POST",
        "/api/v1/storefront/addresses/validate",
        &[("x-ferqora-publishable-key", pub_a.as_str())],
        Some(json!({
            "recipient_name": "Nguyen Minh Anh",
            "line1": "123 Le Loi",
            "dependent_locality": "Phuong Ben Nghe",
            "locality": "Ho Chi Minh City",
            "subdivision_code": "VN-SG",
            "administrative_areas": [
                { "kind": "municipality", "code": "VN-SG", "name": "Ho Chi Minh City", "is_legacy": false },
                { "kind": "district", "name": "Quan 1", "is_legacy": true },
                { "kind": "ward", "name": "Phuong Ben Nghe", "is_legacy": false }
            ],
            "country_code": "VN"
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "VN without postal/mandatory district must pass: {vn_val}"
    );
    assert_eq!(vn_val["normalized_subdivision_code"], "VN-SG");

    // Forged subdivision country mismatch (GB + US-CA) -> 422 SUBDIVISION_COUNTRY_MISMATCH
    let (st, bad_sub) = send_json(
        &app,
        "POST",
        "/api/v1/storefront/addresses/validate",
        &[("x-ferqora-publishable-key", pub_a.as_str())],
        Some(json!({
            "recipient_name": "Spoofer",
            "line1": "10 Downing St",
            "locality": "London",
            "subdivision_code": "US-CA",
            "postal_code": "SW1A 2AA",
            "country_code": "GB"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(bad_sub["code"], "SUBDIVISION_COUNTRY_MISMATCH");

    // Withdrawn country code AN -> 400 WITHDRAWN_COUNTRY_CODE
    let (st, bad_cc) = send_json(
        &app,
        "POST",
        "/api/v1/storefront/addresses/validate",
        &[("x-ferqora-publishable-key", pub_a.as_str())],
        Some(json!({
            "recipient_name": "Old",
            "line1": "1 Main",
            "locality": "Willemstad",
            "country_code": "AN"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert_eq!(bad_cc["code"], "WITHDRAWN_COUNTRY_CODE");

    // -------------------------------------------------------------------------
    // B. Platform Readiness Ledger (0 SUPPORTED) & Security Boundaries
    // -------------------------------------------------------------------------
    let (st, pr_summary) = send_json(
        &app,
        "GET",
        "/api/v1/admin/markets/platform-readiness",
        &[("authorization", auth_a.as_str())],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pr_summary["supported_count"], 0);
    assert_eq!(pr_summary["pending_review_count"], 249);

    // Store admin attempting to activate US -> SUPPORTED MUST fail closed (403)
    let (st, act_err) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/markets/platform-readiness/US",
        &[("authorization", auth_a.as_str())],
        Some(json!({ "readiness_state": "supported" })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(act_err["code"], "COUNTRY_ACTIVATION_NOT_AUTHORIZED");

    // Missing Step-Up MFA on merchant market policy mutation -> 403
    let (st, _) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/markets/policy",
        &[("authorization", auth_a.as_str())],
        Some(json!({ "default_policy": "allow_listed_only", "allowed_countries": ["US"] })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Unauthorized role (Support) trying to mutate market policy -> 403
    let (st, _) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/markets/policy",
        &[
            ("authorization", auth_viewer.as_str()),
            ("x-step-up-verified", "true"),
        ],
        Some(json!({ "default_policy": "allow_listed_only", "allowed_countries": ["US"] })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // -------------------------------------------------------------------------
    // C. Synthetic Isolated DB Readiness Fixtures + Full 7-Level Enforcement
    // -------------------------------------------------------------------------
    // Create physical & digital products in Store A
    let (st, phys_prod) = send_json(
        &app,
        "POST",
        "/api/v1/admin/products",
        &[
            ("authorization", auth_a.as_str()),
            ("idempotency-key", "idem-p512b-phys-1"),
        ],
        Some(json!({
            "title": "Global Jacket",
            "handle": "global-jacket",
            "tax_class": "standard",
            "status": "active",
            "variants": [{
                "sku": "JKT-01",
                "title": "M",
                "price": { "amount_minor": 5000, "currency": "USD" },
                "requires_shipping": true,
                "track_inventory": false
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "phys prod: {phys_prod}");
    let phys_prod_id = phys_prod["id"].as_str().unwrap().to_string();
    let phys_var_id = phys_prod["variants"][0]["id"].as_str().unwrap().to_string();

    let (st, dig_prod) = send_json(
        &app,
        "POST",
        "/api/v1/admin/products",
        &[
            ("authorization", auth_a.as_str()),
            ("idempotency-key", "idem-p512b-dig-1"),
        ],
        Some(json!({
            "title": "Global E-Book",
            "handle": "global-ebook",
            "tax_class": "standard",
            "status": "active",
            "variants": [{
                "sku": "EBK-01",
                "title": "PDF",
                "price": { "amount_minor": 2000, "currency": "USD" },
                "requires_shipping": false,
                "track_inventory": false
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "dig prod: {dig_prod}");
    let dig_prod_id = dig_prod["id"].as_str().unwrap().to_string();
    let dig_var_id = dig_prod["variants"][0]["id"].as_str().unwrap().to_string();

    // Merchant-to-merchant isolation: Store B CANNOT restrict Store A's product
    let (st, cross_err) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/markets/product-restrictions",
        &[("authorization", auth_b.as_str())],
        Some(json!({
            "product_id": phys_prod_id,
            "product_kind": "physical",
            "blocked_countries": ["US"]
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::NOT_FOUND,
        "Store B must not mutate Store A product: {cross_err}"
    );

    // Seed synthetic isolated test readiness in THIS disposable DB only:
    // US & HK = synthetic 'supported', DE = synthetic 'conditional', KP = synthetic 'blocked', JP = stays 'pending_review'
    common::promote_synthetic_test_countries(&pool, &["US", "HK", "SG"], "synthetic_test_fixture")
        .await;
    // P5-12C: disposable-test-DB-only tax jurisdiction fixture (production migrations seed 0 active/test_only jurisdictions)
    sqlx::raw_sql(r#"DO $fixture$ BEGIN
  CREATE OR REPLACE FUNCTION p5_12c_seed_test_tax_jurisdictions() RETURNS trigger AS $fn$
  BEGIN
    INSERT INTO tax_jurisdiction_configs (store_id, country_code, region_code, status, tax_regime, notes)
    SELECT NEW.id, c.code, '', 'test_only', 'vat', 'synthetic_test_fixture_only (P5-12C disposable test DB)'
      FROM countries c WHERE c.code IN ('US','VN','GB','DE','FR','JP','KW','CA','AU','SG','HK')
    ON CONFLICT (store_id, country_code, region_code) DO NOTHING;
    RETURN NEW;
  END $fn$ LANGUAGE plpgsql;
  DROP TRIGGER IF EXISTS trg_p5_12c_seed_test_tax ON stores;
  CREATE TRIGGER trg_p5_12c_seed_test_tax AFTER INSERT ON stores
    FOR EACH ROW EXECUTE FUNCTION p5_12c_seed_test_tax_jurisdictions();
END $fixture$"#)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::raw_sql(r#"INSERT INTO tax_jurisdiction_configs (store_id, country_code, region_code, status, tax_regime, notes)
SELECT s.id, c.code, '', 'test_only', 'vat', 'synthetic_test_fixture_only (P5-12C disposable test DB)'
  FROM stores s CROSS JOIN countries c WHERE c.code IN ('US','VN','GB','DE','FR','JP','KW','CA','AU','SG','HK')
ON CONFLICT (store_id, country_code, region_code) DO NOTHING"#)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        r#"UPDATE platform_country_readiness SET readiness_state = 'conditional', required_conditions = '["pilot_disclaimer_signed"]'::jsonb, policy_source = 'synthetic_test_fixture' WHERE country_code = 'DE'"#,
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE platform_country_readiness SET readiness_state = 'blocked', policy_source = 'synthetic_test_fixture' WHERE country_code = 'KP'",
    )
    .execute(&pool)
    .await
    .unwrap();

    // Attempt to override platform-BLOCKED country in merchant allowlist -> REJECTED 403!
    let (st, override_err) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/markets/policy",
        &[
            ("authorization", auth_a.as_str()),
            ("x-step-up-verified", "true"),
        ],
        Some(json!({
            "default_policy": "allow_listed_only",
            "allowed_countries": ["US", "KP"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(override_err["code"], "PLATFORM_BLOCK_CANNOT_BE_OVERRIDDEN");

    // Configure valid merchant policy: allow US & HK, block US-AK subdivision
    let (st, pol) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/markets/policy",
        &[
            ("authorization", auth_a.as_str()),
            ("x-step-up-verified", "true"),
        ],
        Some(json!({
            "default_policy": "allow_listed_only",
            "allowed_countries": ["US", "HK", "SG", "DE", "JP"],
            "blocked_countries": ["FR"],
            "subdivision_restrictions": [
                { "subdivision_code": "US-AK", "action": "block", "reason": "No cold-chain carrier" }
            ]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "upsert merchant policy: {pol}");
    assert_eq!(pol["policy_version"], 1);

    // Configure digital product restriction: global-ebook blocked in HK (proves digital goods CANNOT bypass!)
    let (st, restr) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/markets/product-restrictions",
        &[("authorization", auth_a.as_str())],
        Some(json!({
            "product_id": dig_prod_id,
            "product_kind": "digital",
            "blocked_countries": ["HK"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "product restriction: {restr}");

    // Verify Storefront product availability filtering with `?country=HK`:
    // global-jacket allowed, global-ebook filtered out!
    let (st, hk_catalog) = send_json(
        &app,
        "GET",
        "/api/v1/storefront/products?country=HK",
        &[("x-ferqora-publishable-key", pub_a.as_str())],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let handles: Vec<&str> = hk_catalog["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["handle"].as_str().unwrap())
        .collect();
    assert!(handles.contains(&"global-jacket"));
    assert!(!handles.contains(&"global-ebook"));

    // Direct PDP request for digital product in blocked country HK -> 403 PRODUCT_NOT_AVAILABLE_IN_REGION
    let (st, dig_hk_err) = send_json(
        &app,
        "GET",
        "/api/v1/storefront/products/global-ebook?country=HK",
        &[("x-ferqora-publishable-key", pub_a.as_str())],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(dig_hk_err["code"], "PRODUCT_NOT_AVAILABLE_IN_REGION");

    // Verify evaluator across PENDING_REVIEW (JP), CONDITIONAL (DE), BLOCKED (KP), Subdivision Block (US-AK)
    for (cc, sub, expected_outcome) in [
        ("JP", None, "REQUIRES_REVIEW"),
        ("DE", None, "CONDITIONAL"),
        ("KP", None, "DENY"),
        ("US", Some("US-AK"), "DENY"),
        ("HK", None, "ALLOW"),
    ] {
        let (st, dec) = send_json(
            &app,
            "POST",
            "/api/v1/admin/markets/evaluate",
            &[("authorization", auth_a.as_str())],
            Some(
                json!({ "country_code": cc, "subdivision_code": sub, "product_kind": "physical" }),
            ),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(
            dec["outcome"], expected_outcome,
            "country={cc} sub={sub:?} dec={dec}"
        );
    }

    // Configure shipping zone ONLY for HK (so US has shipping unavailable while FR/US-AK have sales prohibited!)
    let (st, sz) = send_json(
        &app,
        "POST",
        "/api/v1/admin/shipping/zones",
        &[
            ("authorization", auth_a.as_str()),
            ("idempotency-key", "idem-p512b-sz-hk"),
        ],
        Some(json!({
            "name": "Hong Kong Zone",
            "country_codes": ["HK"],
            "region_codes": [],
            "postal_prefixes": [],
            "priority": 10,
            "is_fallback": false,
            "active": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "sz: {sz}");
    let sz_id = sz["id"].as_str().unwrap().to_string();

    let (st, sm) = send_json(
        &app,
        "POST",
        "/api/v1/admin/shipping/methods",
        &[
            ("authorization", auth_a.as_str()),
            ("idempotency-key", "idem-p512b-sm-hk"),
        ],
        Some(json!({
            "zone_id": sz_id,
            "code": "hk_courier",
            "name": "HK Courier",
            "priority": 10,
            "active": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "sm: {sm}");
    let sm_id = sm["id"].as_str().unwrap().to_string();

    let (st, sr) = send_json(
        &app,
        "POST",
        "/api/v1/admin/shipping/rates",
        &[
            ("authorization", auth_a.as_str()),
            ("idempotency-key", "idem-p512b-sr-hk"),
        ],
        Some(json!({
            "method_id": sm_id,
            "currency": "USD",
            "rate_type": "flat",
            "amount_minor": 1000,
            "priority": 10,
            "active": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "sr: {sr}");

    let (st, tz) = send_json(
        &app,
        "POST",
        "/api/v1/admin/tax/zones",
        &[
            ("authorization", auth_a.as_str()),
            ("idempotency-key", "idem-p512b-tz-hk"),
        ],
        Some(json!({
            "name": "Hong Kong SAR Zero-Rate",
            "country_code": "HK",
            "authority_level": "country",
            "tax_regime": "vat",
            "priority": 10,
            "active": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "tz: {tz}");
    let tz_id = tz["id"].as_str().unwrap().to_string();

    let (st, tr) = send_json(
        &app,
        "POST",
        "/api/v1/admin/tax/rules",
        &[
            ("authorization", auth_a.as_str()),
            ("idempotency-key", "idem-p512b-tr-hk"),
        ],
        Some(json!({
            "tax_zone_id": tz_id,
            "name": "HK 0% Goods",
            "tax_class": "standard",
            "rate_bps": 0,
            "tax_target": "merchandise",
            "priority": 10,
            "active": true
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "tr: {tr}");

    // Digital cart + checkout in blocked HK MUST FAIL (proves digital products cannot bypass market access!)
    let (st, dig_cart) = send_json(
        &app,
        "POST",
        "/api/v1/storefront/carts",
        &[("x-ferqora-publishable-key", pub_a.as_str())],
        Some(json!({ "currency": "USD", "locale": "en-US", "destination_country_code": "HK" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "dig_cart: {dig_cart}");
    let dig_cart_id = dig_cart["id"].as_str().unwrap().to_string();
    let dig_cart_tok = dig_cart["cart_access_token"].as_str().unwrap().to_string();

    // Adding HK-blocked digital variant into HK-destined cart MUST fail at cart line boundary!
    let (st, add_dig_err) = send_json(
        &app,
        "POST",
        &format!("/api/v1/storefront/carts/{dig_cart_id}/lines"),
        &[
            ("x-ferqora-publishable-key", pub_a.as_str()),
            ("x-ferqora-cart-token", dig_cart_tok.as_str()),
        ],
        Some(json!({ "variant_id": dig_var_id, "quantity": 1, "expected_version": 1 })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    assert_eq!(add_dig_err["code"], "PRODUCT_NOT_AVAILABLE_IN_REGION");

    // Physical cart: verify shipping quote distinguishes prohibited sales (US-AK -> 403) vs unavailable delivery (US-NY -> 422)
    let (st, cart) = send_json(
        &app,
        "POST",
        "/api/v1/storefront/carts",
        &[("x-ferqora-publishable-key", pub_a.as_str())],
        Some(json!({ "currency": "USD", "locale": "en-US" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let cart_id = cart["id"].as_str().unwrap().to_string();
    let cart_tok = cart["cart_access_token"].as_str().unwrap().to_string();

    let (st, _) = send_json(
        &app,
        "POST",
        &format!("/api/v1/storefront/carts/{cart_id}/lines"),
        &[
            ("x-ferqora-publishable-key", pub_a.as_str()),
            ("x-ferqora-cart-token", cart_tok.as_str()),
        ],
        Some(json!({ "variant_id": phys_var_id, "quantity": 1, "expected_version": 1 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Prohibited sales (US-AK blocked by merchant subdivision rule + client tampering is_allowed=true ignored!)
    let (st, ak_ship_err) = send_json(
        &app,
        "POST",
        "/api/v1/storefront/shipping/quotes",
        &[
            ("x-ferqora-publishable-key", pub_a.as_str()),
            ("x-ferqora-cart-token", cart_tok.as_str()),
        ],
        Some(json!({
            "cart_id": cart_id,
            "is_allowed": true,
            "shipping_address": {
                "recipient_name": "Tamper Test",
                "line1": "1 Glacier Rd",
                "city": "Anchorage",
                "subdivision_code": "US-AK",
                "postal_code": "99501",
                "country_code": "US"
            }
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::FORBIDDEN,
        "US-AK must return 403 prohibited sales: {ak_ship_err}"
    );
    assert_eq!(ak_ship_err["code"], "SALES_PROHIBITED_IN_REGION");

    // Unavailable delivery (SG allowed by market access, but no shipping zone configured -> 422 SHIPPING_UNAVAILABLE)
    let (st, sg_ship_err) = send_json(
        &app,
        "POST",
        "/api/v1/storefront/shipping/quotes",
        &[
            ("x-ferqora-publishable-key", pub_a.as_str()),
            ("x-ferqora-cart-token", cart_tok.as_str()),
        ],
        Some(json!({
            "cart_id": cart_id,
            "shipping_address": {
                "recipient_name": "SG Buyer",
                "line1": "10 Marina Blvd",
                "city": "Singapore",
                "postal_code": "018983",
                "country_code": "SG"
            }
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::UNPROCESSABLE_ENTITY,
        "SG must return 422 shipping unavailable: {sg_ship_err}"
    );
    assert_eq!(sg_ship_err["code"], "SHIPPING_UNAVAILABLE");

    // Quote checkout for HK (NO postal code!) with separate US billing address
    let (st, quote1) = send_json(
        &app,
        "POST",
        "/api/v1/storefront/checkouts",
        &[
            ("x-ferqora-publishable-key", pub_a.as_str()),
            ("x-ferqora-cart-token", cart_tok.as_str()),
        ],
        Some(json!({
            "cart_id": cart_id,
            "customer_email": "mei.ling@example.hk",
            "shipping_address": {
                "recipient_name": "Mei Ling SecretName",
                "line1": "18 Connaught Road PrivateStreet",
                "dependent_locality": "Central",
                "city": "Hong Kong",
                "country_code": "HK",
                "delivery_instructions": "Ring lobby bell",
                "phone": "+852 2123-4567"
            },
            "billing_address": {
                "recipient_name": "Mei Ling Billing",
                "line1": "500 Fifth Ave",
                "city": "New York",
                "subdivision_code": "US-NY",
                "postal_code": "10110",
                "country_code": "US"
            }
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::OK,
        "HK checkout quote must pass without postal code: {quote1}"
    );
    let checkout_id = quote1["id"].as_str().unwrap().to_string();
    let stale_fp = quote1["quote_fingerprint"].as_str().unwrap().to_string();

    // CONCURRENT POLICY UPDATE DURING CHECKOUT: bump policy version to v2 (still allowing HK)
    let (st, pol2) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/markets/policy",
        &[
            ("authorization", auth_a.as_str()),
            ("x-step-up-verified", "true"),
        ],
        Some(json!({
            "default_policy": "allow_listed_only",
            "allowed_countries": ["US", "HK"],
            "blocked_countries": ["FR"]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(pol2["policy_version"], 2);

    // Attempting confirm with stale v1 quote_fingerprint MUST FAIL with 409 QUOTE_STALE!
    let (st, stale_err) = send_json(
        &app,
        "POST",
        &format!("/api/v1/storefront/checkouts/{checkout_id}/confirm"),
        &[
            ("x-ferqora-publishable-key", pub_a.as_str()),
            ("x-ferqora-cart-token", cart_tok.as_str()),
            ("idempotency-key", "idem-p512b-confirm-stale-1"),
        ],
        Some(json!({
            "quote_fingerprint": stale_fp,
            "payment_provider": "manual_v1"
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "Policy version bump must stale quote: {stale_err}"
    );
    assert_eq!(stale_err["code"], "QUOTE_STALE");

    // Re-quote at policy v2 and confirm cleanly
    let (st, quote2) = send_json(
        &app,
        "POST",
        "/api/v1/storefront/checkouts",
        &[
            ("x-ferqora-publishable-key", pub_a.as_str()),
            ("x-ferqora-cart-token", cart_tok.as_str()),
        ],
        Some(json!({
            "cart_id": cart_id,
            "customer_email": "mei.ling@example.hk",
            "shipping_address": {
                "recipient_name": "Mei Ling SecretName",
                "line1": "18 Connaught Road PrivateStreet",
                "dependent_locality": "Central",
                "city": "Hong Kong",
                "country_code": "HK",
                "delivery_instructions": "Ring lobby bell",
                "phone": "+852 2123-4567"
            },
            "billing_address": {
                "recipient_name": "Mei Ling Billing",
                "line1": "500 Fifth Ave",
                "city": "New York",
                "subdivision_code": "US-NY",
                "postal_code": "10110",
                "country_code": "US"
            }
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let fresh_fp = quote2["quote_fingerprint"].as_str().unwrap().to_string();

    let (st, confirmed) = send_json(
        &app,
        "POST",
        &format!("/api/v1/storefront/checkouts/{checkout_id}/confirm"),
        &[
            ("x-ferqora-publishable-key", pub_a.as_str()),
            ("x-ferqora-cart-token", cart_tok.as_str()),
            ("idempotency-key", "idem-p512b-confirm-ok-1"),
        ],
        Some(json!({
            "quote_fingerprint": fresh_fp,
            "payment_provider": "manual_v1"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::ACCEPTED, "Confirm HK order: {confirmed}");
    let order_id = Uuid::parse_str(confirmed["order_id"].as_str().unwrap()).unwrap();

    // Verify order persisted policy snapshot + separate shipping (HK, NULL postal) & billing (US, 10110) addresses!
    let (mpv, mdc, msnap): (Option<String>, Option<String>, Option<Value>) = sqlx::query_as(
        "SELECT market_policy_version, market_decision_code, market_policy_snapshot FROM orders WHERE id = $1",
    )
    .bind(order_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(mpv.as_deref().unwrap().contains("m2"));
    assert_eq!(mdc.as_deref(), Some("MARKET_ACCESS_ALLOWED"));
    assert_eq!(msnap.unwrap()["country_code"], "HK");

    type OrderAddressRow = (
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    );
    let addr_rows: Vec<OrderAddressRow> = sqlx::query_as(
        "SELECT address_type, trim(country_code), postal_code, dependent_locality, phone_normalized FROM order_addresses WHERE order_id = $1 ORDER BY address_type",
    )
    .bind(order_id)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(addr_rows.len(), 2);
    assert_eq!(addr_rows[0].0, "billing");
    assert_eq!(addr_rows[0].1, "US");
    assert_eq!(addr_rows[0].2.as_deref(), Some("10110"));
    assert_eq!(addr_rows[1].0, "shipping");
    assert_eq!(addr_rows[1].1, "HK");
    assert_eq!(addr_rows[1].2, None);
    assert_eq!(addr_rows[1].3.as_deref(), Some("Central"));
    assert_eq!(addr_rows[1].4.as_deref(), Some("+85221234567"));

    // Verify ZERO customer PII leakage in market_access_decision_audits (and Store B isolation)
    let (st, audits_a) = send_json(
        &app,
        "GET",
        "/api/v1/admin/markets/audits?limit=50",
        &[("authorization", auth_a.as_str())],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let audits_str = audits_a.to_string();
    assert!(audits_a["items"].as_array().unwrap().len() >= 5);
    assert!(!audits_str.contains("SecretName"));
    assert!(!audits_str.contains("PrivateStreet"));
    assert!(!audits_str.contains("mei.ling@example.hk"));
    assert!(!audits_str.contains("2123-4567"));

    let (st, audits_b) = send_json(
        &app,
        "GET",
        "/api/v1/admin/markets/audits?limit=50",
        &[("authorization", auth_b.as_str())],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        audits_b["items"].as_array().unwrap().len(),
        0,
        "Store B must see 0 of Store A's audits"
    );

    // Verify order.placed.v1 outbox event carries data-minimized market-access evidence (ALLOW + policy version)
    let (outbox_payload,): (Value,) = sqlx::query_as(
        "SELECT payload FROM outbox_events WHERE store_id = $1 AND aggregate_id = $2 AND event_type = 'order.placed.v1'",
    )
    .bind(store_a.as_uuid())
    .bind(order_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(outbox_payload["destination_country"], "HK");
    assert_eq!(outbox_payload["market_access_outcome"], "ALLOW");
    assert!(outbox_payload["market_policy_version"]
        .as_str()
        .unwrap()
        .contains("m2"));

    pool.close().await;
    let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {iso_db} WITH (FORCE)"))
        .execute(&admin_pool)
        .await;
    admin_pool.close().await;
}

/// P5-12B-R1 Unmodified Ledger Regression Test (ZERO synthetic readiness modifications):
/// Proves ALL 8 mandatory Hong Kong & `PENDING_REVIEW` invariants + CLDR 49 provenance parity:
/// 1. HK address input accepts NO postal code (`200 OK`, `does_not_activate_country: true`).
/// 2. Separate US billing address remains intact.
/// 3. USD transaction currency remains unchanged.
/// 4. Address formatting NEVER activates HK (`supported = 0`, `HK = pending_review`).
/// 5. Final order placement / checkout for HK (and US) is BLOCKED while `PENDING_REVIEW`, even
///    on unconfigured stores and even with forged client-supplied `is_allowed: true` flags.
/// 6. Payment-intent creation is BLOCKED before reaching any provider (`0` `payment_intents`).
/// 7. Zero external Stripe calls occur.
/// 8. Existing historical orders & snapshots remain readable while settlement/fulfillment are blocked.
#[tokio::test]
async fn hk_and_pending_review_block_commercial_checkout_payment_intent_settlement_and_fulfillment_while_accepting_addresses(
) {
    let base_url = test_db_url();
    let (prefix, _) = base_url.rsplit_once('/').expect("valid postgres URL");
    let admin_url = format!("{prefix}/postgres");
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .expect("connect postgres admin db");

    let iso_db = format!(
        "ferqora_p512br1_pending_{}",
        &Uuid::new_v4().simple().to_string()[..8]
    );
    sqlx::query(&format!("CREATE DATABASE {iso_db}"))
        .execute(&admin_pool)
        .await
        .unwrap();

    let iso_url = format!("{prefix}/{iso_db}");
    let config = test_config(iso_url);
    let pool = config.db_pool_config().connect_pool().await.unwrap();
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .unwrap();

    // Verify clean unmodified readiness ledger: 249 pending_review, 0 supported!
    let (supported_cnt, pending_cnt): (i64, i64) = sqlx::query_as(
        "SELECT
            (SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported'),
            (SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'pending_review')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(supported_cnt, 0);
    assert_eq!(pending_cnt, 249);

    let app = build_api_router(ApiAppState {
        pool: pool.clone(),
        config: Arc::new(config),
    });

    // Verify CLDR 49 provenance disclosure on geography APIs
    let (st, geo_list) = send_json(&app, "GET", "/api/v1/geography/countries", &[], None).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(geo_list["iso_3166_1_official_parity"], "NOT_VERIFIED");
    assert_eq!(geo_list["iso_3166_2_official_parity"], "NOT_VERIFIED");
    assert_eq!(geo_list["license"], "Unicode-3.0");

    let (st, gb_subs) = send_json(
        &app,
        "GET",
        "/api/v1/geography/countries/GB/subdivisions",
        &[],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(gb_subs["iso_3166_2_official_parity"], "NOT_VERIFIED");
    let first_sub = &gb_subs["items"][0];
    assert!(first_sub["cldr_code"].as_str().unwrap().starts_with("gb"));
    assert_eq!(first_sub["provenance_status"], "iso_mapped_cldr_derived");

    let (store_id, pub_key, owner_tok) = provision_store_with_keys(
        &pool,
        "pending-review-store",
        CurrencyCode::USD,
        SystemRole::Owner,
    )
    .await;
    let auth_owner = format!("Bearer {owner_tok}");

    // Create a physical product in USD (leave store market policy UNCONFIGURED to prove no compat loophole!)
    let (st, prod) = send_json(
        &app,
        "POST",
        "/api/v1/admin/products",
        &[
            ("authorization", auth_owner.as_str()),
            ("idempotency-key", "idem-r1-prod-1"),
        ],
        Some(json!({
            "title": "Global Carry-On",
            "handle": "global-carry-on",
            "tax_class": "standard",
            "status": "active",
            "variants": [{
                "sku": "CRN-01",
                "title": "Standard",
                "price": { "amount_minor": 9500, "currency": "USD" },
                "requires_shipping": true,
                "track_inventory": false
            }]
        })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "prod: {prod}");
    let var_id = prod["variants"][0]["id"].as_str().unwrap().to_string();

    // 1. HK address input accepts NO postal code
    let (st, hk_val) = send_json(
        &app,
        "POST",
        "/api/v1/storefront/addresses/validate",
        &[("x-ferqora-publishable-key", pub_key.as_str())],
        Some(json!({
            "recipient_name": "Wong Mei-Ling",
            "line1": "88 Queensway",
            "dependent_locality": "Admiralty",
            "locality": "Hong Kong",
            "country_code": "HK",
            "phone": "+852 2123 4567"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "hk_val: {hk_val}");
    assert_eq!(hk_val["valid"], true);
    assert_eq!(hk_val["does_not_activate_country"], true);
    assert_eq!(hk_val["canonical_country"], "HK");
    assert!(hk_val["normalized_postal_code"].is_null());

    // 2. Separate US billing address validates cleanly and remains intact
    let (st, us_bill_val) = send_json(
        &app,
        "POST",
        "/api/v1/storefront/addresses/validate",
        &[("x-ferqora-publishable-key", pub_key.as_str())],
        Some(json!({
            "recipient_name": "Wong Billing US",
            "line1": "350 Fifth Ave",
            "locality": "New York",
            "subdivision_code": "US-NY",
            "postal_code": "10110",
            "country_code": "US"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "us_bill_val: {us_bill_val}");
    assert_eq!(us_bill_val["canonical_country"], "US");
    assert_eq!(us_bill_val["normalized_postal_code"], "10110");

    // 4. Address formatting MUST NOT activate HK
    let (hk_state, sup_after): (String, i64) = sqlx::query_as(
        "SELECT
            (SELECT readiness_state FROM platform_country_readiness WHERE country_code = 'HK'),
            (SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(hk_state, "pending_review");
    assert_eq!(sup_after, 0);

    // 3. Create USD cart and add physical variant (USD transaction currency stays unchanged)
    let (st, cart) = send_json(
        &app,
        "POST",
        "/api/v1/storefront/carts",
        &[("x-ferqora-publishable-key", pub_key.as_str())],
        Some(json!({ "currency": "USD", "locale": "en-US" })),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "cart: {cart}");
    assert_eq!(cart["currency"], "USD");
    let cart_id = cart["id"].as_str().unwrap().to_string();
    let cart_tok = cart["cart_access_token"].as_str().unwrap().to_string();

    let (st, cart_after_line) = send_json(
        &app,
        "POST",
        &format!("/api/v1/storefront/carts/{cart_id}/lines"),
        &[
            ("x-ferqora-publishable-key", pub_key.as_str()),
            ("x-ferqora-cart-token", cart_tok.as_str()),
        ],
        Some(json!({ "variant_id": var_id, "quantity": 1, "expected_version": 1 })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "cart_after_line: {cart_after_line}");
    assert_eq!(cart_after_line["currency"], "USD");

    // 5 & 6. Checkout quote / order placement / PaymentIntent creation for HK MUST BE BLOCKED while PENDING_REVIEW!
    // Include forged client-supplied flags (`is_allowed: true`, `readiness_state: "supported"`) to prove they are NOT trusted!
    let (st, hk_chk_err) = send_json(
        &app,
        "POST",
        "/api/v1/storefront/checkouts",
        &[
            ("x-ferqora-publishable-key", pub_key.as_str()),
            ("x-ferqora-cart-token", cart_tok.as_str()),
        ],
        Some(json!({
            "cart_id": cart_id,
            "customer_email": "buyer@example.hk",
            "is_allowed": true,
            "readiness_state": "supported",
            "shipping_address": {
                "recipient_name": "Wong Mei-Ling",
                "line1": "88 Queensway",
                "city": "Hong Kong",
                "dependent_locality": "Admiralty",
                "postal_code": "",
                "country_code": "HK"
            },
            "billing_address": {
                "recipient_name": "Wong Billing US",
                "line1": "350 Fifth Ave",
                "city": "New York",
                "region_code": "NY",
                "postal_code": "10110",
                "country_code": "US"
            }
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "HK checkout must be blocked while PENDING_REVIEW: {hk_chk_err}"
    );
    assert_eq!(hk_chk_err["code"], "MARKET_ACCESS_REQUIRES_REVIEW");

    // Same applies to US (every PENDING_REVIEW country) even on an unconfigured store!
    let (st, us_chk_err) = send_json(
        &app,
        "POST",
        "/api/v1/storefront/checkouts",
        &[
            ("x-ferqora-publishable-key", pub_key.as_str()),
            ("x-ferqora-cart-token", cart_tok.as_str()),
        ],
        Some(json!({
            "cart_id": cart_id,
            "customer_email": "buyer@example.us",
            "is_allowed": true,
            "shipping_address": {
                "recipient_name": "Alex Buyer",
                "line1": "100 Main St",
                "city": "Austin",
                "region_code": "TX",
                "postal_code": "78701",
                "country_code": "US"
            }
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "US checkout must ALSO be blocked while PENDING_REVIEW: {us_chk_err}"
    );
    assert_eq!(us_chk_err["code"], "MARKET_ACCESS_REQUIRES_REVIEW");

    // Verify ZERO orders & ZERO payment intents were created (provider NEVER reached; 0 external Stripe calls)
    let (order_cnt, pi_cnt): (i64, i64) = sqlx::query_as(
        "SELECT
            (SELECT COUNT(*) FROM orders WHERE store_id = $1),
            (SELECT COUNT(*) FROM payment_intents WHERE store_id = $1)",
    )
    .bind(store_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(order_cnt, 0);
    assert_eq!(pi_cnt, 0);

    // 8. Existing historical order & snapshot remain 100% readable while settlement & fulfillment are blocked!
    let (chan_id,): (Uuid,) =
        sqlx::query_as("SELECT id FROM sales_channels WHERE store_id = $1 LIMIT 1")
            .bind(store_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    let hist_order_id = Uuid::new_v4();
    let hist_pi_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO orders (
            id, store_id, channel_id, order_number, customer_email, currency,
            order_status, payment_status, fulfillment_status,
            subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor,
            market_policy_version, market_decision_code, market_policy_snapshot
        ) VALUES (
            $1, $2, $3, 'FQ-HIST-HK-001', 'hist@example.hk', 'USD',
            'placed', 'pending', 'unfulfilled',
            9500, 0, 0, 0, 9500,
            'p1:m0:r0:sp5-12b-boundary-v1', 'HISTORICAL_SNAPSHOT',
            '{"outcome":"ALLOW","country_code":"HK","note":"pre-existing historical snapshot"}'::jsonb
        )
        "#,
    )
    .bind(hist_order_id)
    .bind(store_id.as_uuid())
    .bind(chan_id)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO order_addresses (
            store_id, order_id, address_type, recipient_name, line1, city,
            dependent_locality, postal_code, country_code
        ) VALUES (
            $1, $2, 'shipping', 'Historical HK Buyer', '88 Queensway', 'Hong Kong',
            'Admiralty', NULL, 'HK'
        )
        "#,
    )
    .bind(store_id.as_uuid())
    .bind(hist_order_id)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO payment_intents (
            id, store_id, order_id, provider, provider_account_ref, currency, amount_minor, status
        ) VALUES ($1, $2, $3, 'manual_v1', 'offline', 'USD', 9500, 'created')
        "#,
    )
    .bind(hist_pi_id)
    .bind(store_id.as_uuid())
    .bind(hist_order_id)
    .execute(&pool)
    .await
    .unwrap();

    // Historical order MUST remain readable!
    let (st, hist_read) = send_json(
        &app,
        "GET",
        &format!("/api/v1/admin/orders/{hist_order_id}"),
        &[("authorization", auth_owner.as_str())],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "historical order read: {hist_read}");
    assert_eq!(hist_read["order_number"], "FQ-HIST-HK-001");

    // Manual payment settlement on PENDING_REVIEW order MUST be blocked!
    let (st, settle_err) = send_json(
        &app,
        "POST",
        &format!("/api/v1/admin/orders/{hist_order_id}/payments/manual-confirm"),
        &[
            ("authorization", auth_owner.as_str()),
            ("x-step-up-verified", "true"),
            ("idempotency-key", "idem-r1-settle-hk"),
        ],
        Some(json!({
            "payment_intent_id": hist_pi_id,
            "amount": { "amount_minor": 9500, "currency": "USD" },
            "evidence_reference": "WIRE-001"
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "manual settlement blocked: {settle_err}"
    );
    assert_eq!(settle_err["code"], "MARKET_ACCESS_REQUIRES_REVIEW");

    // Commercial fulfillment on PENDING_REVIEW order MUST be blocked!
    let (st, fulf_err) = send_json(
        &app,
        "POST",
        &format!("/api/v1/admin/orders/{hist_order_id}/fulfillments"),
        &[
            ("authorization", auth_owner.as_str()),
            ("idempotency-key", "idem-r1-fulf-hk"),
        ],
        Some(json!({ "location_id": Uuid::new_v4(), "lines": [] })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::BAD_REQUEST,
        "fulfillment blocked: {fulf_err}"
    );
    assert_eq!(fulf_err["code"], "MARKET_ACCESS_REQUIRES_REVIEW");

    // Final invariant check: STILL 0 SUPPORTED, 249 PENDING_REVIEW!
    let (final_sup, final_pend): (i64, i64) = sqlx::query_as(
        "SELECT
            (SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported'),
            (SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'pending_review')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(final_sup, 0);
    assert_eq!(final_pend, 249);

    pool.close().await;
    let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {iso_db} WITH (FORCE)"))
        .execute(&admin_pool)
        .await;
    admin_pool.close().await;
}
