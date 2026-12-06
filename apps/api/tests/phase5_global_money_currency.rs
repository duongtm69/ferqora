//! P5-12A Global Money & Currency Foundation — Real PostgreSQL 16 & Live Axum API Integration Suite.
//!
//! Covers:
//! 1. Clean-room v1..v12 migration & exact 155 active ISO 4217 commerce currency seeding.
//! 2. Real v11 -> v12 live upgrade preserving existing USD/VND/KWD stores, products, and prices.
//! 3. Migration 0012 rollback (`0012.down.sql`) and deterministic re-application (`0012.up.sql`).
//! 4. Live Axum HTTP API currency validation (canonical uppercase, lowercase/mixed-case,
//!    malformed, non-commerce, withdrawn, unknown, and new global active currencies).
//! 5. End-to-end Product -> Cart -> Checkout Quote -> Order -> Manual Payment -> Partial & Final Refund
//!    regression across 0-decimal (`KRW`, `VND`), 2-decimal (`CAD`, `USD`), and 3-decimal (`BHD`, `KWD`).
//! 6. Payment-provider capability enforcement via live checkout confirm (`stripe_v1` rejects
//!    active ISO currency `IQD` and non-multiple-of-10 `KWD` fils, while `manual_v1` succeeds).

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

async fn setup_state() -> ApiAppState {
    let config = test_config(test_db_url());
    let pool = config.db_pool_config().connect_pool().await.unwrap();
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .unwrap();
    // Test-only isolated disposable-DB synthetic fixture (P5-12B-R1):
    // Production migrations ALWAYS seed 0 SUPPORTED countries; legacy commerce lifecycle tests
    // explicitly opt in synthetic readiness only inside their isolated test DB.
    common::promote_synthetic_test_countries(
        &pool,
        &["US", "VN", "GB", "DE", "FR", "JP", "KW", "CA", "AU", "SG"],
        "synthetic_test_fixture_only",
    )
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
    ApiAppState {
        pool,
        config: Arc::new(config),
    }
}

async fn provision_store_with_keys(
    pool: &PgPool,
    slug: &str,
    currency: CurrencyCode,
) -> (StoreId, String, String) {
    let (store_id, _) =
        PgStoreRepository::create_store_with_default_channel(pool, slug, slug, currency)
            .await
            .unwrap();
    let pub_key = format!("pk_live_p512a_{}", Uuid::new_v4().simple());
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
    let admin_tok = format!("adm_p512a_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        pool,
        store_id,
        &format!("owner-{slug}@ferqora.test"),
        SystemRole::Owner,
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
    let req = if let Some(b) = body {
        builder = builder.header("content-type", "application/json");
        builder.body(Body::from(b.to_string())).unwrap()
    } else {
        builder.body(Body::empty()).unwrap()
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let parsed = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).to_string() }));
    (status, parsed)
}

#[tokio::test]
async fn migration_clean_room_v12_and_live_v11_to_v12_upgrade_preserve_monetary_data() {
    let base_url = test_db_url();
    let (prefix, admin_url) = db_prefix_and_admin_url(&base_url);
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .unwrap();

    let suffix = Uuid::new_v4().simple().to_string();
    let clean_db = format!("ferqora_p512a_clean_{}", &suffix[..10]);
    let upg_db = format!("ferqora_p512a_upg_{}", &suffix[..10]);

    sqlx::query(&format!("CREATE DATABASE {clean_db}"))
        .execute(&admin_pool)
        .await
        .unwrap();
    sqlx::query(&format!("CREATE DATABASE {upg_db}"))
        .execute(&admin_pool)
        .await
        .unwrap();

    // 1. Clean-room installation v1 -> v12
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

    let (active_cnt, zero_cnt, two_cnt, three_cnt): (i64, i64, i64, i64) = sqlx::query_as(
        r#"
        SELECT
          COUNT(*) FILTER (WHERE status = 'active' AND active = true),
          COUNT(*) FILTER (WHERE status = 'active' AND minor_unit = 0),
          COUNT(*) FILTER (WHERE status = 'active' AND minor_unit = 2),
          COUNT(*) FILTER (WHERE status = 'active' AND minor_unit = 3)
        FROM currencies
        "#,
    )
    .fetch_one(&clean_pool)
    .await
    .unwrap();
    assert_eq!(active_cnt, 155);
    assert_eq!(zero_cnt, 16);
    assert_eq!(two_cnt, 132);
    assert_eq!(three_cnt, 7);

    // Non-commerce and withdrawn codes must NOT be seeded in active commerce currencies table
    let (excluded_cnt,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM currencies WHERE code IN ('XAU','XAG','XDR','XTS','XXX','CLF','BGN','ANG','HRK')",
    )
    .fetch_one(&clean_pool)
    .await
    .unwrap();
    assert_eq!(excluded_cnt, 0);

    // Verify 0023..0012 rollback -> deterministic re-up on clean DB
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
    let down_0012 =
        include_str!("../../../db/migrations/0012_phase5_global_iso4217_currencies.down.sql");
    sqlx::raw_sql(down_0012).execute(&clean_pool).await.unwrap();
    assert_eq!(
        MigrationRunner::current_version(&clean_pool).await.unwrap(),
        11
    );
    let (legacy_cnt,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM currencies")
        .fetch_one(&clean_pool)
        .await
        .unwrap();
    assert_eq!(legacy_cnt, 7);

    let reapplied = MigrationRunner::run_pending_migrations(&clean_pool)
        .await
        .unwrap();
    assert_eq!(
        reapplied,
        vec![12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28]
    );
    let (after_reup_cnt,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM currencies")
        .fetch_one(&clean_pool)
        .await
        .unwrap();
    assert_eq!(after_reup_cnt, 155);
    clean_pool.close().await;

    // 2. Real v11 -> v12 upgrade with pre-existing USD, VND, and KWD store & price records
    let upg_url = format!("{prefix}/{upg_db}");
    let upg_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&upg_url)
        .await
        .unwrap();
    for (ver, name, sql, checksum) in MigrationRunner::expected_migrations()
        .into_iter()
        .filter(|(v, ..)| *v <= 11)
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
        11
    );

    let upg_app = build_api_router(ApiAppState {
        pool: upg_pool.clone(),
        config: Arc::new(test_config(upg_url)),
    });

    // Seed live pre-upgrade stores & monetary products in legacy USD, VND, and KWD via live API
    let mut legacy_records = Vec::new();
    for (slug, ccy, minor_amt) in [
        ("legacy-usd", CurrencyCode::USD, 4_995_i64),
        ("legacy-vnd", CurrencyCode::VND, 250_000_i64),
        ("legacy-kwd", CurrencyCode::KWD, 12_500_i64),
    ] {
        let (sid, _, admin_tok) = provision_store_with_keys(&upg_pool, slug, ccy).await;
        let auth = format!("Bearer {admin_tok}");
        let (st, prod) = send_json(
            &upg_app,
            "POST",
            "/api/v1/admin/products",
            &[
                ("authorization", auth.as_str()),
                ("idempotency-key", &format!("idem-v11-{slug}")),
            ],
            Some(json!({
                "title": format!("Legacy {slug}"),
                "handle": format!("legacy-{slug}"),
                "tax_class": "standard",
                "status": "active",
                "variants": [{
                    "sku": format!("SKU-{slug}"),
                    "title": "Default",
                    "price": { "amount_minor": minor_amt, "currency": ccy.as_str() },
                    "requires_shipping": false,
                    "track_inventory": false
                }]
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "v11 seed {slug}: {prod}");
        let vid = Uuid::parse_str(prod["variants"][0]["id"].as_str().unwrap()).unwrap();
        legacy_records.push((sid, vid, ccy, minor_amt));
    }

    // Upgrade v11 -> v13
    let upgraded = MigrationRunner::run_pending_migrations(&upg_pool)
        .await
        .unwrap();
    assert_eq!(
        upgraded,
        vec![12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28]
    );
    assert_eq!(
        MigrationRunner::current_version(&upg_pool).await.unwrap(),
        LATEST_SCHEMA_VERSION
    );

    // Verify ALL pre-upgrade monetary rows survived bit-for-bit untouched
    for (sid, vid, ccy, expected_minor) in legacy_records {
        let (stored_ccy, stored_minor): (String, i64) = sqlx::query_as(
            "SELECT trim(currency), amount_minor FROM prices WHERE store_id = $1 AND variant_id = $2",
        )
        .bind(sid.as_uuid())
        .bind(vid)
        .fetch_one(&upg_pool)
        .await
        .unwrap();
        assert_eq!(stored_ccy, ccy.as_str());
        assert_eq!(stored_minor, expected_minor);
    }

    // Verify newly seeded ISO 4217 currencies work immediately after upgrade with full FK integrity
    for (slug, ccy) in [
        ("global-cad", CurrencyCode::CAD),
        ("global-krw", CurrencyCode::KRW),
        ("global-bhd", CurrencyCode::BHD),
        ("global-xcg", CurrencyCode::XCG),
    ] {
        let (sid, _) =
            PgStoreRepository::create_store_with_default_channel(&upg_pool, slug, slug, ccy)
                .await
                .unwrap();
        let (stored,): (String,) =
            sqlx::query_as("SELECT trim(default_currency) FROM stores WHERE id = $1")
                .bind(sid.as_uuid())
                .fetch_one(&upg_pool)
                .await
                .unwrap();
        assert_eq!(stored, ccy.as_str());
    }

    upg_pool.close().await;
    let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {clean_db}"))
        .execute(&admin_pool)
        .await;
    let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {upg_db}"))
        .execute(&admin_pool)
        .await;
}

#[tokio::test]
async fn api_currency_validation_and_global_checkout_order_refund_regression() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());

    // 1. Validate canonical API currency errors on POST /api/v1/storefront/carts
    let val_slug = format!("p512a-val-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let (_, val_pub_key, _) =
        provision_store_with_keys(&state.pool, &val_slug, CurrencyCode::USD).await;
    let sf_headers = [("x-ferqora-publishable-key", val_pub_key.as_str())];

    for (raw_ccy, expected_code) in [
        ("usd", "NON_CANONICAL_CURRENCY_CODE"),
        ("Usd", "NON_CANONICAL_CURRENCY_CODE"),
        ("kWd", "NON_CANONICAL_CURRENCY_CODE"),
        ("US", "INVALID_CURRENCY_CODE"),
        (" USD ", "INVALID_CURRENCY_CODE"),
        ("US1", "INVALID_CURRENCY_CODE"),
        ("XAU", "NON_COMMERCE_CURRENCY"),
        ("XTS", "NON_COMMERCE_CURRENCY"),
        ("XXX", "NON_COMMERCE_CURRENCY"),
        ("CLF", "NON_COMMERCE_CURRENCY"),
        ("BGN", "WITHDRAWN_CURRENCY"),
        ("ANG", "WITHDRAWN_CURRENCY"),
        ("HRK", "WITHDRAWN_CURRENCY"),
        ("ZZZ", "UNSUPPORTED_CURRENCY"),
    ] {
        let (status, body) = send_json(
            &app,
            "POST",
            "/api/v1/storefront/carts",
            &sf_headers,
            Some(json!({ "currency": raw_ccy, "locale": "en-US" })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "expected 400 for currency '{raw_ccy}', got {status} body={body}"
        );
        assert_eq!(
            body["code"].as_str(),
            Some(expected_code),
            "expected error code {expected_code} for '{raw_ccy}', got {body}"
        );
    }

    // Active global currencies succeed on cart creation
    for global_ccy in ["CAD", "AUD", "CHF", "KRW", "CLP", "BHD", "OMR", "XCG"] {
        let (status, body) = send_json(
            &app,
            "POST",
            "/api/v1/storefront/carts",
            &sf_headers,
            Some(json!({ "currency": global_ccy, "locale": "en-US" })),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "failed for {global_ccy}: {body}"
        );
        assert_eq!(body["currency"], global_ccy);
        assert_eq!(body["subtotal"]["currency"], global_ccy);
        assert_eq!(body["subtotal"]["amount_minor"], 0);
    }

    // 2. End-to-end Product -> Cart -> Checkout Quote -> Confirm Order -> Manual Payment ->
    //    Partial & Final Refund across 0-decimal (KRW, VND), 2-decimal (CAD, USD), 3-decimal (BHD, KWD)
    for (ccy, unit_price, qty, partial_refund, locale) in [
        (CurrencyCode::KRW, 15_000_i64, 2_u32, 10_000_i64, "ko-KR"),
        (CurrencyCode::VND, 250_000_i64, 1_u32, 50_000_i64, "vi-VN"),
        (CurrencyCode::CAD, 4_550_i64, 2_u32, 3_000_i64, "en-CA"),
        (CurrencyCode::USD, 3_999_i64, 2_u32, 2_000_i64, "en-US"),
        (CurrencyCode::BHD, 12_500_i64, 2_u32, 5_000_i64, "en-BH"),
        (CurrencyCode::KWD, 8_750_i64, 2_u32, 2_500_i64, "en-KW"),
    ] {
        let slug = format!(
            "p512a-{}-{}",
            ccy.as_str().to_lowercase(),
            &Uuid::new_v4().simple().to_string()[..6]
        );
        let (_, pub_key, admin_token) = provision_store_with_keys(&state.pool, &slug, ccy).await;
        let auth_hdr = format!("Bearer {admin_token}");

        // Create digital active product via live Admin API
        let (st, prod) = send_json(
            &app,
            "POST",
            "/api/v1/admin/products",
            &[
                ("authorization", auth_hdr.as_str()),
                ("idempotency-key", &format!("idem-prod-{slug}")),
            ],
            Some(json!({
                "title": format!("Digital Edition ({ccy})"),
                "handle": format!("digital-{slug}"),
                "tax_class": "zero",
                "status": "active",
                "variants": [{
                    "sku": format!("DIG-{slug}"),
                    "title": "Standard",
                    "price": { "amount_minor": unit_price, "currency": ccy.as_str() },
                    "requires_shipping": false,
                    "track_inventory": false
                }]
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "product create {ccy}: {prod}");
        let variant_id = prod["variants"][0]["id"].as_str().unwrap();
        let expected_total = unit_price * i64::from(qty);

        // Create cart
        let (st, cart) = send_json(
            &app,
            "POST",
            "/api/v1/storefront/carts",
            &[("x-ferqora-publishable-key", pub_key.as_str())],
            Some(json!({ "currency": ccy.as_str(), "locale": locale })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "cart create {ccy}: {cart}");
        let cart_id = cart["id"].as_str().unwrap();
        let cart_tok = cart["cart_access_token"].as_str().unwrap();

        // Add line
        let (st, cart_after) = send_json(
            &app,
            "POST",
            &format!("/api/v1/storefront/carts/{cart_id}/lines"),
            &[
                ("x-ferqora-publishable-key", pub_key.as_str()),
                ("x-ferqora-cart-token", cart_tok),
            ],
            Some(json!({ "variant_id": variant_id, "quantity": qty, "expected_version": 1 })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "cart add line {ccy}: {cart_after}");
        assert_eq!(cart_after["subtotal"]["amount_minor"], expected_total);
        assert_eq!(cart_after["subtotal"]["currency"], ccy.as_str());

        // Quote checkout
        let (st, quote) = send_json(
            &app,
            "POST",
            "/api/v1/storefront/checkouts",
            &[
                ("x-ferqora-publishable-key", pub_key.as_str()),
                ("x-ferqora-cart-token", cart_tok),
            ],
            Some(json!({
                "cart_id": cart_id,
                "customer_email": format!("buyer-{slug}@example.com")
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "quote {ccy}: {quote}");
        assert_eq!(quote["currency"], ccy.as_str());
        assert_eq!(quote["grand_total"]["amount_minor"], expected_total);
        assert_eq!(quote["grand_total"]["currency"], ccy.as_str());
        let checkout_id = quote["id"].as_str().unwrap();
        let fingerprint = quote["quote_fingerprint"].as_str().unwrap();

        // Confirm order with manual_v1
        let (st, confirm) = send_json(
            &app,
            "POST",
            &format!("/api/v1/storefront/checkouts/{checkout_id}/confirm"),
            &[
                ("x-ferqora-publishable-key", pub_key.as_str()),
                ("x-ferqora-cart-token", cart_tok),
                ("idempotency-key", &format!("idem-conf-{slug}")),
            ],
            Some(json!({
                "quote_fingerprint": fingerprint,
                "payment_provider": "manual_v1"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::ACCEPTED, "confirm {ccy}: {confirm}");
        let order_id = confirm["order_id"].as_str().unwrap();
        let pi_id = confirm["payment_intent_id"].as_str().unwrap();

        // Confirm manual payment
        let (st, pay_res) = send_json(
            &app,
            "POST",
            &format!("/api/v1/admin/orders/{order_id}/payments/manual-confirm"),
            &[
                ("authorization", auth_hdr.as_str()),
                ("idempotency-key", &format!("idem-pay-{slug}")),
                ("x-step-up-verified", "totp-verified"),
            ],
            Some(json!({
                "payment_intent_id": pi_id,
                "amount": { "amount_minor": expected_total, "currency": ccy.as_str() },
                "evidence_reference": format!("BANK-{slug}")
            })),
        )
        .await;
        assert_eq!(st, StatusCode::OK, "manual confirm {ccy}: {pay_res}");

        // Partial refund
        let (st, ref1) = send_json(
            &app,
            "POST",
            &format!("/api/v1/admin/orders/{order_id}/refunds"),
            &[
                ("authorization", auth_hdr.as_str()),
                ("idempotency-key", &format!("idem-ref1-{slug}")),
                ("x-step-up-verified", "totp-verified"),
            ],
            Some(json!({
                "payment_intent_id": pi_id,
                "amount": { "amount_minor": partial_refund, "currency": ccy.as_str() },
                "reason": "Partial adjustment"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "partial refund {ccy}: {ref1}");
        assert_eq!(ref1["amount"]["amount_minor"], partial_refund);
        assert_eq!(ref1["amount"]["currency"], ccy.as_str());

        // Final remaining refund
        let remaining = expected_total - partial_refund;
        let (st, ref2) = send_json(
            &app,
            "POST",
            &format!("/api/v1/admin/orders/{order_id}/refunds"),
            &[
                ("authorization", auth_hdr.as_str()),
                ("idempotency-key", &format!("idem-ref2-{slug}")),
                ("x-step-up-verified", "totp-verified"),
            ],
            Some(json!({
                "payment_intent_id": pi_id,
                "amount": { "amount_minor": remaining, "currency": ccy.as_str() },
                "reason": "Final refund"
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "final refund {ccy}: {ref2}");
        assert_eq!(ref2["amount"]["amount_minor"], remaining);

        // Over-refund must be rejected by cumulative refund ceiling
        let (st, over) = send_json(
            &app,
            "POST",
            &format!("/api/v1/admin/orders/{order_id}/refunds"),
            &[
                ("authorization", auth_hdr.as_str()),
                ("idempotency-key", &format!("idem-over-{slug}")),
                ("x-step-up-verified", "totp-verified"),
            ],
            Some(json!({
                "payment_intent_id": pi_id,
                "amount": { "amount_minor": 1, "currency": ccy.as_str() },
                "reason": "Exceeds captured"
            })),
        )
        .await;
        assert!(
            st == StatusCode::CONFLICT || st == StatusCode::BAD_REQUEST,
            "over-refund must be rejected for {ccy}, got {st} {over}"
        );
    }

    // 3. Payment-provider capability boundary enforced during live checkout confirm:
    //    (a) IQD is active ISO 4217 but NOT enabled for Stripe -> stripe_v1 rejects with PROVIDER_UNSUPPORTED_CURRENCY
    //    (b) KWD 1255 fils (non-multiple of 10) -> stripe_v1 rejects with PROVIDER_PRECISION_RESTRICTION
    for (ccy, unit_price, expected_err_code) in [
        (
            CurrencyCode::IQD,
            50_000_i64,
            "PROVIDER_UNSUPPORTED_CURRENCY",
        ),
        (
            CurrencyCode::KWD,
            1_255_i64,
            "PROVIDER_PRECISION_RESTRICTION",
        ),
    ] {
        let slug = format!(
            "p512a-cap-{}-{}",
            ccy.as_str().to_lowercase(),
            &Uuid::new_v4().simple().to_string()[..6]
        );
        let (_, pub_key, admin_tok) = provision_store_with_keys(&state.pool, &slug, ccy).await;
        let auth_hdr = format!("Bearer {admin_tok}");
        let (st, prod) = send_json(
            &app,
            "POST",
            "/api/v1/admin/products",
            &[
                ("authorization", auth_hdr.as_str()),
                ("idempotency-key", &format!("idem-cap-prod-{slug}")),
            ],
            Some(json!({
                "title": format!("Item {ccy}"),
                "handle": format!("item-{slug}"),
                "tax_class": "zero",
                "status": "active",
                "variants": [{
                    "sku": format!("CAP-{slug}"),
                    "title": "Default",
                    "price": { "amount_minor": unit_price, "currency": ccy.as_str() },
                    "requires_shipping": false,
                    "track_inventory": false
                }]
            })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED, "cap prod {ccy}: {prod}");
        let vid = prod["variants"][0]["id"].as_str().unwrap();

        let (st, cart) = send_json(
            &app,
            "POST",
            "/api/v1/storefront/carts",
            &[("x-ferqora-publishable-key", pub_key.as_str())],
            Some(json!({ "currency": ccy.as_str(), "locale": "en-US" })),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let cart_id = cart["id"].as_str().unwrap();
        let cart_tok = cart["cart_access_token"].as_str().unwrap();

        let (st, _) = send_json(
            &app,
            "POST",
            &format!("/api/v1/storefront/carts/{cart_id}/lines"),
            &[
                ("x-ferqora-publishable-key", pub_key.as_str()),
                ("x-ferqora-cart-token", cart_tok),
            ],
            Some(json!({ "variant_id": vid, "quantity": 1, "expected_version": 1 })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st, quote) = send_json(
            &app,
            "POST",
            "/api/v1/storefront/checkouts",
            &[
                ("x-ferqora-publishable-key", pub_key.as_str()),
                ("x-ferqora-cart-token", cart_tok),
            ],
            Some(json!({ "cart_id": cart_id, "customer_email": "cap@example.com" })),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let checkout_id = quote["id"].as_str().unwrap();
        let fingerprint = quote["quote_fingerprint"].as_str().unwrap();

        let (st, stripe_err) = send_json(
            &app,
            "POST",
            &format!("/api/v1/storefront/checkouts/{checkout_id}/confirm"),
            &[
                ("x-ferqora-publishable-key", pub_key.as_str()),
                ("x-ferqora-cart-token", cart_tok),
                ("idempotency-key", &format!("idem-stripe-cap-{slug}")),
            ],
            Some(json!({
                "quote_fingerprint": fingerprint,
                "payment_provider": "stripe_v1"
            })),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected stripe_v1 capability rejection for {ccy} {unit_price}, got {st} {stripe_err}"
        );
        assert_eq!(
            stripe_err["code"].as_str(),
            Some(expected_err_code),
            "unexpected error envelope for {ccy}: {stripe_err}"
        );
    }
}
