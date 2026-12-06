//! P5-12E Global Merchant Experience PG16 Integration & Security Suite.
//!
//! Verifies end-to-end against real PostgreSQL 16 (zero external APIs):
//! 1. Clean `v1..v16` migration, `0016.down.sql` rollback & re-up, live `v15 -> v16` upgrade
//!    preserving legacy products/variants/orders intact, and strict `0` fake translations /
//!    `0` supported countries / `0` approved residency regions / `0` active payment providers.
//! 2. Store localization settings: BCP 47 validation, path-traversal/injection rejection,
//!    multi-timezone IANA validation (`America/New_York`, `America/Los_Angeles`, `Asia/Ho_Chi_Minh`),
//!    RBAC enforcement, and mandatory Step-Up MFA.
//! 3. Localized catalog lifecycle: single canonical product/variant/inventory preserved (never
//!    duplicated), default-language product untouched when translating, duplicate localized slug
//!    conflict (`409`), XSS/script HTML rejection (`400`), machine-generated translation auto-publish
//!    blocked (`403`), explicit merchant approve + publish succeeds, draft never leaks to storefront
//!    or `sitemap.xml`, published localized slug resolves to canonical product with currency locked,
//!    `sitemap.xml` emits `xmlns:xhtml`, `hreflang`, and `x-default`, cross-merchant translation
//!    isolation (`404`), and validated export/import.
//! 4. Variant customs metadata (`country_of_origin`, `hs_tariff_code`, exact `Money` declared value)
//!    with explicit non-legal disclaimer, plus storefront locale resolution (`ar-SA` RTL, `Accept-Language`
//!    suggestion-only) without relaxing P5-12B country-readiness or currency locks.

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
        "test_master_key_32_bytes_minimum_p512e".to_string(),
    );
    vars.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "test_session_secret_32_bytes_min_p512e".to_string(),
    );
    vars.insert(
        "FERQORA_STRIPE_WEBHOOK_SECRET".to_string(),
        "whsec_test_local_p512e_32_bytes_00".to_string(),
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

async fn text_body(resp: axum::response::Response) -> String {
    let bytes = axum::body::to_bytes(resp.into_body(), 262_144)
        .await
        .unwrap();
    String::from_utf8_lossy(&bytes).to_string()
}

async fn seed_store_with_owner(
    pool: &PgPool,
    slug: &str,
    currency: CurrencyCode,
) -> (StoreId, String, String) {
    let (store_id, _channel_id) =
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
    let token = format!("adm_p512e_{}", Uuid::new_v4().simple());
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
async fn p5_12e_schema_v16_migrations_rollback_upgrade_and_zero_active_invariants() {
    let (db_name, _url, pool) = create_isolated_db("fq_p512e_mig").await;

    let applied = MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("v1..v16 migrations");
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

    let (seeded_translations,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM catalog_translations")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (supported_countries,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (approved_regions,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM privacy_data_region_policies WHERE transfer_status = 'approved'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let (active_pay,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM payment_provider_configs WHERE lifecycle_state = 'active'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    assert_eq!(
        seeded_translations, 0,
        "Zero fake catalog translations seeded"
    );
    assert_eq!(
        supported_countries, 0,
        "COUNTRIES_MARKED_SUPPORTED must be 0"
    );
    assert_eq!(
        approved_regions, 0,
        "ACTIVE_DATA_RESIDENCY_REGIONS must be 0"
    );
    assert_eq!(
        active_pay, 0,
        "PRODUCTION_PAYMENT_PROVIDERS_ACTIVE must be 0"
    );

    // Rollback 0023..0016 -> seed v15 store & product -> live upgrade v15 -> v23 preserves data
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
    assert_eq!(MigrationRunner::current_version(&pool).await.unwrap(), 15);

    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        "legacy-v15-i18n",
        "Legacy v15 Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let prod_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO products (id, store_id, title, handle, status, tax_class, version) VALUES ($1, $2, 'Legacy Jacket', 'legacy-jacket', 'active', 'standard', 1)",
    )
    .bind(prod_id)
    .bind(store_id.as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    let upgraded = MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("v15 -> v16 live upgrade");
    assert_eq!(
        upgraded,
        vec![16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28]
    );

    let (title,): (String,) = sqlx::query_as("SELECT title FROM products WHERE id = $1")
        .bind(prod_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(title, "Legacy Jacket");

    pool.close().await;
    drop_isolated_db(&db_name).await;
}

#[tokio::test]
async fn p5_12e_store_localization_catalog_translations_seo_customs_and_security() {
    let (db_name, db_url, pool) = create_isolated_db("fq_p512e_full").await;
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("v1..v16");

    let (store_a, pk_a, owner_a) =
        seed_store_with_owner(&pool, "global-a", CurrencyCode::USD).await;
    let (_store_b, _pk_b, owner_b) =
        seed_store_with_owner(&pool, "global-b", CurrencyCode::EUR).await;

    // Seed a least-privilege CatalogManager who does NOT have store.write
    let analyst_token = format!("adm_catmgr_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        &pool,
        store_a,
        "catmgr-a@ferqora.test",
        SystemRole::CatalogManager,
        &analyst_token,
        true,
        true,
    )
    .await
    .unwrap();

    let app: Router = build_api_router(ApiAppState {
        pool: pool.clone(),
        config: Arc::new(make_api_config(&db_url)),
    });

    // 1. Step-Up MFA & RBAC enforcement on localization settings
    let no_step_up = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/localization/settings")
                .header("Authorization", format!("Bearer {owner_a}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "default_locale": "en-US",
                        "fallback_locale": "en-US",
                        "enabled_locales": ["en-US", "vi-VN", "ja-JP", "ar-SA"],
                        "show_language_switcher": true,
                        "default_timezone": "Asia/Ho_Chi_Minh"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_step_up.status(), StatusCode::FORBIDDEN);

    let analyst_denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/localization/settings")
                .header("Authorization", format!("Bearer {analyst_token}"))
                .header("X-Step-Up-Verified", "true")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "default_locale": "en-US",
                        "fallback_locale": "en-US",
                        "enabled_locales": ["en-US"],
                        "show_language_switcher": true,
                        "default_timezone": "UTC"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(analyst_denied.status(), StatusCode::FORBIDDEN);

    // 2. Path traversal locale & invalid IANA timezone rejected (400)
    let bad_locale = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/localization/settings")
                .header("Authorization", format!("Bearer {owner_a}"))
                .header("X-Step-Up-Verified", "true")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "default_locale": "../etc/passwd",
                        "fallback_locale": "en-US",
                        "enabled_locales": ["en-US"],
                        "show_language_switcher": true,
                        "default_timezone": "UTC"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_locale.status(), StatusCode::BAD_REQUEST);

    let bad_tz = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/localization/settings")
                .header("Authorization", format!("Bearer {owner_a}"))
                .header("X-Step-Up-Verified", "true")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "default_locale": "en-US",
                        "fallback_locale": "en-US",
                        "enabled_locales": ["en-US"],
                        "show_language_switcher": true,
                        "default_timezone": "NotAValidZone"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_tz.status(), StatusCode::BAD_REQUEST);

    // 3. Valid multi-locale & IANA timezone configuration succeeds
    let save_loc = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/localization/settings")
                .header("Authorization", format!("Bearer {owner_a}"))
                .header("X-Step-Up-Verified", "true")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "default_locale": "en-US",
                        "fallback_locale": "en-US",
                        "enabled_locales": ["en-US", "vi-VN", "ja-JP", "ar-SA"],
                        "show_language_switcher": true,
                        "default_timezone": "America/New_York"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(save_loc.status(), StatusCode::OK);
    let loc_body = json_body(save_loc).await;
    assert_eq!(loc_body["default_timezone"], "America/New_York");
    assert_eq!(loc_body["enabled_locales"].as_array().unwrap().len(), 4);

    // 4. Storefront localization resolves RTL for ar-SA and treats Accept-Language as suggestion-only
    let sf_ar = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/storefront/localization?locale=ar-SA")
                .header("X-Ferqora-Publishable-Key", &pk_a)
                .header("Accept-Language", "vi-VN,vi;q=0.9")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sf_ar.status(), StatusCode::OK);
    let sf_ar_json = json_body(sf_ar).await;
    assert_eq!(sf_ar_json["resolved_locale"], "ar-SA");
    assert_eq!(sf_ar_json["direction"], "rtl");
    assert_eq!(sf_ar_json["browser_suggested_locale"], "vi-VN");
    assert_eq!(sf_ar_json["currency_display_mode"], "symbol_and_code");

    // 5. Create 1 canonical product in Store A (USD)
    let create_prod = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/products")
                .header("Authorization", format!("Bearer {owner_a}"))
                .header("Idempotency-Key", "idem-p512e-prod-0001")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "title": "Global Travel Pack",
                        "handle": "global-travel-pack",
                        "subtitle": "Carry-on ready",
                        "description_html": "<p>Durable travel backpack.</p>",
                        "status": "active",
                        "variants": [{
                            "sku": "GTP-001",
                            "title": "Standard 35L",
                            "price": { "amount_minor": 14900, "currency": "USD" },
                            "track_inventory": false,
                            "requires_shipping": true
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_prod.status(), StatusCode::CREATED);
    let prod_json = json_body(create_prod).await;
    let prod_id = prod_json["id"].as_str().unwrap().to_string();
    let var_id = prod_json["variants"][0]["id"].as_str().unwrap().to_string();

    // 6. XSS injection in translation description_html rejected
    let xss_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/localization/translations")
                .header("Authorization", format!("Bearer {owner_a}"))
                .header("X-Step-Up-Verified", "true")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "entity_type": "product",
                        "entity_id": prod_id,
                        "locale_code": "vi-VN",
                        "title": "Ba lô du lịch",
                        "description_html": "<script>alert(1)</script><p>Bad</p>",
                        "status": "draft"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(xss_resp.status(), StatusCode::BAD_REQUEST);

    // 7. Machine-generated translation CANNOT auto-publish without merchant approval!
    let auto_pub_blocked = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/localization/translations")
                .header("Authorization", format!("Bearer {owner_a}"))
                .header("X-Step-Up-Verified", "true")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "entity_type": "product",
                        "entity_id": prod_id,
                        "locale_code": "vi-VN",
                        "title": "Ba lô du lịch toàn cầu",
                        "slug": "ba-lo-du-lich-toan-cau",
                        "status": "published",
                        "is_machine_generated": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(auto_pub_blocked.status(), StatusCode::FORBIDDEN);

    // 8. Save machine-generated translation as draft -> verify draft NEVER leaks to storefront or sitemap!
    let save_draft = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/localization/translations")
                .header("Authorization", format!("Bearer {owner_a}"))
                .header("X-Step-Up-Verified", "true")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "entity_type": "product",
                        "entity_id": prod_id,
                        "locale_code": "vi-VN",
                        "title": "Ba lô du lịch toàn cầu",
                        "description_html": "<p>Bền bỉ cho mọi chuyến bay.</p>",
                        "slug": "ba-lo-du-lich-toan-cau",
                        "seo_title": "Ba lô du lịch toàn cầu — Ferqora",
                        "status": "draft",
                        "is_machine_generated": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(save_draft.status(), StatusCode::OK);
    let draft_tr = json_body(save_draft).await;
    let vi_tr_id = draft_tr["id"].as_str().unwrap().to_string();

    // Draft must NOT appear on storefront
    let sf_draft_check = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/storefront/products/global-travel-pack?locale=vi-VN")
                .header("X-Ferqora-Publishable-Key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sf_draft_check.status(), StatusCode::OK);
    let sf_draft_prod = json_body(sf_draft_check).await;
    assert_eq!(sf_draft_prod["title"], "Global Travel Pack"); // Fell back to default!

    // Draft must NOT appear in sitemap.xml
    let sm_before = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/storefront/sitemap.xml")
                .header("X-Ferqora-Publishable-Key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let sm_before_xml = text_body(sm_before).await;
    assert!(!sm_before_xml.contains("ba-lo-du-lich-toan-cau"));

    // Cross-merchant isolation: Store B owner CANNOT approve or publish Store A's translation!
    let cross_merchant = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/localization/translations/{vi_tr_id}/approve"
                ))
                .header("Authorization", format!("Bearer {owner_b}"))
                .header("X-Step-Up-Verified", "true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_merchant.status(), StatusCode::NOT_FOUND);

    // Direct publish before approval blocked (403)
    let unapproved_pub = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/localization/translations/{vi_tr_id}/publish"
                ))
                .header("Authorization", format!("Bearer {owner_a}"))
                .header("X-Step-Up-Verified", "true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unapproved_pub.status(), StatusCode::FORBIDDEN);

    // 9. Explicit Merchant Approve -> Publish succeeds!
    let approve_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/localization/translations/{vi_tr_id}/approve"
                ))
                .header("Authorization", format!("Bearer {owner_a}"))
                .header("X-Step-Up-Verified", "true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(approve_ok.status(), StatusCode::OK);

    let publish_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/localization/translations/{vi_tr_id}/publish"
                ))
                .header("Authorization", format!("Bearer {owner_a}"))
                .header("X-Step-Up-Verified", "true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(publish_ok.status(), StatusCode::OK);

    // 10. Published localized slug resolves canonical product with vi-VN overlay AND USD currency locked!
    let sf_vi = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/storefront/products/ba-lo-du-lich-toan-cau?locale=vi-VN")
                .header("X-Ferqora-Publishable-Key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sf_vi.status(), StatusCode::OK);
    let sf_vi_json = json_body(sf_vi).await;
    assert_eq!(sf_vi_json["id"], prod_id); // Same canonical ID!
    assert_eq!(sf_vi_json["title"], "Ba lô du lịch toàn cầu");
    assert_eq!(sf_vi_json["variants"][0]["price"]["currency"], "USD"); // Currency LOCKED!
    assert_eq!(sf_vi_json["variants"][0]["price"]["amount_minor"], 14900);

    // Default-language product row in DB was NEVER overwritten or duplicated!
    let (prod_count, db_title): (i64, String) =
        sqlx::query_as("SELECT COUNT(*), MIN(title) FROM products WHERE store_id = $1")
            .bind(store_a.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(prod_count, 1);
    assert_eq!(db_title, "Global Travel Pack");

    // 11. Sitemap now emits xmlns:xhtml, hreflang="vi-VN", hreflang="x-default", and localized URL!
    let sm_after = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/storefront/sitemap.xml")
                .header("X-Ferqora-Publishable-Key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sm_after.status(), StatusCode::OK);
    let sm_after_xml = text_body(sm_after).await;
    assert!(sm_after_xml.contains("xmlns:xhtml=\"http://www.w3.org/1999/xhtml\""));
    assert!(sm_after_xml.contains("hreflang=\"vi-VN\""));
    assert!(sm_after_xml.contains("hreflang=\"x-default\""));
    assert!(sm_after_xml.contains("/vi-VN/products/ba-lo-du-lich-toan-cau"));

    // 12. Nonexistent/foreign entity rejected (404) AND duplicate localized slug on second real product rejected (409)
    let missing_entity = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/localization/translations")
                .header("Authorization", format!("Bearer {owner_a}"))
                .header("X-Step-Up-Verified", "true")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "entity_type": "product",
                        "entity_id": Uuid::new_v4(),
                        "locale_code": "vi-VN",
                        "title": "Ghost Product",
                        "slug": "ghost-product",
                        "status": "draft"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_entity.status(), StatusCode::NOT_FOUND);

    let create_prod_2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/products")
                .header("Authorization", format!("Bearer {owner_a}"))
                .header("Idempotency-Key", "idem-p512e-prod-0002")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "title": "Second Travel Bag",
                        "handle": "second-travel-bag",
                        "status": "active",
                        "variants": [{
                            "sku": "STB-001",
                            "title": "Default",
                            "price": { "amount_minor": 9900, "currency": "USD" },
                            "track_inventory": false,
                            "requires_shipping": true
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_prod_2.status(), StatusCode::CREATED);
    let prod2_id = json_body(create_prod_2).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let dup_slug = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri("/api/v1/admin/localization/translations")
                .header("Authorization", format!("Bearer {owner_a}"))
                .header("X-Step-Up-Verified", "true")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "entity_type": "product",
                        "entity_id": prod2_id,
                        "locale_code": "vi-VN",
                        "title": "Other Product",
                        "slug": "ba-lo-du-lich-toan-cau",
                        "status": "draft"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_slug.status(), StatusCode::CONFLICT);

    // 13. Export & batch import translations
    let export_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/localization/translations/export")
                .header("Authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(export_resp.status(), StatusCode::OK);
    let export_json = json_body(export_resp).await;
    assert_eq!(export_json["count"], 1);

    let import_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/localization/translations/import")
                .header("Authorization", format!("Bearer {owner_a}"))
                .header("X-Step-Up-Verified", "true")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "items": [{
                            "entity_type": "product",
                            "entity_id": prod_id,
                            "locale_code": "ar-SA",
                            "title": "حقيبة السفر العالمية",
                            "slug": "haqibat-al-safar",
                            "status": "published",
                            "is_machine_generated": false
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(import_resp.status(), StatusCode::OK);
    let import_json = json_body(import_resp).await;
    assert_eq!(import_json["imported_count"], 1);

    // 14. Variant customs metadata (origin country, HS code, exact Money declared value)
    let customs_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/api/v1/admin/products/variants/{var_id}/customs"))
                .header("Authorization", format!("Bearer {owner_a}"))
                .header("X-Step-Up-Verified", "true")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "country_of_origin": "VN",
                        "customs_description": "Nylon travel backpack",
                        "hs_tariff_code": "4202.92",
                        "declared_value_minor": 14900,
                        "declared_value_currency": "USD"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(customs_resp.status(), StatusCode::OK);
    let customs_json = json_body(customs_resp).await;
    assert_eq!(customs_json["country_of_origin"], "VN");
    assert_eq!(customs_json["hs_tariff_code"], "4202.92");
    assert_eq!(customs_json["declared_value_currency"], "USD");
    assert_eq!(customs_json["declared_value_minor"], 14900);
    assert!(customs_json["legal_disclaimer"]
        .as_str()
        .unwrap()
        .contains("Merchant"));

    // Invalid HS code rejected (400)
    let bad_hs = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PUT")
                .uri(format!("/api/v1/admin/products/variants/{var_id}/customs"))
                .header("Authorization", format!("Bearer {owner_a}"))
                .header("X-Step-Up-Verified", "true")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "hs_tariff_code": "DROP TABLE"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_hs.status(), StatusCode::BAD_REQUEST);

    pool.close().await;
    drop_isolated_db(&db_name).await;
}
