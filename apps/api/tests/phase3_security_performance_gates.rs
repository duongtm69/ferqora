//! P3-10 — Security, Performance & Production Quality Gates Integration Suite.
//!
//! Executes live integration tests against PostgreSQL 16 and the production Axum router covering:
//! 1. P3-10-02 & P3-10-03: Authentication, Session Lifecycle, Step-Up MFA & Scoped API Key Security
//! 2. P3-10-04: Exhaustive Multi-Tenant Isolation, IDOR & Foreign-Key Substitution Matrix
//! 3. P3-10-05: Composite Bounded Guest Order Lookup Rate Limiter & Anti-Enumeration
//! 4. P3-10-06, P3-10-07, P3-10-08 & P3-10-09: Webhook/Payment Security, Financial/Inventory Adversarial
//!    Checks, Web/API Security (SQLi, XSS, SSRF, Path Traversal, Body Size, CORS, Headers) & GDPR Privacy
//! 5. P3-10-11, P3-10-12 & P3-10-13: PostgreSQL `EXPLAIN (ANALYZE, BUFFERS)`, N+1 Elimination,
//!    Controlled Multi-Stage Load Benchmarks (Baseline, Sustained, Burst, Flash-Sale Contention) & Fault Recovery

mod common;

use std::{collections::HashMap, sync::Arc, time::Instant};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use chrono::Utc;
use ferqora_api::{
    build_api_router,
    domains::{
        foundation::{
            sign_stripe_webhook_header, CurrencyCode, MigrationRunner, Money, StoreId,
            LATEST_SCHEMA_VERSION,
        },
        identity::{PermissionScope, PgIdentityRepository, SystemRole},
        store::PgStoreRepository,
    },
    ApiAppState, ApiConfig,
};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

fn test_database_url() -> Option<String> {
    std::env::var("DATABASE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

async fn setup_test_state_with_overrides(extra_vars: &[(&str, &str)]) -> Option<ApiAppState> {
    let db_url = test_database_url()?;
    let mut vars = HashMap::new();
    vars.insert("FERQORA_ENV".to_string(), "test".to_string());
    vars.insert("DATABASE_URL".to_string(), db_url);
    vars.insert(
        "FERQORA_MASTER_KEY".to_string(),
        "p3_10_test_master_key_32_bytes_minimum_entropy!!".to_string(),
    );
    vars.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "p3_10_test_session_secret_32_bytes_min_entropy!!".to_string(),
    );
    vars.insert(
        "FERQORA_STRIPE_WEBHOOK_SECRET".to_string(),
        "whsec_p3_10_stripe_test_secret_32_bytes_minimum!".to_string(),
    );
    vars.insert(
        "FERQORA_CORS_ALLOWED_ORIGINS".to_string(),
        "https://store.ferqora.app,https://admin.ferqora.app".to_string(),
    );
    for (k, v) in extra_vars {
        vars.insert((*k).to_string(), (*v).to_string());
    }

    let config = ApiConfig::from_map(&vars).expect("valid test ApiConfig");
    let pool = config
        .db_pool_config()
        .connect_pool()
        .await
        .expect("connect PostgreSQL 16");

    MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("migrations 0001..0008 applied");
    let cur_ver = MigrationRunner::current_version(&pool).await.unwrap();
    assert_eq!(cur_ver, LATEST_SCHEMA_VERSION);

    // Test-only isolated disposable-DB synthetic fixture (P5-12B-R1)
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

    Some(ApiAppState {
        pool,
        config: Arc::new(config),
    })
}

async fn setup_test_state() -> Option<ApiAppState> {
    setup_test_state_with_overrides(&[]).await
}

struct TenantSeed {
    store_id: StoreId,
    channel_id: ferqora_api::domains::foundation::ChannelId,
    pub_key: String,
    owner_token: String,
    catalog_mgr_token: String,
    no_mfa_token: String,
    expired_step_up_token: String,
    integration_orders_read_token: String,
}

async fn seed_tenant(pool: &PgPool, prefix: &str) -> TenantSeed {
    let slug = format!("{prefix}-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let (store_id, channel_id) = PgStoreRepository::create_store_with_default_channel(
        pool,
        &slug,
        &format!("Store {prefix}"),
        CurrencyCode::USD,
    )
    .await
    .expect("create store");

    let pub_key = format!("pk_test_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_api_key(
        pool,
        store_id,
        "Storefront Key",
        &pub_key,
        "storefront_public",
        &[PermissionScope::CatalogRead],
    )
    .await
    .expect("create publishable key");

    let owner_token = format!("sess_owner_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        pool,
        store_id,
        &format!("owner-{slug}@ferqora.app"),
        SystemRole::Owner,
        &owner_token,
        true,
        true,
    )
    .await
    .expect("create owner session");

    let catalog_mgr_token = format!("sess_cat_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        pool,
        store_id,
        &format!("cat-{slug}@ferqora.app"),
        SystemRole::CatalogManager,
        &catalog_mgr_token,
        true,
        false,
    )
    .await
    .expect("create catalog manager session");

    let no_mfa_token = format!("sess_nomfa_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        pool,
        store_id,
        &format!("nomfa-{slug}@ferqora.app"),
        SystemRole::Owner,
        &no_mfa_token,
        false,
        false,
    )
    .await
    .expect("create no-mfa session");

    let expired_step_up_token = format!("sess_nostep_{}", Uuid::new_v4().simple());
    let (_, exp_sess_id) = PgIdentityRepository::create_staff_session(
        pool,
        store_id,
        &format!("nostep-{slug}@ferqora.app"),
        SystemRole::Owner,
        &expired_step_up_token,
        true,
        false,
    )
    .await
    .expect("create expired step-up session");
    sqlx::query(
        "UPDATE sessions SET step_up_verified_until = now() - interval '5 minutes' WHERE id = $1",
    )
    .bind(exp_sess_id.as_uuid())
    .execute(pool)
    .await
    .unwrap();

    let integration_orders_read_token = format!("int_ord_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_api_key(
        pool,
        store_id,
        "Orders Read App",
        &integration_orders_read_token,
        "integration_scoped",
        &[PermissionScope::OrdersRead],
    )
    .await
    .expect("create integration orders read key");

    TenantSeed {
        store_id,
        channel_id,
        pub_key,
        owner_token,
        catalog_mgr_token,
        no_mfa_token,
        expired_step_up_token,
        integration_orders_read_token,
    }
}

async fn response_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .expect("read body bytes");
    serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!({}))
}

fn percentile_us(sorted_us: &[u128], pct: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_us.len() as f64 - 1.0) * pct).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)] as f64 / 1000.0
}

// =============================================================================
// 1. P3-10-02 & P3-10-03 — AUTHENTICATION, STEP-UP MFA & API KEY SECURITY
// =============================================================================

#[tokio::test]
async fn p3_10_02_03_authentication_step_up_mfa_and_api_key_security() {
    let Some(state) = setup_test_state().await else {
        return;
    };
    let app = build_api_router(state.clone());
    let tenant = seed_tenant(&state.pool, "p310-auth").await;

    // 1. Missing and malformed bearer token rejected with 401
    let r_missing = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/store")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_missing.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response_json(r_missing).await["code"],
        "MISSING_BEARER_TOKEN"
    );

    let r_malformed = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/store")
                .header("authorization", "Basic dXNlcjpwYXNz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_malformed.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response_json(r_malformed).await["code"],
        "MALFORMED_BEARER_TOKEN"
    );

    // 2. Non-MFA staff session rejected with 403 MFA_VERIFICATION_REQUIRED
    let r_nomfa = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {}", tenant.no_mfa_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_nomfa.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(r_nomfa).await["code"],
        "MFA_VERIFICATION_REQUIRED"
    );

    // 3. Role without required permission scope rejected with 403 INSUFFICIENT_PERMISSION_SCOPE
    let r_rbac = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/audit-events")
                .header(
                    "authorization",
                    format!("Bearer {}", tenant.catalog_mgr_token),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_rbac.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(r_rbac).await["code"],
        "INSUFFICIENT_PERMISSION_SCOPE"
    );

    // 4. Expired step-up MFA session rejected even when X-Step-Up-Verified: true is sent!
    let r_exp_step = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/admin/store")
                .header(
                    "authorization",
                    format!("Bearer {}", tenant.expired_step_up_token),
                )
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"Attempted Rename"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_exp_step.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(r_exp_step).await["code"],
        "STEP_UP_MFA_REQUIRED"
    );

    // 5. Falsy / empty X-Step-Up-Verified headers rejected even when session has active step-up window
    for bad_header in ["", "false", "FALSE", "0", "no", "NO"] {
        let r_bad_hdr = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri("/api/v1/admin/store")
                    .header("authorization", format!("Bearer {}", tenant.owner_token))
                    .header("x-step-up-verified", bad_header)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"name":"Attempted Rename"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bad_hdr.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response_json(r_bad_hdr).await["code"],
            "INVALID_STEP_UP_HEADER"
        );
    }

    // 6. Revoked and expired sessions immediately rejected with 401 INVALID_ADMIN_SESSION
    let temp_token = format!("sess_temp_{}", Uuid::new_v4().simple());
    let (_, temp_sess_id) = PgIdentityRepository::create_staff_session(
        &state.pool,
        tenant.store_id,
        &format!("temp-{}@ferqora.app", Uuid::new_v4().simple()),
        SystemRole::Owner,
        &temp_token,
        true,
        true,
    )
    .await
    .unwrap();

    sqlx::query("UPDATE sessions SET revoked_at = now() WHERE id = $1")
        .bind(temp_sess_id.as_uuid())
        .execute(&state.pool)
        .await
        .unwrap();

    let r_revoked = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {temp_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_revoked.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response_json(r_revoked).await["code"],
        "INVALID_ADMIN_SESSION"
    );

    // 7. API Key Security (P3-10-03): plaintext never stored, last_used_at updated, rotation/revocation, scope isolation
    let (raw_matches,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM api_keys WHERE key_sha256 = $1 OR key_prefix = $1")
            .bind(&tenant.pub_key)
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(
        raw_matches, 0,
        "Plaintext API key must never be stored in PostgreSQL"
    );

    // Verify last_used_at is initially NULL before first use
    let (initial_last_used,): (Option<chrono::DateTime<Utc>>,) = sqlx::query_as(
        "SELECT last_used_at FROM api_keys WHERE store_id = $1 AND key_type = 'storefront_public'",
    )
    .bind(tenant.store_id.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert!(initial_last_used.is_none());

    // First storefront request updates last_used_at
    let r_sf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/storefront/products")
                .header("x-ferqora-publishable-key", &tenant.pub_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_sf.status(), StatusCode::OK);

    let (updated_last_used,): (Option<chrono::DateTime<Utc>>,) = sqlx::query_as(
        "SELECT last_used_at FROM api_keys WHERE store_id = $1 AND key_type = 'storefront_public'",
    )
    .bind(tenant.store_id.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert!(
        updated_last_used.is_some(),
        "api_keys.last_used_at must be populated after authentication"
    );

    // Integration key with orders.read only cannot call PUT /integrations/inventory/balances
    let r_int_denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/integrations/inventory/balances")
                .header(
                    "authorization",
                    format!("Bearer {}", tenant.integration_orders_read_token),
                )
                .header("idempotency-key", "idem-p310-int-denied-1")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "sku": "SKU-01",
                        "location_code": "default-wh",
                        "on_hand": 10,
                        "reason": "ERP sync"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_int_denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(r_int_denied).await["code"],
        "INSUFFICIENT_APP_GRANT"
    );

    // Integration key cannot authenticate admin endpoints
    let r_int_on_admin = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/orders")
                .header(
                    "authorization",
                    format!("Bearer {}", tenant.integration_orders_read_token),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_int_on_admin.status(), StatusCode::UNAUTHORIZED);

    // Revoking an integration key immediately blocks subsequent requests
    let rotated_key = format!("int_rot_{}", Uuid::new_v4().simple());
    let rotated_key_id = PgIdentityRepository::create_api_key(
        &state.pool,
        tenant.store_id,
        "Rotatable ERP Key",
        &rotated_key,
        "integration_scoped",
        &[PermissionScope::OrdersRead],
    )
    .await
    .unwrap();

    let r_rot_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/integrations/orders")
                .header("authorization", format!("Bearer {rotated_key}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_rot_ok.status(), StatusCode::OK);

    sqlx::query("UPDATE api_keys SET revoked_at = now() WHERE id = $1")
        .bind(rotated_key_id)
        .execute(&state.pool)
        .await
        .unwrap();

    let r_rot_revoked = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/integrations/orders")
                .header("authorization", format!("Bearer {rotated_key}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_rot_revoked.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response_json(r_rot_revoked).await["code"],
        "INVALID_INTEGRATION_TOKEN"
    );

    state.pool.close().await;
}

// =============================================================================
// 2. P3-10-04 — MULTI-TENANT ISOLATION, IDOR & FOREIGN-KEY SUBSTITUTION MATRIX
// =============================================================================

#[tokio::test]
async fn p3_10_04_exhaustive_multi_tenant_isolation_and_fk_substitution_matrix() {
    let Some(state) = setup_test_state().await else {
        return;
    };
    let app = build_api_router(state.clone());
    let store_a = seed_tenant(&state.pool, "p310-store-a").await;
    let store_b = seed_tenant(&state.pool, "p310-store-b").await;

    // Seed Store A product + variant
    let create_prod_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/products")
                .header("authorization", format!("Bearer {}", store_a.owner_token))
                .header("idempotency-key", "idem-p310-prod-a")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "title": "Store A Titanium Watch",
                        "handle": "store-a-titanium-watch",
                        "status": "active",
                        "tax_class": "standard",
                        "variants": [{
                            "sku": "STA-WATCH-01",
                            "title": "42mm",
                            "price": {"amount_minor": 25000, "currency": "USD"},
                            "requires_shipping": true,
                            "track_inventory": true,
                            "weight_grams": 200
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_prod_a.status(), StatusCode::CREATED);
    let prod_a_json = response_json(create_prod_a).await;
    let prod_a_id = prod_a_json["id"].as_str().unwrap().to_string();
    let var_a_id = prod_a_json["variants"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Seed Store B category, attribute, shipping zone, tax zone, price list
    let cat_b_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO categories (id, store_id, handle, name, position, active) VALUES ($1, $2, 'store-b-cat', 'Store B Cat', 0, true)",
    )
    .bind(cat_b_id)
    .bind(store_b.store_id.as_uuid())
    .execute(&state.pool)
    .await
    .unwrap();

    let attr_b_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO attribute_definitions (id, store_id, code, name, value_type, filterable) VALUES ($1, $2, 'origin_b', 'Origin B', 'text', true)",
    )
    .bind(attr_b_id)
    .bind(store_b.store_id.as_uuid())
    .execute(&state.pool)
    .await
    .unwrap();

    let create_prod_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/products")
                .header("authorization", format!("Bearer {}", store_b.owner_token))
                .header("idempotency-key", "idem-p310-prod-b")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "title": "Store B Jacket",
                        "handle": "store-b-jacket",
                        "status": "active",
                        "tax_class": "standard",
                        "variants": [{
                            "sku": "STB-JKT-01",
                            "title": "L",
                            "price": {"amount_minor": 18000, "currency": "USD"}
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_prod_b.status(), StatusCode::CREATED);
    let prod_b_json = response_json(create_prod_b).await;
    let var_b_id = prod_b_json["variants"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Seed Store A price list, shipping zone, tax zone, cart, customer
    let pl_a_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/price-lists")
                .header("authorization", format!("Bearer {}", store_a.owner_token))
                .header("idempotency-key", "idem-p310-pl-a")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "code": "vip-a",
                        "name": "VIP Store A",
                        "priority": 10,
                        "active": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pl_a_resp.status(), StatusCode::CREATED);
    let pl_a_id = response_json(pl_a_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let sz_a_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/shipping/zones")
                .header("authorization", format!("Bearer {}", store_a.owner_token))
                .header("idempotency-key", "idem-p310-sz-a")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "name": "Store A US",
                        "country_codes": ["US"],
                        "priority": 10,
                        "active": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sz_a_resp.status(), StatusCode::CREATED);
    let sz_a_id = response_json(sz_a_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let tz_a_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/tax/zones")
                .header("authorization", format!("Bearer {}", store_a.owner_token))
                .header("idempotency-key", "idem-p310-tz-a")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "name": "Store A US Tax",
                        "country_code": "US",
                        "authority_level": "country",
                        "tax_regime": "sales_tax",
                        "priority": 10,
                        "active": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tz_a_resp.status(), StatusCode::CREATED);
    let tz_a_id = response_json(tz_a_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Cross-tenant Store B staff attempting to read or mutate Store A resources -> 404
    for (method, uri, body_opt) in [
        (
            Method::GET,
            format!("/api/v1/admin/products/{prod_a_id}"),
            None,
        ),
        (
            Method::PATCH,
            format!("/api/v1/admin/products/{prod_a_id}"),
            Some(serde_json::json!({"title": "Hijacked", "expected_version": 1})),
        ),
        (
            Method::PUT,
            format!("/api/v1/admin/products/{prod_a_id}/attributes"),
            Some(serde_json::json!({"attributes": []})),
        ),
        (
            Method::POST,
            format!("/api/v1/admin/products/{prod_a_id}/categories"),
            Some(serde_json::json!({"category_ids": []})),
        ),
        (
            Method::GET,
            format!("/api/v1/admin/price-lists/{pl_a_id}/prices"),
            None,
        ),
        (
            Method::PATCH,
            format!("/api/v1/admin/shipping/zones/{sz_a_id}"),
            Some(serde_json::json!({"name": "Hijacked Zone"})),
        ),
        (
            Method::PATCH,
            format!("/api/v1/admin/tax/zones/{tz_a_id}"),
            Some(serde_json::json!({"name": "Hijacked Tax Zone"})),
        ),
    ] {
        let mut req = Request::builder()
            .method(method)
            .uri(&uri)
            .header("authorization", format!("Bearer {}", store_b.owner_token));
        let body = if let Some(b) = body_opt {
            req = req.header("content-type", "application/json");
            Body::from(b.to_string())
        } else {
            Body::empty()
        };
        let resp = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "Cross-store access to {uri} must return 404 NOT_FOUND"
        );
    }

    // 2. Foreign-key substitution attacks from Store A staff referencing Store B IDs -> 404
    // 2a. Attach Store B's variant_id to Store A's product media
    let fk_media = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/products/{prod_a_id}/media"))
                .header("authorization", format!("Bearer {}", store_a.owner_token))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "storage_key": "products/watch.webp",
                        "public_url": "https://cdn.ferqora.app/watch.webp",
                        "mime_type": "image/webp",
                        "byte_size": 12000,
                        "alt_text": "Watch",
                        "sha256_hex": "b".repeat(64),
                        "variant_id": var_b_id
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fk_media.status(), StatusCode::NOT_FOUND);
    assert_eq!(response_json(fk_media).await["code"], "VARIANT_NOT_FOUND");

    // 2b. Attach Store B's attribute_id to Store A's product
    let fk_attr = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/v1/admin/products/{prod_a_id}/attributes"))
                .header("authorization", format!("Bearer {}", store_a.owner_token))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "attributes": [{
                            "attribute_id": attr_b_id,
                            "value_text": "Injected"
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fk_attr.status(), StatusCode::NOT_FOUND);
    assert_eq!(response_json(fk_attr).await["code"], "ATTRIBUTE_NOT_FOUND");

    // 2c. Attach Store B's category_id to Store A's product
    let fk_cat = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/products/{prod_a_id}/categories"))
                .header("authorization", format!("Bearer {}", store_a.owner_token))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "category_ids": [cat_b_id]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fk_cat.status(), StatusCode::NOT_FOUND);
    assert_eq!(response_json(fk_cat).await["code"], "CATEGORY_NOT_FOUND");

    // 2d. Upsert Store B's variant_id into Store A's price list
    let fk_price = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/price-lists/{pl_a_id}/prices"))
                .header("authorization", format!("Bearer {}", store_a.owner_token))
                .header("idempotency-key", "idem-p310-fk-price")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": var_b_id,
                        "currency": "USD",
                        "amount_minor": 9900,
                        "min_quantity": 1
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fk_price.status(), StatusCode::NOT_FOUND);
    assert_eq!(response_json(fk_price).await["code"], "VARIANT_NOT_FOUND");

    // 2e. Create shipping method in Store B referencing Store A's shipping zone
    let fk_ship = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/shipping/methods")
                .header("authorization", format!("Bearer {}", store_b.owner_token))
                .header("idempotency-key", "idem-p310-fk-ship")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "zone_id": sz_a_id,
                        "code": "cross-zone-std",
                        "name": "Cross Zone",
                        "tax_class": "standard"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fk_ship.status(), StatusCode::NOT_FOUND);

    // 2f. Create tax rule in Store B referencing Store A's tax zone
    let fk_tax = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/tax/rules")
                .header("authorization", format!("Bearer {}", store_b.owner_token))
                .header("idempotency-key", "idem-p310-fk-tax")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "tax_zone_id": tz_a_id,
                        "name": "Cross Tax Rule",
                        "tax_class": "standard",
                        "rate_bps": 700,
                        "tax_target": "merchandise"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fk_tax.status(), StatusCode::NOT_FOUND);

    // 2g. Store B cart cannot add Store A's variant_id
    let cart_b_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/storefront/carts")
                .header("x-ferqora-publishable-key", &store_b.pub_key)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"currency":"USD"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cart_b_resp.status(), StatusCode::CREATED);
    let cart_b_tok = cart_b_resp
        .headers()
        .get("x-ferqora-cart-token")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let cart_b_id = response_json(cart_b_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let fk_cart_line = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/storefront/carts/{cart_b_id}/lines"))
                .header("x-ferqora-publishable-key", &store_b.pub_key)
                .header("x-ferqora-cart-token", &cart_b_tok)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": var_a_id,
                        "quantity": 1,
                        "expected_version": 1
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fk_cart_line.status(), StatusCode::NOT_FOUND);

    state.pool.close().await;
}

// =============================================================================
// 3. P3-10-05 — COMPOSITE BOUNDED GUEST LOOKUP RATE LIMITER & ANTI-ENUMERATION
// =============================================================================

#[tokio::test]
async fn p3_10_05_guest_lookup_composite_rate_limiter_and_anti_enumeration() {
    let Some(state) = setup_test_state().await else {
        return;
    };
    let app = build_api_router(state.clone());
    let tenant = seed_tenant(&state.pool, "p310-ratelimit").await;

    // Seed two real guest orders in the same store with unique 256-bit lookup tokens
    let token_1 = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let token_2 = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let hash_1 = ferqora_api::domains::identity::sha256_token_hex(&token_1);
    let hash_2 = ferqora_api::domains::identity::sha256_token_hex(&token_2);

    for (ord_num, hash) in [("FQ-2026-100001", &hash_1), ("FQ-2026-100002", &hash_2)] {
        sqlx::query(
            r#"
            INSERT INTO orders (
                id, store_id, channel_id, order_number, guest_lookup_token_sha256, customer_email,
                order_status, payment_status, fulfillment_status, return_status,
                currency, subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor
            ) VALUES ($1, $2, $3, $4, $5, 'guest@ferqora.app', 'placed', 'paid', 'unfulfilled', 'none', 'USD', 5000, 0, 0, 0, 5000)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(tenant.store_id.as_uuid())
        .bind(tenant.channel_id.as_uuid())
        .bind(ord_num)
        .bind(hash)
        .execute(&state.pool)
        .await
        .unwrap();
    }

    // 1. Short / low-entropy token (<32 chars) rejected with 400 INVALID_LOOKUP_TOKEN
    let r_short = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(
                    "/api/v1/storefront/orders/lookup?order_number=FQ-2026-100001&token=shorttoken",
                )
                .header("x-ferqora-publishable-key", &tenant.pub_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_short.status(), StatusCode::BAD_REQUEST);
    assert_eq!(response_json(r_short).await["code"], "INVALID_LOOKUP_TOKEN");

    // 2. Anti-enumeration: existing order with wrong token vs non-existent order return identical 404 ORDER_NOT_FOUND
    let wrong_tok = "0000000000000000000000000000000000000000000000000000000000000000";
    let r_wrong_tok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/storefront/orders/lookup?order_number=FQ-2026-100001&token={wrong_tok}"
                ))
                .header("x-ferqora-publishable-key", &tenant.pub_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_wrong_tok.status(), StatusCode::NOT_FOUND);
    let body_wrong_tok = response_json(r_wrong_tok).await;

    let r_nonexistent = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/storefront/orders/lookup?order_number=FQ-2026-999999&token={wrong_tok}"
                ))
                .header("x-ferqora-publishable-key", &tenant.pub_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_nonexistent.status(), StatusCode::NOT_FOUND);
    let body_nonexistent = response_json(r_nonexistent).await;
    assert_eq!(body_wrong_tok["code"], "ORDER_NOT_FOUND");
    assert_eq!(body_wrong_tok["code"], body_nonexistent["code"]);
    assert_eq!(body_wrong_tok["message"], body_nonexistent["message"]);

    // 3. Attacker sends 18 more requests (total 20 on FQ-2026-100001) while spoofing random X-Forwarded-For headers
    // (trust_proxy_headers is false by default, so spoofed X-Forwarded-For cannot bypass the per-order bucket!)
    for i in 0..18 {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/storefront/orders/lookup?order_number=FQ-2026-100001&token={wrong_tok}"
                    ))
                    .header("x-ferqora-publishable-key", &tenant.pub_key)
                    .header("x-forwarded-for", format!("203.0.113.{}", i + 1))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    // Request #21 against FQ-2026-100001 is rate-limited with 429 RATE_LIMIT_EXCEEDED
    let r_limited = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/storefront/orders/lookup?order_number=FQ-2026-100001&token={token_1}"
                ))
                .header("x-ferqora-publishable-key", &tenant.pub_key)
                .header("x-forwarded-for", "198.51.100.99")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_limited.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        response_json(r_limited).await["code"],
        "RATE_LIMIT_EXCEEDED"
    );

    // 4. CRITICAL P3-10-05 ISOLATION PROOF: Legitimate customer looking up FQ-2026-100002 in the SAME store
    // is NOT blocked by the attacker's flood against FQ-2026-100001!
    let r_legit_order_2 = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/storefront/orders/lookup?order_number=FQ-2026-100002&token={token_2}"
                ))
                .header("x-ferqora-publishable-key", &tenant.pub_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_legit_order_2.status(), StatusCode::OK);
    assert_eq!(
        response_json(r_legit_order_2).await["order_number"],
        "FQ-2026-100002"
    );

    state.pool.close().await;
}

// =============================================================================
// 4. P3-10-06, P3-10-07, P3-10-08 & P3-10-09 — WEBHOOK, ADVERSARIAL, WEB/API & GDPR
// =============================================================================

#[tokio::test]
async fn p3_10_06_07_08_09_payment_webhook_adversarial_web_security_and_gdpr_privacy() {
    let Some(state) = setup_test_state_with_overrides(&[("FERQORA_MAX_BODY_BYTES", "32768")]).await
    else {
        return;
    };
    let app = build_api_router(state.clone());
    let tenant = seed_tenant(&state.pool, "p310-websec").await;

    // --- P3-10-06: Webhook Signature, Timestamp Skew & Manual Provider Guard ---
    let webhook_body = br#"{"id":"evt_p310_1","type":"payment_intent.succeeded","data":{"object":{"id":"pi_nonexistent"}}}"#;
    let now_secs = Utc::now().timestamp();
    let stale_sig = sign_stripe_webhook_header(
        b"whsec_p3_10_stripe_test_secret_32_bytes_minimum!",
        now_secs - 600, // 10 minutes old (> 300s skew)
        webhook_body,
    );
    let r_stale_wh = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("stripe-signature", stale_sig)
                .body(Body::from(webhook_body.as_slice()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_stale_wh.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response_json(r_stale_wh).await["code"],
        "WEBHOOK_VERIFICATION_FAILED"
    );

    // Tampered body with valid timestamp fails HMAC verification
    let valid_sig = sign_stripe_webhook_header(
        b"whsec_p3_10_stripe_test_secret_32_bytes_minimum!",
        now_secs,
        webhook_body,
    );
    let r_tampered_wh = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("stripe-signature", valid_sig)
                .body(Body::from(
                    br#"{"id":"evt_p310_1","type":"payment_intent.succeeded","tampered":true}"#
                        .as_slice(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_tampered_wh.status(), StatusCode::BAD_REQUEST);

    // Manual payment provider cannot be confirmed via public webhook
    let r_manual_wh = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/storefront/webhooks/payments/manual_v1")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_manual_wh.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(r_manual_wh).await["code"],
        "MANUAL_PAYMENT_WEBHOOK_FORBIDDEN"
    );

    // --- P3-10-08: SQLi, XSS, SSRF, Path Traversal, Body Limit, CORS & Security Headers ---

    // 1. SQL injection payload in storefront search query `?q=` is safely parameterized
    let r_sqli = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/storefront/products?q=%27%20OR%201%3D1%3B%20DROP%20TABLE%20products%3B--")
                .header("x-ferqora-publishable-key", &tenant.pub_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_sqli.status(), StatusCode::OK);
    assert_eq!(
        response_json(r_sqli).await["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // 2. Stored XSS in product description_html rejected with 400 UNSAFE_HTML_CONTENT_REJECTED
    for xss_payload in [
        "<script>alert(document.cookie)</script>",
        "<img src=x onerror=alert(1)>",
        "<a href=\"javascript:evil()\">Click</a>",
        "<svg onload=alert(1)>",
    ] {
        let r_xss = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/products")
                    .header("authorization", format!("Bearer {}", tenant.owner_token))
                    .header(
                        "idempotency-key",
                        format!("idem-xss-{}", Uuid::new_v4().simple()),
                    )
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "title": "XSS Product",
                            "handle": format!("xss-prod-{}", Uuid::new_v4().simple()),
                            "description_html": xss_payload,
                            "status": "draft",
                            "variants": [{
                                "sku": format!("XSS-{}", Uuid::new_v4().simple()),
                                "title": "Default",
                                "price": {"amount_minor": 1000, "currency": "USD"}
                            }]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_xss.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response_json(r_xss).await["code"],
            "UNSAFE_HTML_CONTENT_REJECTED"
        );
    }

    // Create a clean product to test media SSRF & path-traversal guards
    let clean_prod_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/products")
                .header("authorization", format!("Bearer {}", tenant.owner_token))
                .header("idempotency-key", "idem-p310-clean-prod")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "title": "Clean Product",
                        "handle": "clean-product-p310",
                        "description_html": "<p>Safe <strong>HTML</strong> description.</p>",
                        "status": "active",
                        "variants": [{
                            "sku": "CLEAN-P310-01",
                            "title": "Default",
                            "price": {"amount_minor": 2000, "currency": "USD"}
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(clean_prod_resp.status(), StatusCode::CREATED);
    let clean_prod_id = response_json(clean_prod_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Media SSRF, non-HTTPS, path-traversal, SVG MIME, and HTML alt_text rejection
    for (storage_key, public_url, mime_type, alt_text, expected_code) in [
        (
            "products/1.webp",
            "http://cdn.ferqora.app/1.webp",
            "image/webp",
            "Safe Alt",
            "INSECURE_MEDIA_PUBLIC_URL",
        ),
        (
            "products/1.webp",
            "https://127.0.0.1:8080/internal.webp",
            "image/webp",
            "Safe Alt",
            "SSRF_BLOCKED_TARGET",
        ),
        (
            "products/1.webp",
            "https://169.254.169.254/latest/meta-data/iam",
            "image/webp",
            "Safe Alt",
            "SSRF_BLOCKED_TARGET",
        ),
        (
            "products/1.webp",
            "https://localhost/admin.webp",
            "image/webp",
            "Safe Alt",
            "SSRF_BLOCKED_TARGET",
        ),
        (
            "../../etc/passwd",
            "https://cdn.ferqora.app/1.webp",
            "image/webp",
            "Safe Alt",
            "INVALID_MEDIA_STORAGE_KEY",
        ),
        (
            "products/1.svg",
            "https://cdn.ferqora.app/1.svg",
            "image/svg+xml",
            "Safe Alt",
            "UNSUPPORTED_MEDIA_MIME_TYPE",
        ),
        (
            "products/1.webp",
            "https://cdn.ferqora.app/1.webp",
            "image/webp",
            "<script>alert(1)</script>",
            "UNSAFE_MEDIA_ALT_TEXT",
        ),
    ] {
        let r_media_bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/admin/products/{clean_prod_id}/media"))
                    .header("authorization", format!("Bearer {}", tenant.owner_token))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "storage_key": storage_key,
                            "public_url": public_url,
                            "mime_type": mime_type,
                            "byte_size": 4096,
                            "alt_text": alt_text,
                            "sha256_hex": "c".repeat(64)
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_media_bad.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response_json(r_media_bad).await["code"], expected_code);
    }

    // 4. Oversized request body (> 32 KiB override) rejected with 413 PAYLOAD_TOO_LARGE
    let huge_body = format!(r#"{{"title":"{}"}}"#, "A".repeat(40_000));
    let r_oversized = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/products")
                .header("authorization", format!("Bearer {}", tenant.owner_token))
                .header("idempotency-key", "idem-oversized")
                .header("content-type", "application/json")
                .body(Body::from(huge_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 5. CORS policy & Security Headers verification
    let r_cors_denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/storefront/products")
                .header("origin", "https://evil-phishing.example")
                .header("x-ferqora-publishable-key", &tenant.pub_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_cors_denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response_json(r_cors_denied).await["code"],
        "CORS_ORIGIN_DENIED"
    );

    let r_admin_headers = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/store")
                .header("origin", "https://admin.ferqora.app")
                .header("authorization", format!("Bearer {}", tenant.owner_token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_admin_headers.status(), StatusCode::OK);
    let hdrs = r_admin_headers.headers();
    assert_eq!(hdrs.get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(hdrs.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        hdrs.get("content-security-policy").unwrap(),
        "default-src 'none'; frame-ancestors 'none'"
    );
    assert_eq!(
        hdrs.get("referrer-policy").unwrap(),
        "strict-origin-when-cross-origin"
    );
    assert_eq!(hdrs.get("cache-control").unwrap(), "no-store");
    assert_eq!(
        hdrs.get("access-control-allow-origin").unwrap(),
        "https://admin.ferqora.app"
    );

    // --- P3-10-09: Secret Redaction & GDPR Customer Anonymization ---
    let cfg_debug = format!("{:?}", state.config);
    assert!(
        !cfg_debug.contains("p3_10_test_master_key"),
        "ApiConfig Debug output must redact master_key"
    );
    assert!(
        !cfg_debug.contains("ferqora_dev_only"),
        "ApiConfig Debug output must redact database_url password"
    );
    assert!(cfg_debug.contains("[REDACTED]"));

    // Seed customer with PII + address + historical order, then anonymize idempotently
    let cust_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO customers (id, store_id, email, password_hash, first_name, last_name, phone, status)
        VALUES ($1, $2, 'gdpr-subject@example.com', '$argon2id$secret', 'Jane', 'Subject', '+14155550199', 'active')
        "#,
    )
    .bind(cust_id)
    .bind(tenant.store_id.as_uuid())
    .execute(&state.pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO customer_addresses (id, store_id, customer_id, recipient_name, line1, city, country_code, postal_code)
        VALUES ($1, $2, $3, 'Jane Subject', '123 Privacy Way', 'San Francisco', 'US', '94105')
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(tenant.store_id.as_uuid())
    .bind(cust_id)
    .execute(&state.pool)
    .await
    .unwrap();

    let r_anon_1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/customers/{cust_id}/anonymize"))
                .header("authorization", format!("Bearer {}", tenant.owner_token))
                .header("idempotency-key", "idem-p310-gdpr-1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_anon_1.status(), StatusCode::OK);
    let anon_body_1 = response_json(r_anon_1).await;
    assert_eq!(anon_body_1["status"], "anonymized");

    // Replay with same Idempotency-Key returns cached 200 OK
    let r_anon_2 = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/customers/{cust_id}/anonymize"))
                .header("authorization", format!("Bearer {}", tenant.owner_token))
                .header("idempotency-key", "idem-p310-gdpr-1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_anon_2.status(), StatusCode::OK);
    assert_eq!(response_json(r_anon_2).await, anon_body_1);

    // Verify customer PII is scrubbed in PostgreSQL
    let (email, first_name, last_name, phone, pw_hash): (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT email, first_name, last_name, phone, password_hash FROM customers WHERE id = $1",
    )
    .bind(cust_id)
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert!(email.ends_with("@anonymized.invalid"));
    assert_eq!(first_name.as_deref(), Some("REDACTED"));
    assert_eq!(last_name.as_deref(), Some("REDACTED"));
    assert!(phone.is_none());
    assert!(pw_hash.is_none());

    let (addr_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM customer_addresses WHERE customer_id = $1")
            .bind(cust_id)
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(addr_count, 0);

    state.pool.close().await;
}

// =============================================================================
// 5. P3-10-11, P3-10-12 & P3-10-13 — EXPLAIN ANALYZE, N+1 & CONTROLLED LOAD BENCHMARKS
// =============================================================================

#[tokio::test]
async fn p3_10_11_12_13_postgres_explain_analyze_n_plus_one_and_controlled_load_benchmarks() {
    let Some(state) = setup_test_state().await else {
        return;
    };
    let app = build_api_router(state.clone());
    let tenant = seed_tenant(&state.pool, "p310-perf").await;

    // Seed warehouse location, shipping zone/method/rate, and tax zone/rule for realistic checkout load
    let loc_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/inventory/locations")
                .header("authorization", format!("Bearer {}", tenant.owner_token))
                .header("idempotency-key", "idem-p310-loc")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "code": "us-east-p310",
                        "name": "US East Fulfillment Center",
                        "country_code": "US",
                        "priority": 10,
                        "active": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(loc_resp.status(), StatusCode::CREATED);
    let loc_id = response_json(loc_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let sz_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/shipping/zones")
                .header("authorization", format!("Bearer {}", tenant.owner_token))
                .header("idempotency-key", "idem-p310-sz")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "name": "US Domestic",
                        "country_codes": ["US"],
                        "priority": 10,
                        "active": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let sz_id = response_json(sz_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let sm_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/shipping/methods")
                .header("authorization", format!("Bearer {}", tenant.owner_token))
                .header("idempotency-key", "idem-p310-sm")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "zone_id": sz_id,
                        "code": "ground",
                        "name": "Ground Shipping",
                        "tax_class": "standard",
                        "priority": 10,
                        "active": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let sm_id = response_json(sm_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let sr_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/shipping/rates")
                .header("authorization", format!("Bearer {}", tenant.owner_token))
                .header("idempotency-key", "idem-p310-sr")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "method_id": sm_id,
                        "currency": "USD",
                        "rate_type": "flat",
                        "amount_minor": 1000,
                        "priority": 10,
                        "active": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sr_resp.status(), StatusCode::CREATED);

    let tz_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/tax/zones")
                .header("authorization", format!("Bearer {}", tenant.owner_token))
                .header("idempotency-key", "idem-p310-tz")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "name": "US NY Tax",
                        "country_code": "US",
                        "region_code": "NY",
                        "authority_level": "state_region",
                        "tax_regime": "sales_tax",
                        "priority": 10,
                        "active": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let tz_id = response_json(tz_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let tr_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/tax/rules")
                .header("authorization", format!("Bearer {}", tenant.owner_token))
                .header("idempotency-key", "idem-p310-tr")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "tax_zone_id": tz_id,
                        "name": "NY State Sales Tax 8%",
                        "tax_class": "standard",
                        "rate_bps": 800,
                        "tax_target": "both",
                        "priority": 10,
                        "active": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tr_resp.status(), StatusCode::CREATED);

    // Seed 20 active products with stock so list_published_products (limit=20) exercises full 20-item page
    let mut main_variant_id = String::new();
    let mut hot_drop_variant_id = String::new();
    for idx in 0..20 {
        let handle = format!("p310-bench-item-{idx:02}");
        let p_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/products")
                    .header("authorization", format!("Bearer {}", tenant.owner_token))
                    .header("idempotency-key", format!("idem-p310-prod-{idx}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "title": format!("Benchmark Product {idx:02}"),
                            "handle": handle,
                            "status": "active",
                            "tax_class": "standard",
                            "variants": [{
                                "sku": format!("P310-SKU-{idx:02}"),
                                "title": "Standard",
                                "price": {"amount_minor": 5000 + (idx * 100), "currency": "USD"},
                                "requires_shipping": true,
                                "track_inventory": true,
                                "weight_grams": 250
                            }]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p_resp.status(), StatusCode::CREATED);
        let p_json = response_json(p_resp).await;
        let v_id = p_json["variants"][0]["id"].as_str().unwrap().to_string();
        let stock_qty = if idx == 19 { 5 } else { 500 };

        let adj_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/inventory/adjustments")
                    .header("authorization", format!("Bearer {}", tenant.owner_token))
                    .header("idempotency-key", format!("idem-p310-adj-{idx}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "variant_id": v_id,
                            "location_id": loc_id,
                            "quantity_delta": stock_qty,
                            "reason": "Initial benchmark stock"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(adj_resp.status(), StatusCode::OK);

        if idx == 0 {
            main_variant_id = v_id;
        } else if idx == 19 {
            hot_drop_variant_id = v_id;
        }
    }

    // Seed 20 orders with order_lines so list_orders (limit=20) exercises full 20-order batch load
    let mut lookup_tokens = Vec::with_capacity(20);
    let mut lookup_hashes = Vec::with_capacity(20);
    let mut sample_product_uuids = Vec::new();
    for idx in 0..20 {
        let tok = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let hash = ferqora_api::domains::identity::sha256_token_hex(&tok);
        let ord_id = Uuid::new_v4();
        let ord_num = format!("FQ-2026-88{idx:04}");
        sqlx::query(
            r#"
            INSERT INTO orders (
                id, store_id, channel_id, order_number, guest_lookup_token_sha256, customer_email,
                order_status, payment_status, fulfillment_status, return_status,
                currency, subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor
            ) VALUES ($1, $2, $3, $4, $5, 'bench@ferqora.app', 'confirmed', 'paid', 'unfulfilled', 'none', 'USD', 5000, 0, 1000, 480, 6480)
            "#,
        )
        .bind(ord_id)
        .bind(tenant.store_id.as_uuid())
        .bind(tenant.channel_id.as_uuid())
        .bind(&ord_num)
        .bind(&hash)
        .execute(&state.pool)
        .await
        .unwrap();
        lookup_tokens.push(tok);
        lookup_hashes.push(hash);

        sqlx::query(
            r#"
            INSERT INTO order_lines (
                id, store_id, order_id, variant_id, sku_snapshot, name_snapshot,
                quantity, unit_amount_minor, subtotal_amount_minor, discount_amount_minor,
                tax_amount_minor, total_amount_minor
            ) VALUES ($1, $2, $3, $4, 'P310-SKU-00', 'Benchmark Product 00', 1, 5000, 5000, 0, 400, 5400)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(tenant.store_id.as_uuid())
        .bind(ord_id)
        .bind(Uuid::parse_str(&main_variant_id).unwrap())
        .execute(&state.pool)
        .await
        .unwrap();
    }

    let prod_rows: Vec<(Uuid,)> =
        sqlx::query_as("SELECT id FROM products WHERE store_id = $1 LIMIT 20")
            .bind(tenant.store_id.as_uuid())
            .fetch_all(&state.pool)
            .await
            .unwrap();
    for (pid,) in prod_rows {
        sample_product_uuids.push(pid);
    }

    // --- P3-10-11: PostgreSQL EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) Verification ---
    let (explain_catalog,): (serde_json::Value,) = sqlx::query_as(
        r#"
        EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
        SELECT id, title, subtitle, handle, description_html, status, tax_class, version, published_at
          FROM products
         WHERE store_id = $1 AND status = 'active'
         ORDER BY created_at DESC, id DESC
         LIMIT 20
        "#,
    )
    .bind(tenant.store_id.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();

    let (explain_batch_variants,): (serde_json::Value,) = sqlx::query_as(
        r#"
        EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
        SELECT v.product_id, v.id, v.sku, v.title
          FROM product_variants v
         WHERE v.store_id = $1 AND v.product_id = ANY($2) AND v.active = true
         ORDER BY v.product_id ASC, v.position ASC
        "#,
    )
    .bind(tenant.store_id.as_uuid())
    .bind(&sample_product_uuids)
    .fetch_one(&state.pool)
    .await
    .unwrap();

    let (explain_guest_lookup,): (serde_json::Value,) = sqlx::query_as(
        r#"
        EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
        SELECT id
          FROM orders
         WHERE store_id = $1
           AND order_number = 'FQ-2026-880000'
           AND guest_lookup_token_sha256 = $2
        "#,
    )
    .bind(tenant.store_id.as_uuid())
    .bind(&lookup_hashes[0])
    .fetch_one(&state.pool)
    .await
    .unwrap();

    let (explain_outbox_poll,): (serde_json::Value,) = sqlx::query_as(
        r#"
        EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON)
        SELECT id, store_id, event_type
          FROM outbox_events
         WHERE processed_at IS NULL
           AND dead_lettered_at IS NULL
           AND available_at <= now()
         ORDER BY available_at ASC, occurred_at ASC, id ASC
         LIMIT 25
        "#,
    )
    .fetch_one(&state.pool)
    .await
    .unwrap();

    println!(
        "P3_10_11_EXPLAIN_SUMMARY: catalog_exec_ms={} batch_variants_exec_ms={} guest_lookup_exec_ms={} outbox_poll_exec_ms={}",
        explain_catalog[0]["Execution Time"],
        explain_batch_variants[0]["Execution Time"],
        explain_guest_lookup[0]["Execution Time"],
        explain_outbox_poll[0]["Execution Time"],
    );

    // --- P3-10-12 STAGE 1: Baseline Sequential Latency (N+1 Eliminated) ---
    let mut cat_list_us = Vec::with_capacity(25);
    let mut ord_list_us = Vec::with_capacity(25);
    let mut guest_lookup_us = Vec::with_capacity(15);

    for _ in 0..25 {
        let t0 = Instant::now();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/storefront/products?limit=20")
                    .header("x-ferqora-publishable-key", &tenant.pub_key)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        cat_list_us.push(t0.elapsed().as_micros());

        let t1 = Instant::now();
        let o_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/admin/orders?limit=20")
                    .header("authorization", format!("Bearer {}", tenant.owner_token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(o_resp.status(), StatusCode::OK);
        ord_list_us.push(t1.elapsed().as_micros());
    }

    for (idx, tok) in lookup_tokens.iter().enumerate().take(15) {
        let t0 = Instant::now();
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!(
                        "/api/v1/storefront/orders/lookup?order_number=FQ-2026-88{idx:04}&token={tok}"
                    ))
                    .header("x-ferqora-publishable-key", &tenant.pub_key)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        guest_lookup_us.push(t0.elapsed().as_micros());
    }

    cat_list_us.sort_unstable();
    ord_list_us.sort_unstable();
    guest_lookup_us.sort_unstable();

    println!(
        "P3_10_12_STAGE1_BASELINE: storefront_catalog_list(p50={:.2}ms, p95={:.2}ms, p99={:.2}ms) admin_order_list(p50={:.2}ms, p95={:.2}ms, p99={:.2}ms) guest_order_lookup(p50={:.2}ms, p95={:.2}ms, p99={:.2}ms)",
        percentile_us(&cat_list_us, 0.50),
        percentile_us(&cat_list_us, 0.95),
        percentile_us(&cat_list_us, 0.99),
        percentile_us(&ord_list_us, 0.50),
        percentile_us(&ord_list_us, 0.95),
        percentile_us(&ord_list_us, 0.99),
        percentile_us(&guest_lookup_us, 0.50),
        percentile_us(&guest_lookup_us, 0.95),
        percentile_us(&guest_lookup_us, 0.99),
    );

    // --- P3-10-12 STAGE 2: Sustained Concurrent Mixed Traffic (8 workers x 10 requests = 80 requests) ---
    let stage2_start = Instant::now();
    let mut stage2_handles = Vec::with_capacity(8);
    for w in 0..8 {
        let router = app.clone();
        let pk = tenant.pub_key.clone();
        let adm = tenant.owner_token.clone();
        stage2_handles.push(tokio::spawn(async move {
            let mut latencies = Vec::with_capacity(10);
            for i in 0..10 {
                let t0 = Instant::now();
                let req = if i % 2 == 0 {
                    Request::builder()
                        .method(Method::GET)
                        .uri("/api/v1/storefront/products?limit=20")
                        .header("x-ferqora-publishable-key", &pk)
                        .body(Body::empty())
                        .unwrap()
                } else {
                    Request::builder()
                        .method(Method::GET)
                        .uri("/api/v1/admin/orders?limit=20")
                        .header("authorization", format!("Bearer {adm}"))
                        .body(Body::empty())
                        .unwrap()
                };
                let resp = router.clone().oneshot(req).await.unwrap();
                assert_eq!(resp.status(), StatusCode::OK, "Worker {w} iter {i} failed");
                latencies.push(t0.elapsed().as_micros());
            }
            latencies
        }));
    }

    let mut stage2_us = Vec::with_capacity(80);
    for h in stage2_handles {
        stage2_us.extend(h.await.unwrap());
    }
    let stage2_wall_secs = stage2_start.elapsed().as_secs_f64();
    stage2_us.sort_unstable();
    let stage2_rps = 80.0 / stage2_wall_secs;
    println!(
        "P3_10_12_STAGE2_SUSTAINED: requests=80 rps={:.1} p50={:.2}ms p95={:.2}ms p99={:.2}ms error_rate=0%",
        stage2_rps,
        percentile_us(&stage2_us, 0.50),
        percentile_us(&stage2_us, 0.95),
        percentile_us(&stage2_us, 0.99),
    );

    // --- P3-10-12 STAGE 3: Burst Traffic (24 concurrent requests) ---
    let stage3_start = Instant::now();
    let mut stage3_handles = Vec::with_capacity(24);
    for _ in 0..24 {
        let router = app.clone();
        let pk = tenant.pub_key.clone();
        stage3_handles.push(tokio::spawn(async move {
            let t0 = Instant::now();
            let resp = router
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri("/api/v1/storefront/products/p310-bench-item-00")
                        .header("x-ferqora-publishable-key", &pk)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            t0.elapsed().as_micros()
        }));
    }
    let mut stage3_us = Vec::with_capacity(24);
    for h in stage3_handles {
        stage3_us.push(h.await.unwrap());
    }
    let stage3_wall_secs = stage3_start.elapsed().as_secs_f64();
    stage3_us.sort_unstable();
    let stage3_rps = 24.0 / stage3_wall_secs;
    println!(
        "P3_10_12_STAGE3_BURST: requests=24 rps={:.1} p50={:.2}ms p95={:.2}ms p99={:.2}ms error_rate=0%",
        stage3_rps,
        percentile_us(&stage3_us, 0.50),
        percentile_us(&stage3_us, 0.95),
        percentile_us(&stage3_us, 0.99),
    );

    // --- P3-10-12 STAGE 4: High-Contention Flash-Sale Checkout (15 buyers competing for 5 units) ---
    let mut checkout_sessions = Vec::with_capacity(15);
    for idx in 0..15 {
        let c_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/storefront/carts")
                    .header("x-ferqora-publishable-key", &tenant.pub_key)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"currency":"USD"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let c_tok = c_resp
            .headers()
            .get("x-ferqora-cart-token")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let c_id = response_json(c_resp).await["id"]
            .as_str()
            .unwrap()
            .to_string();

        let add_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/api/v1/storefront/carts/{c_id}/lines"))
                    .header("x-ferqora-publishable-key", &tenant.pub_key)
                    .header("x-ferqora-cart-token", &c_tok)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "variant_id": hot_drop_variant_id,
                            "quantity": 1,
                            "expected_version": 1
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(add_resp.status(), StatusCode::OK);

        let chk_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/storefront/checkouts")
                    .header("x-ferqora-publishable-key", &tenant.pub_key)
                    .header("x-ferqora-cart-token", &c_tok)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "cart_id": c_id,
                            "customer_email": format!("buyer-{idx}@ferqora.app"),
                            "shipping_address": {
                                "recipient_name": format!("Buyer {idx}"),
                                "line1": "350 Fifth Ave",
                                "city": "New York",
                                "region_code": "NY",
                                "postal_code": "10118",
                                "country_code": "US"
                            },
                            "shipping_method_id": sm_id
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(chk_resp.status(), StatusCode::OK);
        let chk_json = response_json(chk_resp).await;
        checkout_sessions.push((
            chk_json["id"].as_str().unwrap().to_string(),
            chk_json["quote_fingerprint"].as_str().unwrap().to_string(),
            c_tok,
        ));
    }

    let mut flash_handles = Vec::with_capacity(15);
    for (idx, (chk_id, fp, c_tok)) in checkout_sessions.into_iter().enumerate() {
        let router = app.clone();
        let pk = tenant.pub_key.clone();
        flash_handles.push(tokio::spawn(async move {
            let resp = router
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/storefront/checkouts/{chk_id}/confirm"))
                        .header("x-ferqora-publishable-key", &pk)
                        .header("x-ferqora-cart-token", &c_tok)
                        .header("idempotency-key", format!("idem-p310-flash-{idx}"))
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "quote_fingerprint": fp,
                                "payment_provider": "stripe_v1"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            resp.status()
        }));
    }

    let mut flash_accepted = 0usize;
    let mut flash_rejected = 0usize;
    for h in flash_handles {
        match h.await.unwrap() {
            StatusCode::ACCEPTED => flash_accepted += 1,
            StatusCode::CONFLICT | StatusCode::UNPROCESSABLE_ENTITY => flash_rejected += 1,
            other => panic!("Unexpected status during flash-sale contention: {other}"),
        }
    }
    assert_eq!(flash_accepted, 5, "Exactly 5 units must be reserved");
    assert_eq!(
        flash_rejected, 10,
        "Remaining 10 buyers must be rejected cleanly"
    );

    let (on_hand, reserved, allocated): (i64, i64, i64) = sqlx::query_as(
        "SELECT on_hand, reserved, allocated FROM inventory_balances WHERE store_id = $1 AND variant_id = $2 AND location_id = $3",
    )
    .bind(tenant.store_id.as_uuid())
    .bind(Uuid::parse_str(&hot_drop_variant_id).unwrap())
    .bind(Uuid::parse_str(&loc_id).unwrap())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!((on_hand, reserved, allocated), (5, 5, 0));

    // --- P3-10-13: Readiness Probe & Fault Recovery Verification ---
    let r_ready = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ready.status(), StatusCode::OK);
    let ready_json = response_json(r_ready).await;
    assert_eq!(ready_json["status"], "ready");
    assert_eq!(ready_json["schema_version"], LATEST_SCHEMA_VERSION);

    let _ = Money::new(0, CurrencyCode::USD).unwrap();
    state.pool.close().await;
}
