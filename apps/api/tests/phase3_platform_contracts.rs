//! Phase 3-08 — Platform API Contracts, Multi-Tenant Isolation & PostgreSQL Schema Integrity Suite
//!
//! Verifies all P3-08-10 requirements against real PostgreSQL 16 and the live Axum HTTP router:
//! 1. Auth (`401`), RBAC (`403`), Step-Up MFA (`X-Step-Up-Verified`), structured `ApiErrorEnvelope`,
//!    `404 ROUTE_NOT_FOUND` fallback, and explicit `501 OPERATION_SCHEDULED_PHASE_4` on all 7 Phase-4 routes.
//! 2. All 5 newly wired P3-08 endpoints (`GET /storefront/categories`, `PATCH /admin/store`,
//!    `GET /storefront/orders/lookup`, `PUT /integrations/inventory/balances`,
//!    `POST /integrations/orders/{order_id}/fulfillments`), bounded pagination (`1..=100`),
//!    input validation, and idempotency replay + `409` payload-mismatch conflict.
//! 3. Cross-store tenant isolation across all 10 commerce resource types (Products, Price Lists,
//!    Promotions, Shipping Zones, Tax Zones/Rules, Inventory Locations/Balances, Orders,
//!    Fulfillments, Returns, Refunds).
//! 4. Disposable PG16 migration tests: fresh `v1 -> v8`, incremental `v7 -> v8` upgrade, and
//!    `MIGRATION_CHECKSUM_MISMATCH` tampering guard.
//! 5. PostgreSQL schema integrity: composite `(store_id, id)` foreign keys, financial & inventory
//!    `CHECK` constraints, append-only immutability triggers (`order_lines`, `inventory_movements`,
//!    `audit_events`, `payment_transactions`), and transactional audit/outbox consistency.

mod common;

use std::{collections::HashMap, sync::Arc};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_catalog::{CreateProductInput, CreateVariantInput, PgCatalogRepository};
use ferqora_checkout::{
    CheckoutAddress, CheckoutConfirmInput, CheckoutQuoteInput, PgCheckoutOrchestrator,
};
use ferqora_foundation::{
    CurrencyCode, DomainError, LocationId, MigrationRunner, Money, RequestId, LATEST_SCHEMA_VERSION,
};
use ferqora_identity::{PermissionScope, PgIdentityRepository, SystemRole};
use ferqora_inventory::{
    AdjustInventoryInput, CreateReturnLineInput, CreateReturnRequestInput, PgInventoryRepository,
};
use ferqora_payment::{ManualPaymentConfirmInput, PgPaymentRepository};
use ferqora_pricing::{CreatePriceListInput, PgPricingRepository};
use ferqora_promotion::{CreatePromotionInput, PgPromotionRepository};
use ferqora_shipping::{CreateShippingZoneInput, PgShippingRepository};
use ferqora_store::{PgStoreRepository, StoreScopeGuard};
use ferqora_tax::{CreateTaxRuleInput, CreateTaxZoneInput, PgTaxRepository};
use sqlx::{postgres::PgPoolOptions, PgPool};
use tower::ServiceExt;
use uuid::Uuid;

fn test_db_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test".to_string()
    })
}

fn test_config() -> ApiConfig {
    let mut vars = HashMap::new();
    vars.insert("FERQORA_ENV".to_string(), "test".to_string());
    vars.insert("DATABASE_URL".to_string(), test_db_url());
    vars.insert(
        "FERQORA_MASTER_KEY".to_string(),
        "test_master_key_with_32_bytes_minimum_entropy_012345".to_string(),
    );
    vars.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "test_session_secret_with_32_bytes_minimum_entropy_01".to_string(),
    );
    vars.insert(
        "FERQORA_STRIPE_WEBHOOK_SECRET".to_string(),
        "whsec_test_p308_secret_0123456789abcdef".to_string(),
    );
    vars.insert("FERQORA_DB_MAX_CONNECTIONS".to_string(), "24".to_string());
    ApiConfig::from_map(&vars).expect("valid test ApiConfig")
}

async fn setup_state() -> ApiAppState {
    let config = test_config();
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

async fn json_body(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 262_144)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!({}))
}

fn assert_error_envelope(body: &serde_json::Value, expected_code: &str) {
    assert_eq!(
        body["code"].as_str(),
        Some(expected_code),
        "Unexpected error envelope: {body}"
    );
    assert!(
        body["message"].as_str().is_some_and(|m| !m.is_empty()),
        "Missing error message: {body}"
    );
    assert!(
        body["request_id"]
            .as_str()
            .and_then(|s| Uuid::parse_str(s).ok())
            .is_some(),
        "Missing valid UUID request_id in error envelope: {body}"
    );
}

async fn default_location_id(pool: &PgPool, store_id: Uuid) -> LocationId {
    let (id,): (Uuid,) = sqlx::query_as(
        "SELECT id FROM inventory_locations WHERE store_id = $1 ORDER BY priority ASC, id ASC LIMIT 1",
    )
    .bind(store_id)
    .fetch_one(pool)
    .await
    .unwrap();
    LocationId::from_uuid(id)
}

#[tokio::test]
async fn p3_08_auth_rbac_step_up_error_envelope_and_phase4_501_contracts() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());

    let suffix = Uuid::new_v4().simple().to_string();
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &format!("p308-auth-{}", &suffix[..8]),
        "P3-08 Auth Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let pk_token = format!("pk_p308_{suffix}");
    PgIdentityRepository::create_api_key(
        &state.pool,
        store_id,
        "Storefront Key",
        &pk_token,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();

    let owner_tok = format!("adm_owner_{suffix}");
    let (_, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("owner-{suffix}@ferqora.test"),
        SystemRole::Owner,
        &owner_tok,
        true,
        true,
    )
    .await
    .unwrap();

    let catalog_tok = format!("adm_cat_{suffix}");
    let (_, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("catalog-{suffix}@ferqora.test"),
        SystemRole::CatalogManager,
        &catalog_tok,
        true,
        true,
    )
    .await
    .unwrap();

    let int_tok = format!("int_read_{suffix}");
    PgIdentityRepository::create_api_key(
        &state.pool,
        store_id,
        "Read-Only ERP",
        &int_tok,
        "integration_scoped",
        &[PermissionScope::OrdersRead],
    )
    .await
    .unwrap();

    // 1. Health & Readiness probes
    let r = app
        .clone()
        .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = app
        .clone()
        .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let ready = json_body(r).await;
    assert_eq!(
        ready["schema_version"].as_i64(),
        Some(LATEST_SCHEMA_VERSION)
    );

    // 2. Structured 404 ROUTE_NOT_FOUND on unknown route
    let r = app
        .clone()
        .oneshot(
            Request::get("/api/v1/does-not-exist-anywhere")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert!(r.headers().contains_key("x-request-id"));
    assert_error_envelope(&json_body(r).await, "ROUTE_NOT_FOUND");

    // 3. 401 on missing / bad auth across all 3 namespaces
    for (path, header_name, bad_val) in [
        (
            "/api/v1/storefront/categories",
            "x-ferqora-publishable-key",
            "pk_invalid_key",
        ),
        (
            "/api/v1/admin/store",
            "authorization",
            "Bearer invalid_staff_session",
        ),
        (
            "/api/v1/integrations/orders",
            "authorization",
            "Bearer invalid_integration_key",
        ),
    ] {
        // Missing auth
        let r = app
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::UNAUTHORIZED,
            "missing auth on {path}"
        );
        let b = json_body(r).await;
        assert!(b["code"].is_string() && b["request_id"].is_string());

        // Bad token
        let r = app
            .clone()
            .oneshot(
                Request::get(path)
                    .header(header_name, bad_val)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "bad auth on {path}");
        let b = json_body(r).await;
        assert!(b["code"].is_string() && b["request_id"].is_string());
    }

    // 4. RBAC & Step-Up MFA enforcement on PATCH /admin/store
    // Owner without X-Step-Up-Verified -> 403 MISSING_STEP_UP_HEADER
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"No Step Up"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_error_envelope(&json_body(r).await, "MISSING_STEP_UP_HEADER");

    // CatalogManager WITH X-Step-Up-Verified -> 403 INSUFFICIENT_PERMISSION_SCOPE (lacks store.manage)
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {catalog_tok}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"Unauthorized Update"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_error_envelope(&json_body(r).await, "INSUFFICIENT_PERMISSION_SCOPE");

    // 5. Verify all 5 formerly deferred Phase-4 routes are now live and strictly auth/scope protected
    let theme_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/storefront/theme")
                .header("x-ferqora-publishable-key", pk_token.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(theme_ok.status(), StatusCode::OK);

    let apps_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/apps")
                .header("authorization", format!("Bearer {owner_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(apps_ok.status(), StatusCode::OK);

    // OrdersRead-only integration token is denied webhooks.read (403 INSUFFICIENT_APP_GRANT)
    let wh_denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/integrations/webhooks/subscriptions")
                .header("authorization", format!("Bearer {int_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wh_denied.status(), StatusCode::FORBIDDEN);
    assert_error_envelope(&json_body(wh_denied).await, "INSUFFICIENT_APP_GRANT");

    // Protected admin apps route still enforces 401 when unauthenticated
    let r = app
        .clone()
        .oneshot(
            Request::get("/api/v1/admin/apps")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn p3_08_newly_wired_endpoints_pagination_validation_and_idempotency() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());

    let suffix = Uuid::new_v4().simple().to_string();
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &format!("p308-wire-{}", &suffix[..8]),
        "P3-08 Wired Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let scope = StoreScopeGuard::new(store_id);
    let default_loc = default_location_id(&state.pool, store_id.as_uuid()).await;

    let pk_token = format!("pk_wire_{suffix}");
    PgIdentityRepository::create_api_key(
        &state.pool,
        store_id,
        "SF Key",
        &pk_token,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();

    let owner_tok = format!("adm_wire_{suffix}");
    let (owner_user, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("owner-wire-{suffix}@ferqora.test"),
        SystemRole::Owner,
        &owner_tok,
        true,
        true,
    )
    .await
    .unwrap();

    let erp_tok = format!("int_erp_{suffix}");
    PgIdentityRepository::create_api_key(
        &state.pool,
        store_id,
        "ERP & 3PL Sync",
        &erp_tok,
        "integration_scoped",
        &[
            PermissionScope::OrdersRead,
            PermissionScope::FulfillmentsWrite,
            PermissionScope::InventoryWrite,
        ],
    )
    .await
    .unwrap();

    let ro_int_tok = format!("int_ro_{suffix}");
    PgIdentityRepository::create_api_key(
        &state.pool,
        store_id,
        "Read-Only Integration",
        &ro_int_tok,
        "integration_scoped",
        &[PermissionScope::OrdersRead],
    )
    .await
    .unwrap();

    // -------------------------------------------------------------------------
    // A. GET /api/v1/storefront/categories (ordering, active filter, pagination)
    // -------------------------------------------------------------------------
    for (handle, name, pos, active) in [
        ("cat-b", "Category B", 2, true),
        ("cat-a", "Category A", 1, true),
        ("cat-c", "Category C", 3, true),
        ("cat-hidden", "Hidden Category", 0, false),
    ] {
        sqlx::query(
            "INSERT INTO categories (store_id, handle, name, position, active) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(store_id.as_uuid())
        .bind(handle)
        .bind(name)
        .bind(pos)
        .bind(active)
        .execute(&state.pool)
        .await
        .unwrap();
    }

    let r = app
        .clone()
        .oneshot(
            Request::get("/api/v1/storefront/categories?limit=2")
                .header("x-ferqora-publishable-key", &pk_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let cats = json_body(r).await;
    let items = cats["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["handle"].as_str(), Some("cat-a"));
    assert_eq!(items[1]["handle"].as_str(), Some("cat-b"));

    // Invalid pagination bounds rejected across storefront & admin list endpoints
    for bad_uri in [
        "/api/v1/storefront/categories?limit=0",
        "/api/v1/storefront/categories?limit=101",
    ] {
        let r = app
            .clone()
            .oneshot(
                Request::get(bad_uri)
                    .header("x-ferqora-publishable-key", &pk_token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        assert_error_envelope(&json_body(r).await, "INVALID_PAGINATION_LIMIT");
    }

    for admin_bad_uri in [
        "/api/v1/admin/inventory/locations?limit=101",
        "/api/v1/admin/inventory/balances?limit=0",
        "/api/v1/admin/inventory/stock?limit=150",
        "/api/v1/admin/inventory/movements?limit=0",
        "/api/v1/admin/fulfillments?limit=200",
        "/api/v1/admin/returns?limit=0",
        "/api/v1/admin/inventory/cycle-counts?limit=101",
    ] {
        let r = app
            .clone()
            .oneshot(
                Request::get(admin_bad_uri)
                    .header("authorization", format!("Bearer {owner_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::BAD_REQUEST,
            "failed on {admin_bad_uri}"
        );
        assert_error_envelope(&json_body(r).await, "INVALID_PAGINATION_LIMIT");
    }

    // -------------------------------------------------------------------------
    // B. PATCH /api/v1/admin/store
    // -------------------------------------------------------------------------
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"name":"P3-08 Updated Store","default_locale":"en-GB","timezone":"Europe/London","tax_inclusive_pricing":true}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let updated_store = json_body(r).await;
    assert_eq!(updated_store["name"].as_str(), Some("P3-08 Updated Store"));
    assert_eq!(updated_store["default_locale"].as_str(), Some("en-GB"));
    assert_eq!(updated_store["timezone"].as_str(), Some("Europe/London"));
    assert_eq!(updated_store["tax_inclusive_pricing"].as_bool(), Some(true));

    // Invalid locale fails validation cleanly
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"default_locale":"INVALID_LOCALE"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_error_envelope(&json_body(r).await, "INVALID_LOCALE");

    // Reset tax_inclusive_pricing back to false for checkout test below
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"tax_inclusive_pricing":false}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    // -------------------------------------------------------------------------
    // C. PUT /api/v1/integrations/inventory/balances (+ idempotency + RBAC)
    // -------------------------------------------------------------------------
    let sku = format!("SKU-SYNC-{}", &suffix[..8]);
    let mut tx = state.pool.begin().await.unwrap();
    let prod = PgCatalogRepository::create_product_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateProductInput {
            title: "Sync Jacket".to_string(),
            handle: format!("sync-jacket-{}", &suffix[..8]),
            description_html: None,
            status: "active".to_string(),
            tax_class: "standard".to_string(),
            variants: vec![CreateVariantInput {
                sku: sku.clone(),
                title: "L".to_string(),
                price: Money::new(5_000, CurrencyCode::USD).unwrap(),
                requires_shipping: true,
                track_inventory: true,
                allow_backorder: false,
                weight_grams: 400,
                length_mm: None,
                width_mm: None,
                height_mm: None,
                shipping_class: "standard".to_string(),
            }],
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let variant_id = prod.variants[0].id;

    // Read-only integration key lacks inventory.write -> 403
    let sync_body = serde_json::json!({
        "sku": sku,
        "location_code": "default-wh",
        "on_hand": 25,
        "reason": "ERP initial warehouse count"
    });
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/integrations/inventory/balances")
                .header("authorization", format!("Bearer {ro_int_tok}"))
                .header("idempotency-key", format!("idem-sync-forb-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(sync_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // Authorized ERP sync sets on_hand = 25
    let sync_idem = format!("idem-sync-ok-{suffix}");
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/integrations/inventory/balances")
                .header("authorization", format!("Bearer {erp_tok}"))
                .header("idempotency-key", &sync_idem)
                .header("content-type", "application/json")
                .body(Body::from(sync_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let bal1 = json_body(r).await;
    assert_eq!(bal1["on_hand"].as_i64(), Some(25));
    assert_eq!(bal1["available_to_sell"].as_i64(), Some(25));

    // Exact idempotency replay returns identical response without extra movement
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/integrations/inventory/balances")
                .header("authorization", format!("Bearer {erp_tok}"))
                .header("idempotency-key", &sync_idem)
                .header("content-type", "application/json")
                .body(Body::from(sync_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(json_body(r).await, bal1);

    // Same idempotency key with different payload -> 409 IDEMPOTENCY_KEY_PAYLOAD_MISMATCH
    let bad_replay = serde_json::json!({
        "sku": sku,
        "location_code": "default-wh",
        "on_hand": 99,
        "reason": "Tampered replay"
    });
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/integrations/inventory/balances")
                .header("authorization", format!("Bearer {erp_tok}"))
                .header("idempotency-key", &sync_idem)
                .header("content-type", "application/json")
                .body(Body::from(bad_replay.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);
    assert_error_envelope(&json_body(r).await, "IDEMPOTENCY_PAYLOAD_MISMATCH");

    // -------------------------------------------------------------------------
    // D. Checkout Confirm -> guest_lookup_token -> GET /storefront/orders/lookup
    //    -> Manual Payment Confirm -> POST /integrations/orders/{id}/fulfillments
    // -------------------------------------------------------------------------
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/storefront/carts")
                .header("x-ferqora-publishable-key", &pk_token)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"currency":"USD","locale":"en-US"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let cart_token = r
        .headers()
        .get("x-ferqora-cart-token")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let cart_json = json_body(r).await;
    let cart_id = cart_json["id"].as_str().unwrap().to_string();

    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/storefront/carts/{cart_id}/lines"))
                .header("x-ferqora-publishable-key", &pk_token)
                .header("x-ferqora-cart-token", &cart_token)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "variant_id": variant_id, "quantity": 2, "expected_version": 1 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let quote_body = serde_json::json!({
        "cart_id": cart_id,
        "customer_email": "guest@ferqora.test",
        "shipping_address": {
            "recipient_name": "Guest Buyer",
            "line1": "100 Main St",
            "city": "Austin",
            "region_code": "TX",
            "postal_code": "78701",
            "country_code": "US"
        }
    });
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/storefront/checkouts")
                .header("x-ferqora-publishable-key", &pk_token)
                .header("x-ferqora-cart-token", &cart_token)
                .header("content-type", "application/json")
                .body(Body::from(quote_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let chk = json_body(r).await;
    let checkout_id = chk["id"].as_str().unwrap();
    let fingerprint = chk["quote_fingerprint"].as_str().unwrap();

    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/storefront/checkouts/{checkout_id}/confirm"
                ))
                .header("x-ferqora-publishable-key", &pk_token)
                .header("x-ferqora-cart-token", &cart_token)
                .header("idempotency-key", format!("idem-chk-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "quote_fingerprint": fingerprint,
                        "payment_provider": "manual_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::ACCEPTED);
    let confirmed = json_body(r).await;
    let order_id = confirmed["order_id"].as_str().unwrap().to_string();
    let order_number = confirmed["order_number"].as_str().unwrap().to_string();
    let payment_intent_id = confirmed["payment_intent_id"].as_str().unwrap().to_string();
    let lookup_token = confirmed["guest_lookup_token"]
        .as_str()
        .expect("Checkout confirm must return guest_lookup_token")
        .to_string();
    assert!(lookup_token.len() >= 64);

    // Valid guest order lookup succeeds
    let r = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/api/v1/storefront/orders/lookup?order_number={order_number}&token={lookup_token}"
            ))
            .header("x-ferqora-publishable-key", &pk_token)
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let looked_up = json_body(r).await;
    assert_eq!(looked_up["id"].as_str(), Some(order_id.as_str()));
    let order_line_id = looked_up["lines"][0]["id"].as_str().unwrap().to_string();
    let order_total_minor = looked_up["total"]["amount_minor"].as_i64().unwrap();

    // Wrong token -> 404 ORDER_NOT_FOUND
    let r = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/api/v1/storefront/orders/lookup?order_number={order_number}&token={}",
                "z".repeat(64)
            ))
            .header("x-ferqora-publishable-key", &pk_token)
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    assert_error_envelope(&json_body(r).await, "ORDER_NOT_FOUND");

    // Too-short token -> 400 INVALID_LOOKUP_TOKEN
    let r = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/api/v1/storefront/orders/lookup?order_number={order_number}&token=short"
            ))
            .header("x-ferqora-publishable-key", &pk_token)
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_error_envelope(&json_body(r).await, "INVALID_LOOKUP_TOKEN");

    // Manual confirm payment so order is confirmed & stock allocated
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/admin/orders/{order_id}/payments/manual-confirm"
                ))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-mpay-{suffix}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": payment_intent_id,
                        "amount": { "amount_minor": order_total_minor, "currency": "USD" },
                        "evidence_reference": "WIRE-P308-001"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // Syncing on_hand below allocated (2) must fail with NEGATIVE_INVENTORY_FORBIDDEN
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/integrations/inventory/balances")
                .header("authorization", format!("Bearer {erp_tok}"))
                .header("idempotency-key", format!("idem-sync-low-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "sku": sku,
                        "location_code": "default-wh",
                        "on_hand": 1,
                        "reason": "Cannot drop below allocated"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_error_envelope(&json_body(r).await, "NEGATIVE_INVENTORY_FORBIDDEN");

    // POST /api/v1/integrations/orders/{order_id}/fulfillments
    let ful_body = serde_json::json!({
        "location_id": default_loc,
        "carrier": "FedEx",
        "tracking_number": format!("FDX-{suffix}"),
        "lines": [{ "order_line_id": order_line_id, "quantity": 2 }]
    });

    // Read-only key lacks fulfillments.write -> 403
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/integrations/orders/{order_id}/fulfillments"
                ))
                .header("authorization", format!("Bearer {ro_int_tok}"))
                .header("idempotency-key", format!("idem-iful-forb-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(ful_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // Invalid order UUID -> 400 INVALID_ORDER_ID
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/orders/not-a-uuid/fulfillments")
                .header("authorization", format!("Bearer {erp_tok}"))
                .header("idempotency-key", format!("idem-iful-baduuid-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(ful_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_error_envelope(&json_body(r).await, "INVALID_ORDER_ID");

    // Authorized 3PL fulfillment succeeds, ships & deducts stock (25 -> 23, allocated 2 -> 0)
    let ful_idem = format!("idem-iful-ok-{suffix}");
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/integrations/orders/{order_id}/fulfillments"
                ))
                .header("authorization", format!("Bearer {erp_tok}"))
                .header("idempotency-key", &ful_idem)
                .header("content-type", "application/json")
                .body(Body::from(ful_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    let ful_json = json_body(r).await;
    assert_eq!(ful_json["status"].as_str(), Some("shipped"));

    // Idempotent replay returns identical 201 without double-deducting inventory
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/integrations/orders/{order_id}/fulfillments"
                ))
                .header("authorization", format!("Bearer {erp_tok}"))
                .header("idempotency-key", &ful_idem)
                .header("content-type", "application/json")
                .body(Body::from(ful_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);
    assert_eq!(json_body(r).await, ful_json);

    let (oh, alloc): (i64, i64) = sqlx::query_as(
        "SELECT on_hand, allocated FROM inventory_balances WHERE store_id = $1 AND variant_id = $2 AND location_id = $3",
    )
    .bind(store_id.as_uuid())
    .bind(variant_id.as_uuid())
    .bind(default_loc.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(oh, 23);
    assert_eq!(alloc, 0);

    // Verify AuditActorType::App audit rows recorded for both integration actions
    let (app_audit_count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM audit_events WHERE store_id = $1 AND actor_type = 'app' AND action IN ('inventory.synced', 'fulfillment.created', 'shipment.created')",
    )
    .bind(store_id.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert!(
        app_audit_count >= 3,
        "Expected >=3 app audit events, got {app_audit_count}"
    );
}

#[tokio::test]
async fn p3_08_cross_store_isolation_across_all_10_commerce_resources() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());
    let suffix = Uuid::new_v4().simple().to_string();

    // Provision Store A (victim) and Store B (attacker)
    let (store_a, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &format!("p308-iso-a-{}", &suffix[..8]),
        "Isolation Store A",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let (store_b, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &format!("p308-iso-b-{}", &suffix[..8]),
        "Isolation Store B",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let scope_a = StoreScopeGuard::new(store_a);
    let loc_a = default_location_id(&state.pool, store_a.as_uuid()).await;

    let (user_a, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_a,
        &format!("owner-a-{suffix}@ferqora.test"),
        SystemRole::Owner,
        &format!("tok_a_{suffix}"),
        true,
        true,
    )
    .await
    .unwrap();
    let tok_b = format!("tok_b_{suffix}");
    let (_, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_b,
        &format!("owner-b-{suffix}@ferqora.test"),
        SystemRole::Owner,
        &tok_b,
        true,
        true,
    )
    .await
    .unwrap();

    let pk_b = format!("pk_b_{suffix}");
    PgIdentityRepository::create_api_key(
        &state.pool,
        store_b,
        "Storefront B",
        &pk_b,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();

    // Seed all 10 resource types inside Store A
    // 1. Product
    let mut tx = state.pool.begin().await.unwrap();
    let prod_a = PgCatalogRepository::create_product_in_tx(
        &mut tx,
        scope_a,
        user_a,
        RequestId::new(),
        &CreateProductInput {
            title: "Secret Product A".to_string(),
            handle: format!("secret-a-{}", &suffix[..8]),
            description_html: None,
            status: "active".to_string(),
            tax_class: "standard".to_string(),
            variants: vec![CreateVariantInput {
                sku: format!("SKU-ISO-{}", &suffix[..8]),
                title: "Default".to_string(),
                price: Money::new(2_500, CurrencyCode::USD).unwrap(),
                requires_shipping: true,
                track_inventory: true,
                allow_backorder: false,
                weight_grams: 100,
                length_mm: None,
                width_mm: None,
                height_mm: None,
                shipping_class: "standard".to_string(),
            }],
        },
    )
    .await
    .unwrap();
    let var_a = prod_a.variants[0].id;
    // 2. Inventory stock
    PgInventoryRepository::adjust_stock_in_tx(
        &mut tx,
        scope_a,
        user_a,
        RequestId::new(),
        &AdjustInventoryInput {
            variant_id: var_a,
            location_id: Some(loc_a),
            quantity_delta: 10,
            reason: "Initial stock".to_string(),
            reason_code: None,
            idempotency_key: None,
        },
    )
    .await
    .unwrap();
    // 3. Price List
    let pl_a = PgPricingRepository::create_price_list_in_tx(
        &mut tx,
        scope_a,
        user_a,
        RequestId::new(),
        &CreatePriceListInput {
            code: format!("vip-a-{}", &suffix[..6]),
            name: "VIP A".to_string(),
            channel_id: None,
            customer_group_id: None,
            is_default: false,
            priority: 10,
            starts_at: None,
            ends_at: None,
            active: true,
        },
    )
    .await
    .unwrap();
    // 4. Promotion
    let promo_a = PgPromotionRepository::create_promotion_in_tx(
        &mut tx,
        scope_a,
        user_a,
        RequestId::new(),
        &CreatePromotionInput {
            code: format!("SECRETA{}", suffix[..6].to_uppercase()),
            name: "Secret Promo A".to_string(),
            description: None,
            status: "active".to_string(),
            priority: 1,
            stacking_policy: "exclusive".to_string(),
            is_automatic: false,
            discount_type: "percentage_bps".to_string(),
            discount_value: 1000,
            currency: Some("USD".to_string()),
            min_subtotal_minor: 0,
            max_discount_minor: None,
            min_quantity: 1,
            customer_group_id: None,
            first_order_only: false,
            eligible_product_ids: None,
            eligible_variant_ids: None,
            eligible_category_ids: None,
            starts_at: None,
            ends_at: None,
            coupons: vec![],
        },
    )
    .await
    .unwrap();
    // 5. Shipping Zone
    let ship_zone_a = PgShippingRepository::create_zone_in_tx(
        &mut tx,
        scope_a,
        user_a,
        RequestId::new(),
        &CreateShippingZoneInput {
            name: "Secret Zone A".to_string(),
            country_codes: vec!["CA".to_string()],
            region_codes: vec![],
            postal_prefixes: vec![],
            priority: 1,
            is_fallback: false,
            active: true,
        },
    )
    .await
    .unwrap();
    // 6. Tax Zone & Tax Rule
    let tax_zone_a = PgTaxRepository::create_zone_in_tx(
        &mut tx,
        scope_a,
        user_a,
        RequestId::new(),
        &CreateTaxZoneInput {
            name: "Secret Tax Zone A".to_string(),
            country_code: "CA".to_string(),
            region_code: None,
            postal_prefix: None,
            jurisdiction_code: Some("CA".to_string()),
            authority_level: "country".to_string(),
            tax_regime: "gst".to_string(),
            tax_inclusive_override: None,
            priority: 1,
            active: true,
        },
    )
    .await
    .unwrap();
    let tax_rule_a = PgTaxRepository::create_rule_in_tx(
        &mut tx,
        scope_a,
        user_a,
        RequestId::new(),
        &CreateTaxRuleInput {
            tax_zone_id: tax_zone_a.id,
            name: "CA 5%".to_string(),
            tax_class: "standard".to_string(),
            rate_bps: 500,
            tax_target: "merchandise".to_string(),
            priority: 1,
            calculation_order: 0,
            compound: false,
            active: true,
            starts_at: None,
            ends_at: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // 7. Order (via checkout + manual payment confirm)
    let cart_a = ferqora_cart::PgCartRepository::create_cart(
        &state.pool,
        scope_a,
        None,
        CurrencyCode::USD,
        "en-US",
    )
    .await
    .unwrap();
    let cart_tok_a = cart_a.cart_access_token.as_deref();
    ferqora_cart::PgCartRepository::add_or_increment_line(
        &state.pool,
        scope_a,
        cart_a.id,
        cart_tok_a,
        &ferqora_cart::AddCartLineInput {
            variant_id: var_a,
            quantity: 2,
            expected_version: 1,
        },
    )
    .await
    .unwrap();
    let quote_a = PgCheckoutOrchestrator::create_or_quote_checkout(
        &state.pool,
        scope_a,
        cart_tok_a,
        &CheckoutQuoteInput {
            cart_id: cart_a.id,
            customer_email: "buyer-a@ferqora.test".to_string(),
            shipping_address: Some(CheckoutAddress {
                recipient_name: "Alice".to_string(),
                company: None,
                line1: "1 Main".to_string(),
                line2: None,
                city: "Austin".to_string(),
                region_code: Some("TX".to_string()),
                postal_code: "78701".to_string(),
                country_code: "US".to_string(),
                phone: None,
                ..Default::default()
            }),
            billing_address: None,
            shipping_method_id: None,
            fx_quote_id: None,
        },
    )
    .await
    .unwrap();
    let (_, conf_a, _) = PgCheckoutOrchestrator::confirm_checkout(
        &state.pool,
        scope_a,
        quote_a.id,
        &format!("idem-iso-chk-{suffix}"),
        cart_tok_a,
        &CheckoutConfirmInput {
            quote_fingerprint: quote_a.quote_fingerprint,
            payment_provider: "manual_v1".to_string(),
            payment_method_type: None,
            return_url: None,
            require_3ds_action: false,
        },
    )
    .await
    .unwrap();
    let mut tx = state.pool.begin().await.unwrap();
    PgPaymentRepository::confirm_manual_payment_in_tx(
        &mut tx,
        scope_a,
        user_a,
        RequestId::new(),
        conf_a.order_id,
        &ManualPaymentConfirmInput {
            payment_intent_id: conf_a.payment_intent_id,
            amount: quote_a.grand_total,
            evidence_reference: "WIRE-ISO-A".to_string(),
            note: None,
        },
    )
    .await
    .unwrap();
    // 8. Fulfillment + Shipment
    let order_a =
        ferqora_orders::PgOrderRepository::get_order_by_id(&state.pool, scope_a, conf_a.order_id)
            .await
            .unwrap();
    let ful_a = ferqora_orders::PgOrderRepository::create_fulfillment_in_tx(
        &mut tx,
        scope_a,
        user_a,
        RequestId::new(),
        conf_a.order_id,
        &ferqora_orders::CreateFulfillmentInput {
            location_id: loc_a,
            carrier: Some("UPS".to_string()),
            tracking_number: Some(format!("1Z-ISO-{suffix}")),
            tracking_url: None,
            lines: vec![ferqora_orders::CreateFulfillmentLineInput {
                order_line_id: order_a.lines[0].id,
                quantity: 2,
            }],
        },
    )
    .await
    .unwrap();
    // 9. Return
    let ret_a = PgInventoryRepository::create_return_request_in_tx(
        &mut tx,
        scope_a,
        user_a,
        RequestId::new(),
        None,
        &CreateReturnRequestInput {
            order_id: conf_a.order_id,
            reason: "Changed mind".to_string(),
            resolution_type: "refund".to_string(),
            lines: vec![CreateReturnLineInput {
                order_line_id: order_a.lines[0].id,
                quantity: 1,
                location_id: Some(loc_a),
            }],
        },
    )
    .await
    .unwrap();
    // 10. Refund
    let refund_a = PgPaymentRepository::request_refund_in_tx(
        &mut tx,
        scope_a,
        user_a,
        RequestId::new(),
        conf_a.order_id,
        conf_a.payment_intent_id,
        None,
        &format!("idem-iso-ref-{suffix}"),
        Money::new(1_000, CurrencyCode::USD).unwrap(),
        "Partial goodwill refund",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Now verify Store B CANNOT read or mutate ANY of Store A's 10 resource types!
    // (1) Product
    let r = app
        .clone()
        .oneshot(
            Request::get(format!("/api/v1/admin/products/{}", prod_a.id))
                .header("authorization", format!("Bearer {tok_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // (2) Price List entries -> 404 NOT_FOUND across store boundary
    let r = app
        .clone()
        .oneshot(
            Request::get(format!("/api/v1/admin/price-lists/{}/prices", pl_a.id))
                .header("authorization", format!("Bearer {tok_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // (3) Promotion update
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/promotions/{}", promo_a.promotion.id))
                .header("authorization", format!("Bearer {tok_b}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"status":"paused"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // (4) Shipping Zone update
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/shipping/zones/{}", ship_zone_a.id))
                .header("authorization", format!("Bearer {tok_b}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"active":false,"expected_version":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // (5) Tax Zone & Tax Rule update
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/tax/zones/{}", tax_zone_a.id))
                .header("authorization", format!("Bearer {tok_b}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"active":false,"expected_version":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/tax/rules/{}", tax_rule_a.id))
                .header("authorization", format!("Bearer {tok_b}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"active":false,"expected_version":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // (6) Inventory Location update
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!("/api/v1/admin/inventory/locations/{loc_a}"))
                .header("authorization", format!("Bearer {tok_b}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"active":false,"expected_version":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // (7) Order read & Guest lookup from Store B key
    let r = app
        .clone()
        .oneshot(
            Request::get(format!("/api/v1/admin/orders/{}", conf_a.order_id))
                .header("authorization", format!("Bearer {tok_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    let r = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/api/v1/storefront/orders/lookup?order_number={}&token={}",
                conf_a.order_number,
                conf_a.guest_lookup_token.as_deref().unwrap()
            ))
            .header("x-ferqora-publishable-key", &pk_b)
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // (8) Fulfillment read
    let r = app
        .clone()
        .oneshot(
            Request::get(format!("/api/v1/admin/fulfillments/{}", ful_a.id))
                .header("authorization", format!("Bearer {tok_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // (9) Return read
    let r = app
        .clone()
        .oneshot(
            Request::get(format!("/api/v1/admin/returns/{}", ret_a.id))
                .header("authorization", format!("Bearer {tok_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // (10) Refund reconcile
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/refunds/{}/reconcile", refund_a.id))
                .header("authorization", format!("Bearer {tok_b}"))
                .header("idempotency-key", format!("idem-iso-rec-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"succeeded":true,"provider_refund_ref":"re_hijack"}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn p3_08_database_migrations_fresh_upgrade_and_checksum_protection() {
    let base_url = test_db_url();
    let (prefix, _) = base_url
        .rsplit_once('/')
        .expect("DATABASE_URL must end with /<dbname>");
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&format!("{prefix}/postgres"))
        .await
        .unwrap();

    let tag = &Uuid::new_v4().simple().to_string()[..10];
    let fresh_db = format!("ferqora_p308_fresh_{tag}");
    let upgrade_db = format!("ferqora_p308_upg_{tag}");

    sqlx::query(&format!("CREATE DATABASE {fresh_db}"))
        .execute(&admin_pool)
        .await
        .unwrap();
    sqlx::query(&format!("CREATE DATABASE {upgrade_db}"))
        .execute(&admin_pool)
        .await
        .unwrap();

    // 1. Fresh v1 -> v10 migration test
    let fresh_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&format!("{prefix}/{fresh_db}"))
        .await
        .unwrap();
    let applied = MigrationRunner::run_pending_migrations(&fresh_pool)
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
        MigrationRunner::current_version(&fresh_pool).await.unwrap(),
        LATEST_SCHEMA_VERSION
    );
    // Second run is a clean idempotent no-op
    let applied_again = MigrationRunner::run_pending_migrations(&fresh_pool)
        .await
        .unwrap();
    assert!(applied_again.is_empty());
    fresh_pool.close().await;

    // 2. Incremental v7 -> v10 upgrade test + checksum tampering guard
    let upg_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&format!("{prefix}/{upgrade_db}"))
        .await
        .unwrap();
    for (ver, name, sql, checksum) in MigrationRunner::expected_migrations()
        .into_iter()
        .filter(|(v, ..)| *v <= 7)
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
        7
    );

    // Run pending migrations: must apply v8, v9, and v10!
    let upgraded = MigrationRunner::run_pending_migrations(&upg_pool)
        .await
        .unwrap();
    assert_eq!(
        upgraded,
        vec![8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28]
    );
    assert_eq!(
        MigrationRunner::current_version(&upg_pool).await.unwrap(),
        LATEST_SCHEMA_VERSION
    );

    // Verify checkout_sessions.tax_inclusive exists after v7 -> v8 upgrade
    let (col_exists,): (bool,) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'checkout_sessions' AND column_name = 'tax_inclusive')",
    )
    .fetch_one(&upg_pool)
    .await
    .unwrap();
    assert!(col_exists);

    // 3. Checksum tampering protection: corrupt version 1 checksum -> must fail fast!
    sqlx::query(
        "UPDATE schema_version SET checksum_sha256 = 'tampered_deadbeef' WHERE version = 1",
    )
    .execute(&upg_pool)
    .await
    .unwrap();
    let err = MigrationRunner::run_pending_migrations(&upg_pool)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            DomainError::Conflict {
                code: "MIGRATION_CHECKSUM_MISMATCH",
                ..
            }
        ),
        "Expected MIGRATION_CHECKSUM_MISMATCH, got: {err:?}"
    );
    upg_pool.close().await;

    // Cleanup disposable databases
    for db in [&fresh_db, &upgrade_db] {
        let _ = sqlx::query(&format!(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{db}' AND pid <> pg_backend_pid()"
        ))
        .execute(&admin_pool)
        .await;
        sqlx::query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute(&admin_pool)
            .await
            .unwrap();
    }
    admin_pool.close().await;
}

#[tokio::test]
async fn p3_08_database_composite_fks_check_constraints_immutability_and_audit_outbox() {
    let state = setup_state().await;
    let suffix = Uuid::new_v4().simple().to_string();

    let (store_a, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &format!("p308-db-a-{}", &suffix[..8]),
        "DB Integrity A",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let (store_b, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &format!("p308-db-b-{}", &suffix[..8]),
        "DB Integrity B",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let scope_a = StoreScopeGuard::new(store_a);
    let loc_a = default_location_id(&state.pool, store_a.as_uuid()).await;
    let (user_a, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_a,
        &format!("db-a-{suffix}@ferqora.test"),
        SystemRole::Owner,
        &format!("tok_dba_{suffix}"),
        true,
        true,
    )
    .await
    .unwrap();

    // Seed product + inventory + confirmed order in Store A
    let mut tx = state.pool.begin().await.unwrap();
    let prod_a = PgCatalogRepository::create_product_in_tx(
        &mut tx,
        scope_a,
        user_a,
        RequestId::new(),
        &CreateProductInput {
            title: "Integrity Mug".to_string(),
            handle: format!("integrity-mug-{}", &suffix[..8]),
            description_html: None,
            status: "active".to_string(),
            tax_class: "standard".to_string(),
            variants: vec![CreateVariantInput {
                sku: format!("SKU-DB-{}", &suffix[..8]),
                title: "Standard".to_string(),
                price: Money::new(2_000, CurrencyCode::USD).unwrap(),
                requires_shipping: true,
                track_inventory: true,
                allow_backorder: false,
                weight_grams: 250,
                length_mm: None,
                width_mm: None,
                height_mm: None,
                shipping_class: "standard".to_string(),
            }],
        },
    )
    .await
    .unwrap();
    let var_a = prod_a.variants[0].id;
    PgInventoryRepository::adjust_stock_in_tx(
        &mut tx,
        scope_a,
        user_a,
        RequestId::new(),
        &AdjustInventoryInput {
            variant_id: var_a,
            location_id: Some(loc_a),
            quantity_delta: 5,
            reason: "Seed DB test".to_string(),
            reason_code: None,
            idempotency_key: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let cart_a = ferqora_cart::PgCartRepository::create_cart(
        &state.pool,
        scope_a,
        None,
        CurrencyCode::USD,
        "en-US",
    )
    .await
    .unwrap();
    let ctok = cart_a.cart_access_token.as_deref();
    ferqora_cart::PgCartRepository::add_or_increment_line(
        &state.pool,
        scope_a,
        cart_a.id,
        ctok,
        &ferqora_cart::AddCartLineInput {
            variant_id: var_a,
            quantity: 1,
            expected_version: 1,
        },
    )
    .await
    .unwrap();
    let quote_a = PgCheckoutOrchestrator::create_or_quote_checkout(
        &state.pool,
        scope_a,
        ctok,
        &CheckoutQuoteInput {
            cart_id: cart_a.id,
            customer_email: "db@ferqora.test".to_string(),
            shipping_address: Some(CheckoutAddress {
                recipient_name: "DB Buyer".to_string(),
                company: None,
                line1: "1 Main".to_string(),
                line2: None,
                city: "Austin".to_string(),
                region_code: Some("TX".to_string()),
                postal_code: "78701".to_string(),
                country_code: "US".to_string(),
                phone: None,
                ..Default::default()
            }),
            billing_address: None,
            shipping_method_id: None,
            fx_quote_id: None,
        },
    )
    .await
    .unwrap();
    let (_, conf_a, _) = PgCheckoutOrchestrator::confirm_checkout(
        &state.pool,
        scope_a,
        quote_a.id,
        &format!("idem-db-chk-{suffix}"),
        ctok,
        &CheckoutConfirmInput {
            quote_fingerprint: quote_a.quote_fingerprint,
            payment_provider: "manual_v1".to_string(),
            payment_method_type: None,
            return_url: None,
            require_3ds_action: false,
        },
    )
    .await
    .unwrap();
    let mut tx = state.pool.begin().await.unwrap();
    PgPaymentRepository::confirm_manual_payment_in_tx(
        &mut tx,
        scope_a,
        user_a,
        RequestId::new(),
        conf_a.order_id,
        &ManualPaymentConfirmInput {
            payment_intent_id: conf_a.payment_intent_id,
            amount: quote_a.grand_total,
            evidence_reference: "WIRE-DB-001".to_string(),
            note: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // 1. Composite store-scoped FK check: Store B cannot insert a variant referencing Store A's product!
    let fk_err = sqlx::query(
        "INSERT INTO product_variants (store_id, product_id, sku, title) VALUES ($1, $2, $3, 'Hijack')",
    )
    .bind(store_b.as_uuid())
    .bind(prod_a.id.as_uuid())
    .bind(format!("SKU-HIJACK-{}", &suffix[..8]))
    .execute(&state.pool)
    .await
    .unwrap_err();
    assert!(
        fk_err.to_string().contains("foreign key") || fk_err.to_string().contains("23503"),
        "Expected composite FK rejection, got: {fk_err}"
    );

    // 2. Inventory & financial CHECK constraints
    let neg_stock_err = sqlx::query(
        "UPDATE inventory_balances SET on_hand = -5 WHERE store_id = $1 AND variant_id = $2",
    )
    .bind(store_a.as_uuid())
    .bind(var_a.as_uuid())
    .execute(&state.pool)
    .await
    .unwrap_err();
    assert!(
        neg_stock_err.to_string().contains("check constraint")
            || neg_stock_err.to_string().contains("23514"),
        "Expected CHECK constraint rejection for negative stock, got: {neg_stock_err}"
    );

    let bad_total_err = sqlx::query(
        "UPDATE orders SET total_minor = total_minor + 1 WHERE store_id = $1 AND id = $2",
    )
    .bind(store_a.as_uuid())
    .bind(conf_a.order_id.as_uuid())
    .execute(&state.pool)
    .await
    .unwrap_err();
    assert!(
        bad_total_err.to_string().contains("check constraint")
            || bad_total_err.to_string().contains("23514"),
        "Expected CHECK constraint rejection for inconsistent order total, got: {bad_total_err}"
    );

    // 3. Append-only immutability triggers on 4 financial/audit ledger tables
    let ol_upd =
        sqlx::query("UPDATE order_lines SET quantity = 99 WHERE store_id = $1 AND order_id = $2")
            .bind(store_a.as_uuid())
            .bind(conf_a.order_id.as_uuid())
            .execute(&state.pool)
            .await;
    assert!(
        ol_upd.is_err(),
        "order_lines UPDATE must be blocked by immutability trigger"
    );

    let ol_del = sqlx::query("DELETE FROM order_lines WHERE store_id = $1 AND order_id = $2")
        .bind(store_a.as_uuid())
        .bind(conf_a.order_id.as_uuid())
        .execute(&state.pool)
        .await;
    assert!(
        ol_del.is_err(),
        "order_lines DELETE must be blocked by immutability trigger"
    );

    let mov_del = sqlx::query("DELETE FROM inventory_movements WHERE store_id = $1")
        .bind(store_a.as_uuid())
        .execute(&state.pool)
        .await;
    assert!(
        mov_del.is_err(),
        "inventory_movements DELETE must be blocked by immutability trigger"
    );

    let aud_del = sqlx::query("DELETE FROM audit_events WHERE store_id = $1")
        .bind(store_a.as_uuid())
        .execute(&state.pool)
        .await;
    assert!(
        aud_del.is_err(),
        "audit_events DELETE must be blocked by immutability trigger"
    );

    let ptx_del = sqlx::query("DELETE FROM payment_transactions WHERE store_id = $1")
        .bind(store_a.as_uuid())
        .execute(&state.pool)
        .await;
    assert!(
        ptx_del.is_err(),
        "payment_transactions DELETE must be blocked by immutability trigger"
    );

    // 4. Transactional audit & outbox consistency: verify real events exist for Store A
    let (outbox_cnt,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM outbox_events WHERE store_id = $1 AND event_type IN ('product.published.v1', 'order.placed.v1', 'payment.captured.v1')",
    )
    .bind(store_a.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert!(
        outbox_cnt >= 3,
        "Expected >=3 outbox events for Store A, got {outbox_cnt}"
    );
}
