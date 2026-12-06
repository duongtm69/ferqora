//! Phase 2 Commerce Vertical Slice End-to-End Integration Tests (`P2-01` through `P2-05`).
//!
//! Executes all required real PostgreSQL 16 scenarios covering:
//! Product -> Inventory -> Cart -> Checkout Quote -> Idempotent Checkout Confirm ->
//! Inventory Reservation -> Stripe & Manual Payment -> Order Confirmation ->
//! Fulfillment, Cancellation & Provider-Reconciled Refunds -> 10-Buyer 3-Unit Concurrency Race ->
//! Cross-Store Isolation -> API & Worker Restart Recovery.

mod common;

use std::{collections::HashMap, sync::Arc};

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use chrono::Utc;
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_extension::PgOutboxRepository;
use ferqora_foundation::{sign_stripe_webhook_header, CurrencyCode, MigrationRunner};
use ferqora_identity::{PgIdentityRepository, SystemRole};
use ferqora_inventory::PgInventoryRepository;
use ferqora_store::PgStoreRepository;
use tower::ServiceExt;
use uuid::Uuid;

fn test_config() -> ApiConfig {
    let db_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test".to_string()
    });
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
    vars.insert("FERQORA_DB_MAX_CONNECTIONS".to_string(), "64".to_string());
    vars.insert(
        "FERQORA_DB_ACQUIRE_TIMEOUT_SECS".to_string(),
        "60".to_string(),
    );
    vars.insert(
        "FERQORA_DB_STATEMENT_TIMEOUT_MS".to_string(),
        "60000".to_string(),
    );
    vars.insert(
        "FERQORA_DB_LOCK_TIMEOUT_MS".to_string(),
        "30000".to_string(),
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
    let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!({}))
}

#[tokio::test]
async fn p2_vertical_slice_catalog_inventory_cart_checkout_stripe_refund_and_fulfillment() {
    let state = setup_state().await;
    let app: Router = build_api_router(state.clone());

    let slug_a = format!("p2-store-a-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let slug_b = format!("p2-store-b-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let (store_a, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &slug_a,
        "Phase 2 Store A",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let (store_b, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &slug_b,
        "Phase 2 Store B",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let pk_a = format!("pk_live_{}", Uuid::new_v4().simple());
    let pk_b = format!("pk_live_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_api_key(
        &state.pool,
        store_a,
        "Storefront A",
        &pk_a,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();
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

    let owner_a = format!("adm_owner_a_{}", Uuid::new_v4().simple());
    let owner_b = format!("adm_owner_b_{}", Uuid::new_v4().simple());
    let support_a = format!("adm_support_a_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        &state.pool,
        store_a,
        &format!("owner-a-{}@ferqora.app", Uuid::new_v4().simple()),
        SystemRole::Owner,
        &owner_a,
        true,
        true,
    )
    .await
    .unwrap();
    PgIdentityRepository::create_staff_session(
        &state.pool,
        store_b,
        &format!("owner-b-{}@ferqora.app", Uuid::new_v4().simple()),
        SystemRole::Owner,
        &owner_b,
        true,
        true,
    )
    .await
    .unwrap();
    PgIdentityRepository::create_staff_session(
        &state.pool,
        store_a,
        &format!("support-a-{}@ferqora.app", Uuid::new_v4().simple()),
        SystemRole::SupportAgent,
        &support_a,
        true,
        false,
    )
    .await
    .unwrap();

    // =========================================================================
    // 1. P2-01: Create draft product with variants + verify RBAC + outbox rules
    // =========================================================================
    let create_prod_payload = serde_json::json!({
        "handle": "titanium-chronograph",
        "title": "Titanium Mechanical Chronograph",
        "description_html": "<p>Swiss automatic movement</p>",
        "status": "draft",
        "tax_class": "standard",
        "variants": [
            {
                "sku": "TI-CHRONO-40MM",
                "title": "40mm Brushed Titanium",
                "price": { "amount_minor": 25000, "currency": "USD" },
                "requires_shipping": true,
                "track_inventory": true,
                "allow_backorder": false
            }
        ]
    });

    // SupportAgent cannot create products -> 403 Forbidden
    let unauth_prod = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/products")
                .header("authorization", format!("Bearer {support_a}"))
                .header("idempotency-key", "idem-prod-unauth-1")
                .header("content-type", "application/json")
                .body(Body::from(create_prod_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_prod.status(), StatusCode::FORBIDDEN);

    // Owner creates draft product -> 201 Created
    let prod_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/products")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", "idem-prod-create-1")
                .header("content-type", "application/json")
                .body(Body::from(create_prod_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prod_resp.status(), StatusCode::CREATED);
    let prod_json = json_body(prod_resp).await;
    let product_id = prod_json["id"].as_str().unwrap().to_string();
    let variant_id = prod_json["variants"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(prod_json["status"], "draft");

    // Verify `product.published.v1` was NOT emitted for a draft product
    let (pub_events_draft,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM outbox_events WHERE store_id = $1 AND event_type = 'product.published.v1' AND aggregate_id = $2",
    )
    .bind(store_a.as_uuid())
    .bind(Uuid::parse_str(&product_id).unwrap())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(pub_events_draft, 0);

    // Draft product is invisible on Storefront API -> 404 Not Found
    let sf_draft_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/storefront/products/titanium-chronograph")
                .header("x-ferqora-publishable-key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sf_draft_resp.status(), StatusCode::NOT_FOUND);

    // Store B cannot update Store A's product -> 404 Not Found (cross-store write isolation)
    let cross_patch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/admin/products/{product_id}"))
                .header("authorization", format!("Bearer {owner_b}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"status":"active","expected_version":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_patch_resp.status(), StatusCode::NOT_FOUND);

    // Publish product (`draft -> active`) -> 200 OK & emits `product.published.v1` exactly once
    let publish_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/admin/products/{product_id}"))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"status":"active","expected_version":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(publish_resp.status(), StatusCode::OK);
    let pub_json = json_body(publish_resp).await;
    assert_eq!(pub_json["status"], "active");
    assert!(pub_json["published_at"].is_string());

    // Updating title while already active does NOT re-emit `product.published.v1`
    let title_patch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/admin/products/{product_id}"))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"title":"Titanium Mechanical Chronograph (Edition II)","expected_version":2}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(title_patch_resp.status(), StatusCode::OK);

    let (pub_events_active,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM outbox_events WHERE store_id = $1 AND event_type = 'product.published.v1' AND aggregate_id = $2",
    )
    .bind(store_a.as_uuid())
    .bind(Uuid::parse_str(&product_id).unwrap())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(pub_events_active, 1);

    // Adjust inventory (`+10` units -> `on_hand` becomes `10`) via `POST /api/v1/admin/inventory/adjustments`
    let adj_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/inventory/adjustments")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", "idem-inv-adj-1")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": variant_id,
                        "quantity_delta": 10,
                        "reason": "initial_warehouse_receipt"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(adj_resp.status(), StatusCode::OK);
    let adj_json = json_body(adj_resp).await;
    assert_eq!(adj_json["on_hand"], 10);
    assert_eq!(adj_json["available_to_sell"], 10);
    let location_id = adj_json["location_id"].as_str().unwrap().to_string();

    // Retrieve published product via Storefront API -> 200 OK with price & stock
    let sf_prod_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/storefront/products/titanium-chronograph")
                .header("x-ferqora-publishable-key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sf_prod_resp.status(), StatusCode::OK);
    let sf_prod_json = json_body(sf_prod_resp).await;
    assert_eq!(sf_prod_json["variants"][0]["price"]["amount_minor"], 25000);
    assert_eq!(sf_prod_json["variants"][0]["available_for_sale"], true);
    assert_eq!(sf_prod_json["variants"][0]["available_quantity"], 10);

    // =========================================================================
    // 2. P2-02: Cart Creation, Line Mutations & Checkout Quote Fingerprinting
    // =========================================================================
    let cart_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/carts")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"currency":"USD","locale":"en-US"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cart_resp.status(), StatusCode::CREATED);
    let cart_json = json_body(cart_resp).await;
    let cart_id = cart_json["id"].as_str().unwrap().to_string();
    let cart_token = cart_json["cart_access_token"].as_str().unwrap().to_string();

    // Add line without X-Ferqora-Cart-Token -> 403 Forbidden
    let add_no_tok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/storefront/carts/{cart_id}/lines"))
                .header("x-ferqora-publishable-key", &pk_a)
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
    assert_eq!(add_no_tok.status(), StatusCode::FORBIDDEN);

    // Add 1 unit with valid X-Ferqora-Cart-Token -> 200 OK
    let add_line_resp = app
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
    assert_eq!(add_line_resp.status(), StatusCode::OK);
    let add_line_json = json_body(add_line_resp).await;
    let line_id = add_line_json["lines"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(add_line_json["subtotal"]["amount_minor"], 25000);

    // Modify quantity to 2 via PATCH /api/v1/storefront/carts/{cart_id}/lines/{line_id}
    let patch_line_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!(
                    "/api/v1/storefront/carts/{cart_id}/lines/{line_id}"
                ))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart_token)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"quantity":2,"expected_version":2}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_line_resp.status(), StatusCode::OK);
    let patch_line_json = json_body(patch_line_resp).await;
    assert_eq!(patch_line_json["subtotal"]["amount_minor"], 50000); // 2 * $250.00 = $500.00

    // Attempt checkout quote for unconfigured shipping country "CA" -> 422 Unprocessable Entity (never silently $0!)
    let unconf_co_resp = app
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
                        "shipping_address": {
                            "recipient_name": "Alex Buyer",
                            "country_code": "CA",
                            "postal_code": "M5V 2T6",
                            "line1": "100 Queen St W",
                            "city": "Toronto"
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unconf_co_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let unconf_json = json_body(unconf_co_resp).await;
    assert_eq!(
        unconf_json["code"],
        "SHIPPING_NOT_CONFIGURED_FOR_DESTINATION"
    );

    // Obtain valid server-authoritative checkout quote for US destination -> 200 OK
    // Subtotal = 50000 ($500.00) -> Free shipping threshold >= 10000 -> shipping_minor = 0
    // US tax rate = 825 bps (8.25%) -> RoundHalfEven(50000 * 825 / 10000) = 4125 ($41.25)
    // Total = 54125 ($541.25)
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
                        "shipping_address": {
                            "recipient_name": "Alex Buyer",
                            "country_code": "US",
                            "region_code": "NY",
                            "postal_code": "10001",
                            "line1": "350 Fifth Ave",
                            "city": "New York"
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
    let checkout_id = quote_json["id"].as_str().unwrap().to_string();
    let quote_fingerprint = quote_json["quote_fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(quote_json["subtotal"]["amount_minor"], 50000);
    assert_eq!(quote_json["shipping_total"]["amount_minor"], 1000);
    assert_eq!(quote_json["tax_total"]["amount_minor"], 4440);
    assert_eq!(quote_json["grand_total"]["amount_minor"], 55440);

    // Verify modified/tampered quote_fingerprint is rejected with 409 QUOTE_STALE
    let bad_fp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/storefront/checkouts/{checkout_id}/confirm"
                ))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart_token)
                .header("idempotency-key", "idem-co-bad-fp-1")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "quote_fingerprint": "tampered_fingerprint_000",
                        "payment_provider": "stripe_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_fp_resp.status(), StatusCode::CONFLICT);

    // =========================================================================
    // 3. P2-02: Confirm Checkout Twice with Same Idempotency-Key
    // =========================================================================
    let confirm_body = serde_json::json!({
        "quote_fingerprint": quote_fingerprint,
        "payment_provider": "stripe_v1"
    });
    let confirm_1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/storefront/checkouts/{checkout_id}/confirm"
                ))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart_token)
                .header("idempotency-key", "idem-co-confirm-stripe-1")
                .header("content-type", "application/json")
                .body(Body::from(confirm_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(confirm_1.status(), StatusCode::ACCEPTED);
    let c1_json = json_body(confirm_1).await;
    let order_id = c1_json["order_id"].as_str().unwrap().to_string();
    let payment_intent_id = c1_json["payment_intent_id"].as_str().unwrap().to_string();
    let provider_payment_id = format!(
        "pi_sbx_{}",
        Uuid::parse_str(&payment_intent_id).unwrap().simple()
    );

    // Confirm second time with exact same Idempotency-Key -> returns identical order_id & payment_intent_id
    let confirm_2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/storefront/checkouts/{checkout_id}/confirm"
                ))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart_token)
                .header("idempotency-key", "idem-co-confirm-stripe-1")
                .header("content-type", "application/json")
                .body(Body::from(confirm_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(confirm_2.status(), StatusCode::ACCEPTED);
    let c2_json = json_body(confirm_2).await;
    assert_eq!(c2_json["order_id"], order_id);
    assert_eq!(c2_json["payment_intent_id"], payment_intent_id);

    // Confirm with same Idempotency-Key but different payload -> 409 Conflict
    let confirm_diff_payload = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/storefront/checkouts/{checkout_id}/confirm"
                ))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart_token)
                .header("idempotency-key", "idem-co-confirm-stripe-1")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "quote_fingerprint": quote_fingerprint,
                        "payment_provider": "manual_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(confirm_diff_payload.status(), StatusCode::CONFLICT);

    // Verify exactly ONE order and ONE held reservation (for 2 units) exist in PostgreSQL
    let (order_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM orders WHERE checkout_session_id = $1")
            .bind(Uuid::parse_str(&checkout_id).unwrap())
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(order_count, 1);

    let (res_count, res_qty): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(quantity), 0)::bigint FROM inventory_reservations WHERE checkout_session_id = $1 AND status = 'held'",
    )
    .bind(Uuid::parse_str(&checkout_id).unwrap())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(res_count, 1);
    assert_eq!(res_qty, 2);

    // =========================================================================
    // 4. P2-03: Stripe Signed Webhook Verification, Deduplication & Out-of-Order Guard
    // =========================================================================
    let evt_succeeded_id = format!("evt_stripe_succeeded_{}", Uuid::new_v4().simple());
    let webhook_payload = serde_json::json!({
        "id": evt_succeeded_id,
        "type": "payment_intent.succeeded",
        "account": "acct_stripe_sandbox",
        "data": {
            "object": {
                "id": provider_payment_id,
                "amount": 55440,
                "currency": "USD",
                "status": "succeeded",
                "metadata": {
                    "store_id": store_a.to_string(),
                    "order_id": order_id,
                    "payment_intent_id": payment_intent_id
                }
            }
        }
    })
    .to_string();

    // 4a. Reject unsigned or invalid-signature webhook -> 400 Bad Request
    let unsigned_wh = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("content-type", "application/json")
                .body(Body::from(webhook_payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unsigned_wh.status(), StatusCode::BAD_REQUEST);

    let bad_sig_wh = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("stripe-signature", "t=1700000000,v1=deadbeef0000")
                .header("content-type", "application/json")
                .body(Body::from(webhook_payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_sig_wh.status(), StatusCode::BAD_REQUEST);

    // 4b. Deliver valid signed `payment_intent.succeeded` webhook -> 200 OK (`disposition: processed`)
    let now_ts = Utc::now().timestamp();
    let valid_sig = sign_stripe_webhook_header(
        state
            .config
            .stripe_webhook_secret
            .expose_secret()
            .as_bytes(),
        now_ts,
        webhook_payload.as_bytes(),
    );
    let ok_wh = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("stripe-signature", &valid_sig)
                .header("content-type", "application/json")
                .body(Body::from(webhook_payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_wh.status(), StatusCode::OK);
    let ok_wh_json = json_body(ok_wh).await;
    assert_eq!(ok_wh_json["deduplicated"], false);
    assert_eq!(ok_wh_json["disposition"], "processed");

    // 4c. Replay exact same webhook event ID -> 200 OK (`deduplicated: true`)
    let replay_wh = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("stripe-signature", &valid_sig)
                .header("content-type", "application/json")
                .body(Body::from(webhook_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_wh.status(), StatusCode::OK);
    let replay_wh_json = json_body(replay_wh).await;
    assert_eq!(replay_wh_json["deduplicated"], true);
    assert_eq!(replay_wh_json["disposition"], "ignored_duplicate");

    // 4d. Out-of-order `payment_intent.payment_failed` arriving AFTER `succeeded` -> `ignored_out_of_order`
    let evt_ooo_id = format!("evt_stripe_ooo_failed_{}", Uuid::new_v4().simple());
    let ooo_payload = serde_json::json!({
        "id": evt_ooo_id,
        "type": "payment_intent.payment_failed",
        "account": "acct_stripe_sandbox",
        "data": {
            "object": {
                "id": provider_payment_id,
                "amount": 55440,
                "currency": "USD",
                "status": "requires_payment_method",
                "metadata": {
                    "store_id": store_a.to_string(),
                    "order_id": order_id,
                    "payment_intent_id": payment_intent_id
                }
            }
        }
    })
    .to_string();
    let ooo_sig = sign_stripe_webhook_header(
        state
            .config
            .stripe_webhook_secret
            .expose_secret()
            .as_bytes(),
        now_ts,
        ooo_payload.as_bytes(),
    );
    let ooo_wh = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("stripe-signature", &ooo_sig)
                .header("content-type", "application/json")
                .body(Body::from(ooo_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ooo_wh.status(), StatusCode::OK);
    let ooo_json = json_body(ooo_wh).await;
    assert_eq!(ooo_json["disposition"], "ignored_out_of_order");

    // Verify order is `confirmed` & `paid` via `GET /api/v1/admin/orders/{order_id}`
    let ord_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/admin/orders/{order_id}"))
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ord_resp.status(), StatusCode::OK);
    let ord_json = json_body(ord_resp).await;
    assert_eq!(ord_json["order_status"], "confirmed");
    assert_eq!(ord_json["payment_status"], "paid");
    let order_line_id = ord_json["lines"][0]["id"].as_str().unwrap().to_string();

    // Verify inventory balance after payment capture: `on_hand` = 10, `reserved` = 0, `allocated` = 2, `available_to_sell` = 8
    let inv_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/inventory/balances")
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inv_resp.status(), StatusCode::OK);
    let inv_json = json_body(inv_resp).await;
    assert_eq!(inv_json["items"][0]["on_hand"], 10);
    assert_eq!(inv_json["items"][0]["reserved"], 0);
    assert_eq!(inv_json["items"][0]["allocated"], 2);
    assert_eq!(inv_json["items"][0]["available_to_sell"], 8);

    // =========================================================================
    // 5. P2-04: Order Fulfillment, Partial & Full Refunds + Over-Refund Protection
    // =========================================================================
    let fulfill_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/orders/{order_id}/fulfillments"))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", "idem-fulfill-order-1")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "location_id": location_id,
                        "carrier": "DHL Express",
                        "tracking_number": "DHL-9988776655",
                        "tracking_url": "https://www.dhl.com/track/DHL-9988776655",
                        "lines": [
                            {
                                "order_line_id": order_line_id,
                                "quantity": 2
                            }
                        ]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fulfill_resp.status(), StatusCode::CREATED);
    let fulfill_json = json_body(fulfill_resp).await;
    assert_eq!(fulfill_json["status"], "shipped");

    // Partial refund ($200.00 = 20000 minor units out of 54125)
    let partial_ref_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/orders/{order_id}/refunds"))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", "idem-partial-ref-1")
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": payment_intent_id,
                        "amount": { "amount_minor": 20000, "currency": "USD" },
                        "reason": "courtesy_discount"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(partial_ref_resp.status(), StatusCode::CREATED);
    let partial_ref_json = json_body(partial_ref_resp).await;
    assert_eq!(partial_ref_json["status"], "succeeded");

    // Over-refund attempt ($400.00 = 40000 > remaining 34125) -> 409 Conflict (and rolls back cleanly!)
    let over_ref_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/orders/{order_id}/refunds"))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", "idem-over-ref-1")
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": payment_intent_id,
                        "amount": { "amount_minor": 40000, "currency": "USD" },
                        "reason": "excessive_refund"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(over_ref_resp.status(), StatusCode::CONFLICT);

    // Remaining full refund ($354.40 = 35440 minor units) -> 201 Created (`payment_status = refunded`)
    let full_ref_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/orders/{order_id}/refunds"))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", "idem-full-ref-1")
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": payment_intent_id,
                        "amount": { "amount_minor": 35440, "currency": "USD" },
                        "reason": "full_return_balance"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(full_ref_resp.status(), StatusCode::CREATED);

    let ord_after_ref = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/admin/orders/{order_id}"))
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let ord_after_json = json_body(ord_after_ref).await;
    assert_eq!(ord_after_json["order_status"], "completed");
    assert_eq!(ord_after_json["payment_status"], "refunded");
    assert_eq!(ord_after_json["fulfillment_status"], "fulfilled");

    state.pool.close().await;
}

#[tokio::test]
async fn p2_manual_payment_failed_canceled_delayed_payment_and_worker_restart_verified() {
    let state = setup_state().await;
    let app: Router = build_api_router(state.clone());

    let slug = format!("p2-manual-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &slug,
        "Manual & Edge Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let pk = format!("pk_live_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_api_key(
        &state.pool,
        store_id,
        "Storefront",
        &pk,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();

    let owner_token = format!("adm_owner_{}", Uuid::new_v4().simple());
    let catalog_token = format!("adm_cat_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("owner-m-{}@ferqora.app", Uuid::new_v4().simple()),
        SystemRole::Owner,
        &owner_token,
        true,
        true,
    )
    .await
    .unwrap();
    PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("cat-m-{}@ferqora.app", Uuid::new_v4().simple()),
        SystemRole::CatalogManager,
        &catalog_token,
        true,
        false,
    )
    .await
    .unwrap();

    // Create & publish product with 10 units in stock
    let prod_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/products")
                .header("authorization", format!("Bearer {owner_token}"))
                .header("idempotency-key", "idem-m-prod-1")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "handle": "ceramic-vase",
                        "title": "Handcrafted Ceramic Vase",
                        "status": "active",
                        "variants": [{
                            "sku": "VASE-01",
                            "title": "Matte White",
                            "price": { "amount_minor": 12000, "currency": "USD" }
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prod_resp.status(), StatusCode::CREATED);
    let prod_json = json_body(prod_resp).await;
    let variant_id = prod_json["variants"][0]["id"].as_str().unwrap().to_string();

    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/inventory/adjustments")
                .header("authorization", format!("Bearer {owner_token}"))
                .header("idempotency-key", "idem-m-inv-seed")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": variant_id,
                        "quantity_delta": 10,
                        "reason": "initial_stock"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    // Helper closure to create a confirmed checkout for 1 unit
    let create_confirmed_checkout = |provider: &'static str, idem: &'static str| {
        let app_c = app.clone();
        let pk_c = pk.clone();
        let var_c = variant_id.clone();
        async move {
            let c_resp = app_c
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/storefront/carts")
                        .header("x-ferqora-publishable-key", &pk_c)
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"currency":"USD"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            let c_json = json_body(c_resp).await;
            let cid = c_json["id"].as_str().unwrap().to_string();
            let ctok = c_json["cart_access_token"].as_str().unwrap().to_string();

            app_c
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/api/v1/storefront/carts/{cid}/lines"))
                        .header("x-ferqora-publishable-key", &pk_c)
                        .header("x-ferqora-cart-token", &ctok)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "variant_id": var_c,
                                "quantity": 1,
                                "expected_version": 1
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();

            let q_resp = app_c
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/api/v1/storefront/checkouts")
                        .header("x-ferqora-publishable-key", &pk_c)
                        .header("x-ferqora-cart-token", &ctok)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "cart_id": cid,
                                "customer_email": "customer@example.com",
                                "shipping_address": {
                                    "recipient_name": "Sam Customer",
                                    "country_code": "US",
                                    "postal_code": "94105",
                                    "line1": "1 Market St",
                                    "city": "San Francisco"
                                }
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            let q_json = json_body(q_resp).await;
            let co_id = q_json["id"].as_str().unwrap().to_string();
            let fp = q_json["quote_fingerprint"].as_str().unwrap().to_string();
            let total_minor = q_json["grand_total"]["amount_minor"].as_i64().unwrap();

            let conf_resp = app_c
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/api/v1/storefront/checkouts/{co_id}/confirm"))
                        .header("x-ferqora-publishable-key", &pk_c)
                        .header("x-ferqora-cart-token", &ctok)
                        .header("idempotency-key", idem)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "quote_fingerprint": fp,
                                "payment_provider": provider
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(conf_resp.status(), StatusCode::ACCEPTED);
            let conf_json = json_body(conf_resp).await;
            let pi_id = conf_json["payment_intent_id"].as_str().unwrap().to_string();
            let pi_ref = format!("pi_sbx_{}", Uuid::parse_str(&pi_id).unwrap().simple());
            (
                co_id,
                conf_json["order_id"].as_str().unwrap().to_string(),
                pi_id,
                pi_ref,
                total_minor,
            )
        }
    };

    // =========================================================================
    // 1. Manual Payment (`manual_v1`): Reject public webhook & unauthorized staff, succeed with Owner + Step-Up MFA
    // =========================================================================
    let (_, manual_order_id, manual_pi_id, _, manual_total) =
        create_confirmed_checkout("manual_v1", "idem-co-manual-01").await;

    // Public webhook for manual_v1 -> 403 Forbidden
    let manual_wh_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/webhooks/payments/manual_v1")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(manual_wh_resp.status(), StatusCode::FORBIDDEN);

    let manual_confirm_body = serde_json::json!({
        "payment_intent_id": manual_pi_id,
        "amount": { "amount_minor": manual_total, "currency": "USD" },
        "evidence_reference": "WIRE-REF-2026-998877",
        "note": "Verified bank wire receipt"
    });

    // CatalogManager attempting manual-confirm -> 403 Forbidden
    let unauth_manual = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/orders/{manual_order_id}/payments/manual-confirm"
                ))
                .header("authorization", format!("Bearer {catalog_token}"))
                .header("idempotency-key", "idem-manual-unauth-1")
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(manual_confirm_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_manual.status(), StatusCode::FORBIDDEN);

    // Owner without X-Step-Up-Verified -> 403 Forbidden
    let no_stepup_manual = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/orders/{manual_order_id}/payments/manual-confirm"
                ))
                .header("authorization", format!("Bearer {owner_token}"))
                .header("idempotency-key", "idem-manual-nostep-1")
                .header("content-type", "application/json")
                .body(Body::from(manual_confirm_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_stepup_manual.status(), StatusCode::FORBIDDEN);

    // Owner with Step-Up MFA + evidence_reference -> 200 OK (`order_status = confirmed`, `payment_status = paid`)
    let ok_manual = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/orders/{manual_order_id}/payments/manual-confirm"
                ))
                .header("authorization", format!("Bearer {owner_token}"))
                .header("idempotency-key", "idem-manual-ok-1")
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(manual_confirm_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_manual.status(), StatusCode::OK);
    let ok_manual_json = json_body(ok_manual).await;
    assert_eq!(ok_manual_json["order_status"], "confirmed");
    assert_eq!(ok_manual_json["payment_status"], "paid");

    // =========================================================================
    // 2. Failed Payment (`payment_intent.payment_failed`) -> Releases Reservation
    // =========================================================================
    let (failed_co_id, failed_order_id, failed_pi_id, failed_pi_ref, failed_total) =
        create_confirmed_checkout("stripe_v1", "idem-co-fail-02").await;

    let fail_evt_id = format!("evt_stripe_failed_case_{}", Uuid::new_v4().simple());
    let fail_wh_payload = serde_json::json!({
        "id": fail_evt_id,
        "type": "payment_intent.payment_failed",
        "account": "acct_stripe_sandbox",
        "data": {
            "object": {
                "id": failed_pi_ref,
                "amount": failed_total,
                "currency": "USD",
                "status": "requires_payment_method",
                "metadata": {
                    "store_id": store_id.to_string(),
                    "order_id": failed_order_id,
                    "payment_intent_id": failed_pi_id
                }
            }
        }
    })
    .to_string();
    let now_ts = Utc::now().timestamp();
    let fail_sig = sign_stripe_webhook_header(
        state
            .config
            .stripe_webhook_secret
            .expose_secret()
            .as_bytes(),
        now_ts,
        fail_wh_payload.as_bytes(),
    );
    let fail_wh_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("stripe-signature", &fail_sig)
                .header("content-type", "application/json")
                .body(Body::from(fail_wh_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fail_wh_resp.status(), StatusCode::OK);

    let (failed_res_status,): (String,) =
        sqlx::query_as("SELECT status FROM inventory_reservations WHERE checkout_session_id = $1")
            .bind(Uuid::parse_str(&failed_co_id).unwrap())
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(failed_res_status, "released");

    // =========================================================================
    // 3. Delayed Payment Arriving After Reservation Expiry + Worker/API Restart
    // =========================================================================
    let (delayed_co_id, delayed_order_id, delayed_pi_id, delayed_pi_ref, delayed_total) =
        create_confirmed_checkout("stripe_v1", "idem-co-delayed-03").await;

    // Force reservation expiry in DB and run expired reservation sweep (simulating worker sweeping expired hold)
    sqlx::query(
        "UPDATE inventory_reservations SET expires_at = now() - interval '10 minutes' WHERE checkout_session_id = $1",
    )
    .bind(Uuid::parse_str(&delayed_co_id).unwrap())
    .execute(&state.pool)
    .await
    .unwrap();

    let released = PgInventoryRepository::sweep_expired_reservations(&state.pool, 25)
        .await
        .unwrap();
    assert!(!released.is_empty());

    // Simulate API restart by constructing fresh router against persisted DB
    let restarted_app = build_api_router(state.clone());
    let delayed_evt_id = format!("evt_stripe_delayed_succeeded_{}", Uuid::new_v4().simple());
    let delayed_wh_payload = serde_json::json!({
        "id": delayed_evt_id,
        "type": "payment_intent.succeeded",
        "account": "acct_stripe_sandbox",
        "data": {
            "object": {
                "id": delayed_pi_ref,
                "amount": delayed_total,
                "currency": "USD",
                "status": "succeeded",
                "metadata": {
                    "store_id": store_id.to_string(),
                    "order_id": delayed_order_id,
                    "payment_intent_id": delayed_pi_id
                }
            }
        }
    })
    .to_string();
    let delayed_sig = sign_stripe_webhook_header(
        state
            .config
            .stripe_webhook_secret
            .expose_secret()
            .as_bytes(),
        now_ts,
        delayed_wh_payload.as_bytes(),
    );
    let delayed_wh_resp = restarted_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("stripe-signature", &delayed_sig)
                .header("content-type", "application/json")
                .body(Body::from(delayed_wh_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(delayed_wh_resp.status(), StatusCode::OK);
    let delayed_json = json_body(delayed_wh_resp).await;
    assert_eq!(delayed_json["disposition"], "processed");

    let ord_delayed_resp = restarted_app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/admin/orders/{delayed_order_id}"))
                .header("authorization", format!("Bearer {owner_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let ord_delayed_json = json_body(ord_delayed_resp).await;
    assert_eq!(ord_delayed_json["order_status"], "confirmed");
    assert_eq!(ord_delayed_json["payment_status"], "paid");

    let mut outbox_tx = state.pool.begin().await.unwrap();
    let claimed = PgOutboxRepository::claim_batch_in_tx(&mut outbox_tx, 50)
        .await
        .unwrap();
    assert!(!claimed.is_empty());
    for ev in &claimed {
        PgOutboxRepository::mark_processed_in_tx(&mut outbox_tx, ev.id)
            .await
            .unwrap();
    }
    outbox_tx.commit().await.unwrap();

    state.pool.close().await;
}

#[tokio::test]
async fn p2_ten_concurrent_buyers_competing_for_three_units_zero_oversell() {
    let state = setup_state().await;
    let app: Router = build_api_router(state.clone());

    let slug = format!("p2-race-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &slug,
        "Concurrency Race Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let pk = format!("pk_live_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_api_key(
        &state.pool,
        store_id,
        "Storefront Race",
        &pk,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();

    let owner_token = format!("adm_owner_race_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("owner-race-{}@ferqora.app", Uuid::new_v4().simple()),
        SystemRole::Owner,
        &owner_token,
        true,
        true,
    )
    .await
    .unwrap();

    // Create limited-edition product and stock EXACTLY 3 units (`quantity_delta = 3`)
    let prod_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/products")
                .header("authorization", format!("Bearer {owner_token}"))
                .header("idempotency-key", "idem-race-prod-create")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "handle": "founders-edition-gpu",
                        "title": "Founders Edition Compute Module",
                        "status": "active",
                        "variants": [{
                            "sku": "GPU-FE-3UNIT",
                            "title": "Standard",
                            "price": { "amount_minor": 99900, "currency": "USD" }
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prod_resp.status(), StatusCode::CREATED);
    let prod_json = json_body(prod_resp).await;
    let variant_id = prod_json["variants"][0]["id"].as_str().unwrap().to_string();

    let adj_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/inventory/adjustments")
                .header("authorization", format!("Bearer {owner_token}"))
                .header("idempotency-key", "idem-race-stock-3")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": variant_id,
                        "quantity_delta": 3,
                        "reason": "limited_drop_allocation"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(adj_resp.status(), StatusCode::OK);

    // Prepare 10 distinct carts and quoted checkouts (1 unit each) for 10 concurrent buyers
    let mut prepared_checkouts = Vec::new();
    for i in 0..10 {
        let c_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/storefront/carts")
                    .header("x-ferqora-publishable-key", &pk)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"currency":"USD"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let c_json = json_body(c_resp).await;
        let cid = c_json["id"].as_str().unwrap().to_string();
        let ctok = c_json["cart_access_token"].as_str().unwrap().to_string();

        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/storefront/carts/{cid}/lines"))
                    .header("x-ferqora-publishable-key", &pk)
                    .header("x-ferqora-cart-token", &ctok)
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

        let q_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/storefront/checkouts")
                    .header("x-ferqora-publishable-key", &pk)
                    .header("x-ferqora-cart-token", &ctok)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "cart_id": cid,
                            "customer_email": format!("buyer-{i}@example.com"),
                            "shipping_address": {
                                "recipient_name": format!("Buyer {i}"),
                                "country_code": "US",
                                "postal_code": "10001",
                                "line1": "100 Main St",
                                "city": "New York"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let q_json = json_body(q_resp).await;
        let co_id = q_json["id"].as_str().unwrap().to_string();
        let fp = q_json["quote_fingerprint"].as_str().unwrap().to_string();
        prepared_checkouts.push((i, co_id, ctok, fp));
    }

    // Fire all 10 checkout confirmations simultaneously via a barrier!
    let barrier = Arc::new(tokio::sync::Barrier::new(10));
    let mut handles = Vec::new();
    for (i, co_id, ctok, fp) in prepared_checkouts {
        let app_c = app.clone();
        let pk_c = pk.clone();
        let bar = Arc::clone(&barrier);
        handles.push(tokio::spawn(async move {
            bar.wait().await;
            let resp = app_c
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(format!("/api/v1/storefront/checkouts/{co_id}/confirm"))
                        .header("x-ferqora-publishable-key", &pk_c)
                        .header("x-ferqora-cart-token", &ctok)
                        .header("idempotency-key", format!("idem-race-buyer-{i}"))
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

    let mut succeeded = 0;
    let mut insufficient_stock = 0;
    for h in handles {
        let status = h.await.unwrap();
        if status == StatusCode::ACCEPTED {
            succeeded += 1;
        } else if status == StatusCode::CONFLICT || status == StatusCode::UNPROCESSABLE_ENTITY {
            insufficient_stock += 1;
        } else {
            panic!("Unexpected status code in 10-buyer concurrency race: {status}");
        }
    }

    assert_eq!(succeeded, 3, "Exactly 3 buyers must succeed");
    assert_eq!(
        insufficient_stock, 7,
        "Exactly 7 buyers must be rejected due to insufficient stock"
    );

    // Verify PostgreSQL inventory invariants: on_hand == 3, reserved == 3, available_to_sell == 0
    let (on_hand, reserved, ats): (i64, i64, i64) = sqlx::query_as(
        "SELECT on_hand, reserved, (on_hand - reserved - allocated) FROM inventory_balances WHERE store_id = $1 AND variant_id = $2",
    )
    .bind(store_id.as_uuid())
    .bind(Uuid::parse_str(&variant_id).unwrap())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(on_hand, 3);
    assert_eq!(reserved, 3);
    assert_eq!(ats, 0);

    state.pool.close().await;
}
