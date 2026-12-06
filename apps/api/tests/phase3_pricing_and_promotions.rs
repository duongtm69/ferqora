//! Phase 3 Integration & Concurrency Test Suite for `P3-02` (Advanced Pricing Engine)
//! and `P3-03` (Promotions, Discounts & Concurrency-Safe Coupon Reservations).

mod common;

use std::{collections::HashMap, sync::Arc};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use chrono::{Duration, Utc};
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_foundation::{CurrencyCode, MigrationRunner, Money, OrderId};
use ferqora_identity::{PgIdentityRepository, SystemRole};
use ferqora_promotion::PgPromotionRepository;
use ferqora_store::{PgStoreRepository, StoreScopeGuard};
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
    vars.insert("FERQORA_DB_MAX_CONNECTIONS".to_string(), "16".to_string());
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

struct SeededMerchant {
    store_id: ferqora_foundation::StoreId,
    owner_token: String,
    publishable_key: String,
    variant_id: Uuid,
}

async fn seed_store_with_product_tax_and_shipping(
    state: &ApiAppState,
    currency: CurrencyCode,
    base_price_minor: i64,
    stock_on_hand: i64,
) -> SeededMerchant {
    let slug = format!("p3-store-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &slug,
        "Phase 3 Test Store",
        currency,
    )
    .await
    .unwrap();

    let owner_token = format!("adm_p3_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("owner-{}@ferqora.app", Uuid::new_v4().simple()),
        SystemRole::Owner,
        &owner_token,
        true,
        true,
    )
    .await
    .unwrap();

    let publishable_key = format!("pk_live_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_api_key(
        &state.pool,
        store_id,
        "Storefront Key",
        &publishable_key,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();

    // Seed shipping zone/method/rate (US, $10.00 = 1000 minor), and tax zone/rule (US, 10% = 1000 bps)
    let sz_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO shipping_zones (id, store_id, name, country_codes, active) VALUES ($1, $2, 'Domestic US', ARRAY['US'], true)",
    )
    .bind(sz_id)
    .bind(store_id.as_uuid())
    .execute(&state.pool)
    .await
    .unwrap();

    let sm_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO shipping_methods (id, store_id, zone_id, code, name, active) VALUES ($1, $2, $3, 'std-ground', 'Standard Ground', true)",
    )
    .bind(sm_id)
    .bind(store_id.as_uuid())
    .bind(sz_id)
    .execute(&state.pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO shipping_rates (store_id, method_id, currency, rate_type, amount_minor) VALUES ($1, $2, $3, 'flat', 1000)",
    )
    .bind(store_id.as_uuid())
    .bind(sm_id)
    .bind(currency.as_str())
    .execute(&state.pool)
    .await
    .unwrap();

    let tz_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO tax_zones (id, store_id, name, country_code, tax_regime, active) VALUES ($1, $2, 'US Sales Tax', 'US', 'sales_tax', true)",
    )
    .bind(tz_id)
    .bind(store_id.as_uuid())
    .execute(&state.pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO tax_rules (store_id, tax_zone_id, name, tax_class, rate_bps, priority, active) VALUES ($1, $2, 'Standard 10%', 'standard', 1000, 10, true)",
    )
    .bind(store_id.as_uuid())
    .bind(tz_id)
    .execute(&state.pool)
    .await
    .unwrap();

    // Create product via Admin API
    let app = build_api_router(state.clone());
    let create_prod_body = serde_json::json!({
        "handle": "pro-keyboard",
        "title": "Pro Mechanical Keyboard",
        "status": "active",
        "tax_class": "standard",
        "variants": [{
            "sku": "KB-PRO-01",
            "title": "Tactile Switch",
            "price": { "amount_minor": base_price_minor, "currency": currency.as_str() },
            "requires_shipping": true,
            "allow_backorder": false,
            "initial_on_hand": stock_on_hand
        }]
    });

    let prod_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/products")
                .header("authorization", format!("Bearer {owner_token}"))
                .header("idempotency-key", format!("idem-prod-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(create_prod_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prod_resp.status(), StatusCode::CREATED);
    let prod_bytes = axum::body::to_bytes(prod_resp.into_body(), 16384)
        .await
        .unwrap();
    let prod_json: serde_json::Value = serde_json::from_slice(&prod_bytes).unwrap();
    let variant_id = Uuid::parse_str(prod_json["variants"][0]["id"].as_str().unwrap()).unwrap();

    // Seed initial inventory on_hand via POST /api/v1/admin/inventory/adjustments
    let adj_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/inventory/adjustments")
                .header("authorization", format!("Bearer {owner_token}"))
                .header("idempotency-key", format!("idem-inv-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": variant_id,
                        "quantity_delta": stock_on_hand,
                        "reason": "Initial Phase 3 stock seed"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(adj_resp.status(), StatusCode::OK);

    SeededMerchant {
        store_id,
        owner_token,
        publishable_key,
        variant_id,
    }
}

#[tokio::test]
async fn admin_and_storefront_pricing_engine_e2e() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());
    let m = seed_store_with_product_tax_and_shipping(&state, CurrencyCode::USD, 10_000, 50).await;

    // 1. Create a high-priority override price list (`priority: 20`) via Admin API
    let pl_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/price-lists")
                .header("authorization", format!("Bearer {}", m.owner_token))
                .header("idempotency-key", "idem-pl-override-01")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "code": "summer-override",
                        "name": "Summer Override List",
                        "priority": 20,
                        "is_default": false,
                        "active": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pl_resp.status(), StatusCode::CREATED);
    let pl_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(pl_resp.into_body(), 8192)
            .await
            .unwrap(),
    )
    .unwrap();
    let list_id = pl_json["id"].as_str().unwrap();

    // 2. Upsert quantity tier 1 ($90.00 = 9000 minor) and quantity tier 5 ($80.00 = 8000 minor)
    for (min_q, amt, idem) in [(1, 9_000, "idem-pr-t1-001"), (5, 8_000, "idem-pr-t5-001")] {
        let p_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/admin/price-lists/{list_id}/prices"))
                    .header("authorization", format!("Bearer {}", m.owner_token))
                    .header("idempotency-key", idem)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "variant_id": m.variant_id,
                            "currency": "USD",
                            "amount_minor": amt,
                            "compare_at_amount_minor": 10_000,
                            "min_quantity": min_q
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p_resp.status(), StatusCode::CREATED);
    }

    // 3. Preview pricing via POST /api/v1/admin/pricing/preview for qty=1 ($90.00) and qty=6 ($80.00)
    let prev_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/pricing/preview")
                .header("authorization", format!("Bearer {}", m.owner_token))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": m.variant_id,
                        "currency": "USD",
                        "quantity": 6
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prev_resp.status(), StatusCode::OK);
    let prev_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(prev_resp.into_body(), 8192)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(prev_json["unit_price"]["amount_minor"], 8_000);
    assert_eq!(prev_json["line_subtotal"]["amount_minor"], 48_000);
    assert_eq!(prev_json["price_list_code"], "summer-override");
    assert_eq!(prev_json["min_quantity"], 5);

    // 4. Storefront cart resolves tier 1 ($90.00) at qty=2, and automatically switches to tier 5 ($80.00) at qty=5
    let cart_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/carts")
                .header("x-ferqora-publishable-key", &m.publishable_key)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"currency":"USD"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    let cart_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(cart_resp.into_body(), 8192)
            .await
            .unwrap(),
    )
    .unwrap();
    let cart_id = cart_json["id"].as_str().unwrap();
    let cart_token = cart_json["cart_access_token"].as_str().unwrap();

    let add_2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/storefront/carts/{cart_id}/lines"))
                .header("x-ferqora-publishable-key", &m.publishable_key)
                .header("x-ferqora-cart-token", cart_token)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": m.variant_id,
                        "quantity": 2,
                        "expected_version": 1
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let add_2_json: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(add_2.into_body(), 8192).await.unwrap())
            .unwrap();
    assert_eq!(add_2_json["lines"][0]["unit_price"]["amount_minor"], 9_000);
    assert_eq!(add_2_json["subtotal"]["amount_minor"], 18_000);
    let line_id = add_2_json["lines"][0]["id"].as_str().unwrap();

    let upd_5 = app
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!(
                    "/api/v1/storefront/carts/{cart_id}/lines/{line_id}"
                ))
                .header("x-ferqora-publishable-key", &m.publishable_key)
                .header("x-ferqora-cart-token", cart_token)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "quantity": 5,
                        "expected_version": 2
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let upd_5_json: serde_json::Value =
        serde_json::from_slice(&axum::body::to_bytes(upd_5.into_body(), 8192).await.unwrap())
            .unwrap();
    assert_eq!(upd_5_json["lines"][0]["unit_price"]["amount_minor"], 8_000);
    assert_eq!(upd_5_json["subtotal"]["amount_minor"], 40_000);

    state.pool.close().await;
}

#[tokio::test]
async fn promotions_cart_checkout_payment_and_refund_e2e() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());
    // Product price: $100.00 (10_000 minor), shipping: $10.00 (1_000 minor), tax: 10% (1000 bps)
    let m = seed_store_with_product_tax_and_shipping(&state, CurrencyCode::USD, 10_000, 20).await;

    // 1. Admin creates promotion SAVE20 (20% off, coupon 'SAVE20', max_uses: 5, max_uses_per_customer: 1)
    let promo_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/promotions")
                .header("authorization", format!("Bearer {}", m.owner_token))
                .header("idempotency-key", "idem-create-promo-save20")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "code": "SAVE20",
                        "name": "Save 20% Coupon",
                        "status": "active",
                        "priority": 10,
                        "stacking_policy": "combinable",
                        "is_automatic": false,
                        "discount_type": "percentage_bps",
                        "discount_value": 2000,
                        "currency": "USD",
                        "min_subtotal_minor": 5000,
                        "coupons": [{
                            "code": "save20",
                            "max_uses": 5,
                            "max_uses_per_customer": 1
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(promo_resp.status(), StatusCode::CREATED);
    let promo_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(promo_resp.into_body(), 8192)
            .await
            .unwrap(),
    )
    .unwrap();
    let promo_id = promo_json["promotion"]["id"].as_str().unwrap().to_string();
    assert_eq!(promo_json["coupons"][0]["code"], "SAVE20");

    // 2. Storefront creates cart, adds 1 unit ($100.00), and applies coupon 'save20'
    let cart_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/carts")
                .header("x-ferqora-publishable-key", &m.publishable_key)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"currency":"USD"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    let cart_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(cart_resp.into_body(), 8192)
            .await
            .unwrap(),
    )
    .unwrap();
    let cart_id = cart_json["id"].as_str().unwrap().to_string();
    let cart_token = cart_json["cart_access_token"].as_str().unwrap().to_string();

    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/storefront/carts/{cart_id}/lines"))
                .header("x-ferqora-publishable-key", &m.publishable_key)
                .header("x-ferqora-cart-token", &cart_token)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": m.variant_id,
                        "quantity": 1,
                        "expected_version": 1
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let apply_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/storefront/carts/{cart_id}/coupons"))
                .header("x-ferqora-publishable-key", &m.publishable_key)
                .header("x-ferqora-cart-token", &cart_token)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"code":"  save20  "}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(apply_resp.status(), StatusCode::OK);
    let apply_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(apply_resp.into_body(), 8192)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(apply_json["coupon_code"], "SAVE20");
    assert_eq!(apply_json["subtotal"]["amount_minor"], 10_000);
    assert_eq!(apply_json["discount_total"]["amount_minor"], 2_000);

    // 3. Create checkout quote:
    //    subtotal = 10_000 ($100.00)
    //    discount = 2_000 ($20.00)
    //    post-discount taxable line = 8_000 -> 10% tax = 800 ($8.00)
    //    shipping = 1_000 ($10.00)
    //    grand_total = 10_000 + 800 + 1_000 - 2_000 = 9_800 ($98.00)
    let quote_body = serde_json::json!({
        "cart_id": cart_id,
        "customer_email": "buyer@example.com",
        "shipping_address": {
            "recipient_name": "Alice Buyer",
            "line1": "100 Market St",
            "city": "San Francisco",
            "region_code": "CA",
            "postal_code": "94105",
            "country_code": "US"
        }
    });
    let quote_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/checkouts")
                .header("x-ferqora-publishable-key", &m.publishable_key)
                .header("x-ferqora-cart-token", &cart_token)
                .header("content-type", "application/json")
                .body(Body::from(quote_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(quote_resp.status(), StatusCode::OK);
    let quote_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(quote_resp.into_body(), 8192)
            .await
            .unwrap(),
    )
    .unwrap();
    let checkout_id = quote_json["id"].as_str().unwrap().to_string();
    let fp = quote_json["quote_fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(quote_json["subtotal"]["amount_minor"], 10_000);
    assert_eq!(quote_json["discount_total"]["amount_minor"], 2_000);
    assert_eq!(quote_json["tax_total"]["amount_minor"], 800);
    assert_eq!(quote_json["shipping_total"]["amount_minor"], 1_000);
    assert_eq!(quote_json["grand_total"]["amount_minor"], 9_800);

    // 4. Pause promotion via Admin API -> attempting checkout confirm with old fingerprint must fail (422/409)
    let pause_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/admin/promotions/{promo_id}"))
                .header("authorization", format!("Bearer {}", m.owner_token))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"status":"paused"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pause_resp.status(), StatusCode::OK);

    let stale_confirm = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/storefront/checkouts/{checkout_id}/confirm"
                ))
                .header("x-ferqora-publishable-key", &m.publishable_key)
                .header("x-ferqora-cart-token", &cart_token)
                .header("idempotency-key", "idem-confirm-stale-01")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "quote_fingerprint": fp,
                        "payment_provider": "manual_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_confirm.status(), StatusCode::BAD_REQUEST);

    // 5. Re-activate promotion and confirm checkout with idempotent replay
    app.clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/admin/promotions/{promo_id}"))
                .header("authorization", format!("Bearer {}", m.owner_token))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"status":"active"}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    let confirm_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/storefront/checkouts/{checkout_id}/confirm"
                ))
                .header("x-ferqora-publishable-key", &m.publishable_key)
                .header("x-ferqora-cart-token", &cart_token)
                .header("idempotency-key", "idem-confirm-good-001")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "quote_fingerprint": fp,
                        "payment_provider": "manual_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(confirm_resp.status(), StatusCode::ACCEPTED);
    let confirm_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(confirm_resp.into_body(), 8192)
            .await
            .unwrap(),
    )
    .unwrap();
    let order_id = confirm_json["order_id"].as_str().unwrap().to_string();
    let payment_intent_id = confirm_json["payment_intent_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Verify coupon redemption is 'reserved' and current_uses == 1
    let (red_status, cur_uses): (String, i32) = sqlx::query_as(
        r#"
        SELECT cr.status, cc.current_uses
          FROM coupon_redemptions cr
          JOIN coupon_codes cc ON cc.id = cr.coupon_code_id
         WHERE cr.store_id = $1 AND cr.order_id = $2
        "#,
    )
    .bind(m.store_id.as_uuid())
    .bind(Uuid::parse_str(&order_id).unwrap())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(red_status, "reserved");
    assert_eq!(cur_uses, 1);

    // 6. Confirm manual payment ($98.00 = 9800 minor) -> transitions coupon redemption to 'committed'
    let manual_pay_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/orders/{order_id}/payments/manual-confirm"
                ))
                .header("authorization", format!("Bearer {}", m.owner_token))
                .header("idempotency-key", "idem-manual-pay-p3-01")
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": payment_intent_id,
                        "amount": { "amount_minor": 9_800, "currency": "USD" },
                        "evidence_reference": "BANK-WIRE-P3-001"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(manual_pay_resp.status(), StatusCode::OK);

    let (committed_status,): (String,) = sqlx::query_as(
        "SELECT status FROM coupon_redemptions WHERE store_id = $1 AND order_id = $2",
    )
    .bind(m.store_id.as_uuid())
    .bind(Uuid::parse_str(&order_id).unwrap())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(committed_status, "committed");

    // 7. Partial refund awareness: attempting to refund $100.00 (pre-discount subtotal) fails with 409 REFUND_EXCEEDS_CAPTURED_AMOUNT,
    //    while refunding $40.00 succeeds and leaves order in 'partially_refunded'
    let over_refund = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/orders/{order_id}/refunds"))
                .header("authorization", format!("Bearer {}", m.owner_token))
                .header("idempotency-key", "idem-over-refund-p3-01")
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": payment_intent_id,
                        "amount": { "amount_minor": 10_000, "currency": "USD" },
                        "reason": "Attempt pre-discount refund"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(over_refund.status(), StatusCode::CONFLICT);

    let valid_partial_refund = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/orders/{order_id}/refunds"))
                .header("authorization", format!("Bearer {}", m.owner_token))
                .header("idempotency-key", "idem-valid-refund-p3-01")
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": payment_intent_id,
                        "amount": { "amount_minor": 4_000, "currency": "USD" },
                        "reason": "Partial line refund"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(valid_partial_refund.status(), StatusCode::CREATED);

    state.pool.close().await;
}

#[tokio::test]
async fn concurrent_2_buyers_1_coupon_race_verified() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());
    let m = seed_store_with_product_tax_and_shipping(&state, CurrencyCode::USD, 10_000, 20).await;

    // Create single-use coupon `LASTONE` (`max_uses: 1`)
    let promo_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/promotions")
                .header("authorization", format!("Bearer {}", m.owner_token))
                .header("idempotency-key", "idem-promo-lastone-01")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "code": "LASTONE",
                        "name": "Last 1 Coupon Race",
                        "status": "active",
                        "priority": 10,
                        "stacking_policy": "exclusive",
                        "is_automatic": false,
                        "discount_type": "fixed_amount_minor",
                        "discount_value": 2500,
                        "currency": "USD",
                        "coupons": [{
                            "code": "LASTONE",
                            "max_uses": 1,
                            "max_uses_per_customer": 1
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(promo_resp.status(), StatusCode::CREATED);

    // Prepare 2 independent buyers, each with a cart + applied 'LASTONE' coupon + quoted checkout
    let mut checkouts = Vec::new();
    for idx in 0..2 {
        let c_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/storefront/carts")
                    .header("x-ferqora-publishable-key", &m.publishable_key)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"currency":"USD"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        let c_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(c_resp.into_body(), 8192)
                .await
                .unwrap(),
        )
        .unwrap();
        let cid = c_json["id"].as_str().unwrap().to_string();
        let ctok = c_json["cart_access_token"].as_str().unwrap().to_string();

        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/storefront/carts/{cid}/lines"))
                    .header("x-ferqora-publishable-key", &m.publishable_key)
                    .header("x-ferqora-cart-token", &ctok)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "variant_id": m.variant_id,
                            "quantity": 1,
                            "expected_version": 1
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();

        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/storefront/carts/{cid}/coupons"))
                    .header("x-ferqora-publishable-key", &m.publishable_key)
                    .header("x-ferqora-cart-token", &ctok)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"code":"LASTONE"}"#))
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
                    .header("x-ferqora-publishable-key", &m.publishable_key)
                    .header("x-ferqora-cart-token", &ctok)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "cart_id": cid,
                            "customer_email": format!("racer-{idx}@example.com"),
                            "shipping_address": {
                                "recipient_name": "Racer",
                                "line1": "1 Race Way",
                                "city": "Austin",
                                "postal_code": "78701",
                                "country_code": "US"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let q_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(q_resp.into_body(), 8192)
                .await
                .unwrap(),
        )
        .unwrap();
        checkouts.push((
            q_json["id"].as_str().unwrap().to_string(),
            q_json["quote_fingerprint"].as_str().unwrap().to_string(),
            ctok,
        ));
    }

    // Race both buyers simultaneously on confirm_checkout!
    let app1 = app.clone();
    let pk1 = m.publishable_key.clone();
    let (co1, fp1, tok1) = checkouts[0].clone();
    let fut1 = async move {
        app1.oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/storefront/checkouts/{co1}/confirm"))
                .header("x-ferqora-publishable-key", pk1)
                .header("x-ferqora-cart-token", tok1)
                .header("idempotency-key", "idem-race-buyer-1")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "quote_fingerprint": fp1,
                        "payment_provider": "stripe_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
    };

    let app2 = app.clone();
    let pk2 = m.publishable_key.clone();
    let (co2, fp2, tok2) = checkouts[1].clone();
    let fut2 = async move {
        app2.oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/storefront/checkouts/{co2}/confirm"))
                .header("x-ferqora-publishable-key", pk2)
                .header("x-ferqora-cart-token", tok2)
                .header("idempotency-key", "idem-race-buyer-2")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "quote_fingerprint": fp2,
                        "payment_provider": "stripe_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
    };

    let (st1, st2) = tokio::join!(fut1, fut2);
    let statuses = [st1, st2];
    let accepted_count = statuses
        .iter()
        .filter(|&&s| s == StatusCode::ACCEPTED)
        .count();
    let conflict_count = statuses
        .iter()
        .filter(|&&s| s == StatusCode::CONFLICT)
        .count();

    assert_eq!(accepted_count, 1, "expected 1 winner, got {statuses:?}");
    assert_eq!(conflict_count, 1, "expected 1 409 loser, got {statuses:?}");

    let (cur_uses,): (i32,) = sqlx::query_as(
        "SELECT current_uses FROM coupon_codes WHERE store_id = $1 AND code = 'LASTONE'",
    )
    .bind(m.store_id.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(cur_uses, 1);

    state.pool.close().await;
}

#[tokio::test]
async fn concurrent_10_buyers_3_coupons_and_reservation_lifecycle_verified() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());
    let m = seed_store_with_product_tax_and_shipping(&state, CurrencyCode::USD, 10_000, 100).await;
    let scope = StoreScopeGuard::new(m.store_id);

    // Create coupon `FLASH3` with `max_uses: 3`
    let promo_resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/promotions")
                .header("authorization", format!("Bearer {}", m.owner_token))
                .header("idempotency-key", "idem-promo-flash3-01")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "code": "FLASH3",
                        "name": "Flash 3 Uses",
                        "status": "active",
                        "priority": 10,
                        "stacking_policy": "combinable",
                        "is_automatic": false,
                        "discount_type": "fixed_amount_minor",
                        "discount_value": 1500,
                        "currency": "USD",
                        "coupons": [{
                            "code": "FLASH3",
                            "max_uses": 3,
                            "max_uses_per_customer": 1
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let promo_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(promo_resp.into_body(), 8192)
            .await
            .unwrap(),
    )
    .unwrap();
    let coupon_id = Uuid::parse_str(promo_json["coupons"][0]["id"].as_str().unwrap()).unwrap();

    // Seed 10 order headers so each concurrent reservation binds to a real order_id
    let (channel_id,): (Uuid,) =
        sqlx::query_as("SELECT id FROM sales_channels WHERE store_id = $1 LIMIT 1")
            .bind(m.store_id.as_uuid())
            .fetch_one(&state.pool)
            .await
            .unwrap();

    let mut order_ids = Vec::with_capacity(10);
    for idx in 0..10 {
        let oid = OrderId::new();
        sqlx::query(
            r#"
            INSERT INTO orders (
                id, store_id, channel_id, customer_email, order_number, currency,
                subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor,
                order_status, payment_status, fulfillment_status
            ) VALUES ($1, $2, $3, $4, $5, 'USD', 10000, 1500, 0, 0, 8500, 'placed', 'pending', 'unfulfilled')
            "#,
        )
        .bind(oid.as_uuid())
        .bind(m.store_id.as_uuid())
        .bind(channel_id)
        .bind(format!("flash-buyer-{idx}@example.com"))
        .bind(format!("FQ-FL3-{idx:02}"))
        .execute(&state.pool)
        .await
        .unwrap();
        order_ids.push(oid);
    }

    // Spawn 10 concurrent coupon reservations against `max_uses = 3`
    let mut handles = Vec::with_capacity(10);
    for (idx, oid) in order_ids.iter().copied().enumerate() {
        let pool = state.pool.clone();
        handles.push(tokio::spawn(async move {
            let mut tx = pool.begin().await.unwrap();
            let email = format!("flash-buyer-{idx}@example.com");
            let idem = format!("idem-flash3-buyer-{idx}");
            let res = PgPromotionRepository::reserve_coupon_in_tx(
                &mut tx,
                scope,
                coupon_id,
                Some(Uuid::new_v4()),
                Some(oid),
                None,
                Some(&email),
                Money::new(1_500, CurrencyCode::USD).unwrap(),
                &idem,
                15,
            )
            .await;
            if res.is_ok() {
                tx.commit().await.unwrap();
            }
            (oid, res)
        }));
    }

    let mut winners = Vec::new();
    let mut losers = 0;
    for h in handles {
        let (oid, res) = h.await.unwrap();
        match res {
            Ok(reservation) => winners.push((oid, reservation)),
            Err(_) => losers += 1,
        }
    }

    assert_eq!(winners.len(), 3, "expected exactly 3 winners out of 10");
    assert_eq!(losers, 7, "expected 7 losers out of 10");

    // Winner 0: Commit redemption on payment capture
    let mut tx0 = state.pool.begin().await.unwrap();
    let c_count =
        PgPromotionRepository::commit_redemptions_for_order_in_tx(&mut tx0, scope, winners[0].0)
            .await
            .unwrap();
    tx0.commit().await.unwrap();
    assert_eq!(c_count, 1);

    // Winner 1: Release redemption on payment failure -> frees 1 quota slot (current_uses: 3 -> 2)
    let mut tx1 = state.pool.begin().await.unwrap();
    let r_count = PgPromotionRepository::release_redemptions_for_order_in_tx(
        &mut tx1,
        scope,
        winners[1].0,
        "payment_failed",
        false,
    )
    .await
    .unwrap();
    tx1.commit().await.unwrap();
    assert_eq!(r_count, 1);

    // Winner 2: Expire reservation TTL and run sweep_expired_reservations -> frees 1 quota slot (current_uses: 2 -> 1),
    // while NEVER touching Winner 0's committed redemption!
    sqlx::query("UPDATE coupon_redemptions SET expires_at = $1 WHERE id = $2")
        .bind(Utc::now() - Duration::minutes(5))
        .bind(winners[2].1.id)
        .execute(&state.pool)
        .await
        .unwrap();

    let swept = PgPromotionRepository::sweep_expired_reservations(&state.pool, scope, Utc::now())
        .await
        .unwrap();
    assert_eq!(swept, 1);

    let (final_uses,): (i32,) =
        sqlx::query_as("SELECT current_uses FROM coupon_codes WHERE id = $1")
            .bind(coupon_id)
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(final_uses, 1);

    let (w0_status,): (String,) =
        sqlx::query_as("SELECT status FROM coupon_redemptions WHERE id = $1")
            .bind(winners[0].1.id)
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(w0_status, "committed");

    state.pool.close().await;
}
