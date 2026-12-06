//! Phase 3-09 — Full Commerce End-to-End Integration, Concurrency, Security & Performance Suite
//!
//! Covers P3-09-02 through P3-09-10 against real PostgreSQL 16 and the live Axum HTTP router:
//! 1. `p3_09_scenario_a_full_physical_lifecycle_via_http` (32-step HTTP lifecycle + snapshot immutability)
//! 2. `p3_09_scenario_b_c_e_f_vat_override_compound_tax_vnd_and_b2b_exemption` (VAT override, compound tax, VND, B2B exemption)
//! 3. `p3_09_scenario_d_digital_and_mixed_carts_and_fulfillment_guards` (Digital-only & Mixed carts + `DIGITAL_LINE_NOT_SHIPPABLE`)
//! 4. `p3_09_concurrency_inventory_coupons_refunds_and_webhooks` (10v3 stock race, 10v3 coupon race, refund cap race, webhook replay/out-of-order, quarantine return)
//! 5. `p3_09_security_guest_lookup_rate_limit_api_key_lifecycle_and_step_up_edge_cases` (429 rate limit, revoked/expired integration keys, step-up MFA edge cases)
//! 6. `p3_09_financial_conservation_property_sweep_and_performance_baseline` (Multi-currency/discount/tax conservation sweep + P3-09-10 latency baseline)

mod common;

use std::{collections::HashMap, sync::Arc, time::Instant};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_cart::{AddCartLineInput, ApplyCartCouponInput, PgCartRepository};
use ferqora_catalog::{CreateProductInput, CreateVariantInput, PgCatalogRepository};
use ferqora_checkout::{
    CheckoutAddress, CheckoutConfirmInput, CheckoutQuoteInput, PgCheckoutOrchestrator,
};
use ferqora_foundation::{
    sign_stripe_webhook_header, CurrencyCode, DomainError, LocationId, MigrationRunner, Money,
    RequestId, VariantId, LATEST_SCHEMA_VERSION,
};
use ferqora_identity::{PermissionScope, PgIdentityRepository, SystemRole};
use ferqora_inventory::{
    run_with_serialization_retry, AdjustInventoryInput, PgInventoryRepository,
};
use ferqora_orders::PgOrderRepository;
use ferqora_payment::{ManualPaymentConfirmInput, PgPaymentRepository};
use ferqora_pricing::{PricingContext, PricingEngine};
use ferqora_promotion::{
    CreateCouponCodeInput, CreatePromotionInput, EvaluationLine, PgPromotionRepository, Promotion,
    PromotionBenefit, PromotionCandidate, PromotionCondition, PromotionEngine,
    PromotionEvaluationContext, PromotionStackingPolicy, PromotionStatus,
};
use ferqora_shipping::{ShippingAddress, ShippingEngine, ShippingPackageLine, ShippingRateContext};
use ferqora_store::{PgStoreRepository, StoreScopeGuard};
use ferqora_tax::{
    TaxAuthorityLevel, TaxCalculationContext, TaxCatalogSnapshot, TaxClass, TaxEngine, TaxRegime,
    TaxRule, TaxTarget, TaxZone, TaxableLineInput,
};
use sqlx::PgPool;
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
    vars.insert(
        "FERQORA_STRIPE_WEBHOOK_SECRET".to_string(),
        "whsec_test_p309_secret_0123456789abcdef".to_string(),
    );
    vars.insert("FERQORA_DB_MAX_CONNECTIONS".to_string(), "32".to_string());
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

async fn assert_order_financial_conservation(pool: &PgPool, store_id: Uuid, order_id: Uuid) {
    type OrderFin = (bool, i64, i64, i64, i64, i64);
    let (tax_inc, sub, disc, ship, tax, total): OrderFin = sqlx::query_as(
        "SELECT tax_inclusive, subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor FROM orders WHERE store_id = $1 AND id = $2",
    )
    .bind(store_id)
    .bind(order_id)
    .fetch_one(pool)
    .await
    .unwrap();

    let (lines_sub, lines_disc, lines_tax, lines_tot): (i64, i64, i64, i64) = sqlx::query_as(
        r#"
        SELECT
            COALESCE(SUM(subtotal_amount_minor), 0)::bigint,
            COALESCE(SUM(discount_amount_minor), 0)::bigint,
            COALESCE(SUM(tax_amount_minor), 0)::bigint,
            COALESCE(SUM(total_amount_minor), 0)::bigint
          FROM order_lines
         WHERE store_id = $1 AND order_id = $2
        "#,
    )
    .bind(store_id)
    .bind(order_id)
    .fetch_one(pool)
    .await
    .unwrap();

    let (ship_lines_amt, ship_lines_disc): (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(amount_minor), 0)::bigint, COALESCE(SUM(discount_amount_minor), 0)::bigint FROM order_shipping_lines WHERE store_id = $1 AND order_id = $2",
    )
    .bind(store_id)
    .bind(order_id)
    .fetch_one(pool)
    .await
    .unwrap();

    let (tax_lines_sum,): (i64,) = sqlx::query_as(
        "SELECT COALESCE(SUM(tax_amount_minor), 0)::bigint FROM order_tax_lines WHERE store_id = $1 AND order_id = $2",
    )
    .bind(store_id)
    .bind(order_id)
    .fetch_one(pool)
    .await
    .unwrap();

    assert_eq!(
        lines_sub, sub,
        "order subtotal must equal SUM(order_lines.subtotal_amount_minor)"
    );
    assert_eq!(
        lines_disc + ship_lines_disc,
        disc,
        "order discount must equal line discounts + shipping discounts"
    );
    assert_eq!(
        ship_lines_amt, ship,
        "order shipping must equal SUM(order_shipping_lines.amount_minor)"
    );
    assert_eq!(
        tax_lines_sum, tax,
        "order tax must equal SUM(order_tax_lines.tax_amount_minor)"
    );
    if tax_inc {
        assert_eq!(total, sub + ship - disc);
        assert!(tax <= total);
    } else {
        assert_eq!(total, sub + ship + tax - disc);
        let ship_tax = tax - lines_tax;
        assert_eq!(total, lines_tot + (ship - ship_lines_disc) + ship_tax);
    }
}

async fn assert_inventory_conservation(pool: &PgPool, store_id: Uuid, variant_id: Uuid) {
    let rows: Vec<(i64, i64, i64, bool)> = sqlx::query_as(
        "SELECT on_hand, reserved, allocated, allow_backorder FROM inventory_balances WHERE store_id = $1 AND variant_id = $2",
    )
    .bind(store_id)
    .bind(variant_id)
    .fetch_all(pool)
    .await
    .unwrap();
    for (oh, res, alloc, bo) in rows {
        assert!(oh >= 0, "on_hand must be >= 0 (got {oh})");
        assert!(res >= 0, "reserved must be >= 0 (got {res})");
        assert!(alloc >= 0, "allocated must be >= 0 (got {alloc})");
        let avail = oh - res - alloc;
        if !bo {
            assert!(
                avail >= 0,
                "available ({avail}) = on_hand({oh}) - reserved({res}) - allocated({alloc}) must be >= 0"
            );
        }
    }
}

#[tokio::test]
async fn p3_09_scenario_a_full_physical_lifecycle_via_http() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());
    let suffix = Uuid::new_v4().simple().to_string();

    // 1. Create Store, API Keys, Owner Staff Session & Customer
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &format!("p309-scena-{}", &suffix[..8]),
        "P3-09 Scenario A Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let default_loc = default_location_id(&state.pool, store_id.as_uuid()).await;

    let pk_tok = format!("pk_scena_{suffix}");
    PgIdentityRepository::create_api_key(
        &state.pool,
        store_id,
        "Storefront",
        &pk_tok,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();

    let owner_tok = format!("adm_scena_{suffix}");
    let (_, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("owner-scena-{suffix}@ferqora.test"),
        SystemRole::Owner,
        &owner_tok,
        true,
        true,
    )
    .await
    .unwrap();

    let customer_id = Uuid::new_v4();
    let customer_email = format!("buyer-a-{suffix}@ferqora.test");
    sqlx::query("INSERT INTO customers (id, store_id, email, first_name, last_name) VALUES ($1, $2, $3, 'Jane', 'Doe')")
        .bind(customer_id)
        .bind(store_id.as_uuid())
        .bind(&customer_email)
        .execute(&state.pool)
        .await
        .unwrap();

    // 2. Create Product & Variant via Admin HTTP API
    let sku = format!("SKU-SCENA-{}", &suffix[..8]);
    let prod_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/products")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-prod-a-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "title": "Alpine Shell Jacket",
                        "handle": format!("alpine-shell-{}", &suffix[..8]),
                        "description_html": "<p>Waterproof 3-layer shell</p>",
                        "status": "active",
                        "tax_class": "standard",
                        "variants": [{
                            "sku": sku,
                            "title": "Medium / Navy",
                            "price": { "amount_minor": 10000, "currency": "USD" },
                            "requires_shipping": true,
                            "track_inventory": true,
                            "allow_backorder": false,
                            "weight_grams": 600,
                            "shipping_class": "standard"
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
    let product_id = prod_json["id"].as_str().unwrap().to_string();
    let variant_id_str = prod_json["variants"][0]["id"].as_str().unwrap().to_string();
    let variant_uuid = Uuid::parse_str(&variant_id_str).unwrap();

    // 3. Configure Media, Attributes & Category via HTTP APIs
    let media_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/products/{product_id}/media"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "storage_key": format!("products/{product_id}/front.webp"),
                        "public_url": "https://cdn.ferqora.app/front.webp",
                        "mime_type": "image/webp",
                        "byte_size": 45000,
                        "width_px": 1200,
                        "height_px": 1200,
                        "alt_text": "Alpine Shell Front",
                        "sha256_hex": "a".repeat(64)
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(media_resp.status(), StatusCode::CREATED);

    let attr_def_id = Uuid::new_v4();
    sqlx::query("INSERT INTO attribute_definitions (id, store_id, code, name, value_type, filterable) VALUES ($1, $2, 'material', 'Material', 'text', true)")
        .bind(attr_def_id)
        .bind(store_id.as_uuid())
        .execute(&state.pool)
        .await
        .unwrap();
    let attr_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/api/v1/admin/products/{product_id}/attributes"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "attributes": [{ "attribute_id": attr_def_id, "value_text": "Gore-Tex 3L" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(attr_resp.status(), StatusCode::NO_CONTENT);

    let cat_id = Uuid::new_v4();
    sqlx::query("INSERT INTO categories (id, store_id, handle, name, position, active) VALUES ($1, $2, 'outerwear', 'Outerwear', 1, true)")
        .bind(cat_id)
        .bind(store_id.as_uuid())
        .execute(&state.pool)
        .await
        .unwrap();
    let cat_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/products/{product_id}/categories"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "category_ids": [cat_id] }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cat_resp.status(), StatusCode::NO_CONTENT);

    // 4. Volume Price List via HTTP ($100 -> $90 when qty >= 2)
    let pl_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/price-lists")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-pl-a-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "code": "bulk-2plus",
                        "name": "Buy 2+ Tier",
                        "priority": 50,
                        "active": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pl_resp.status(), StatusCode::CREATED);
    let pl_id = json_body(pl_resp).await["id"].as_str().unwrap().to_string();

    let pe_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/price-lists/{pl_id}/prices"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-pe-a-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": variant_id_str,
                        "currency": "USD",
                        "amount_minor": 9000,
                        "min_quantity": 2
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pe_resp.status(), StatusCode::CREATED);

    // 5. Configure Second Location & Multi-Location Stock (2 @ default-wh + 5 @ wh-west)
    let loc2_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/inventory/locations")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-loc2-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "code": "wh-west",
                        "name": "West Coast Hub",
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
    assert_eq!(loc2_resp.status(), StatusCode::CREATED);
    let loc2_id = json_body(loc2_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    for (loc, qty, tag) in [
        (default_loc.to_string(), 2, "w1"),
        (loc2_id.clone(), 5, "w2"),
    ] {
        let adj = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/inventory/adjustments")
                    .header("authorization", format!("Bearer {owner_tok}"))
                    .header("idempotency-key", format!("idem-adj-{tag}-{suffix}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "variant_id": variant_id_str,
                            "location_id": loc,
                            "quantity_delta": qty,
                            "reason": "Opening warehouse stock"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(adj.status(), StatusCode::OK);
    }

    // 6. Create 10% Coupon Promotion via HTTP
    let coupon_code = format!("ALPINE10{}", suffix[..4].to_uppercase());
    let promo_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/promotions")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-promo-a-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "code": coupon_code,
                        "name": "Alpine 10% Off",
                        "status": "active",
                        "priority": 10,
                        "stacking_policy": "exclusive",
                        "is_automatic": false,
                        "discount_type": "percentage_bps",
                        "discount_value": 1000,
                        "currency": "USD",
                        "min_subtotal_minor": 10000,
                        "min_quantity": 1,
                        "coupons": [{
                            "code": coupon_code,
                            "max_uses": 5,
                            "max_uses_per_customer": 2
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(promo_resp.status(), StatusCode::CREATED);

    // 7. Storefront Cart -> Add qty 3 (hits $90 volume tier -> $270 subtotal) -> Apply Coupon ($27 off -> $243 net)
    let cart_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/storefront/carts")
                .header("x-ferqora-publishable-key", &pk_tok)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"currency":"USD","locale":"en-US"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cart_resp.status(), StatusCode::CREATED);
    let cart_tok = cart_resp
        .headers()
        .get("x-ferqora-cart-token")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let cart_id = json_body(cart_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let add_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/storefront/carts/{cart_id}/lines"))
                .header("x-ferqora-publishable-key", &pk_tok)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": variant_id_str,
                        "quantity": 3,
                        "expected_version": 1
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(add_resp.status(), StatusCode::OK);
    let cart_after_add = json_body(add_resp).await;
    assert_eq!(
        cart_after_add["subtotal"]["amount_minor"].as_i64(),
        Some(27_000)
    );

    let cp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/storefront/carts/{cart_id}/coupons"))
                .header("x-ferqora-publishable-key", &pk_tok)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "code": coupon_code }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cp_resp.status(), StatusCode::OK);

    // 8. Quote Shipping Options via Storefront HTTP API
    let ship_addr = serde_json::json!({
        "recipient_name": "Jane Doe",
        "line1": "500 Congress Ave",
        "city": "Austin",
        "region_code": "TX",
        "postal_code": "78701",
        "country_code": "US"
    });
    let sq_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/storefront/shipping/quotes")
                .header("x-ferqora-publishable-key", &pk_tok)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "cart_id": cart_id,
                        "shipping_address": ship_addr
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sq_resp.status(), StatusCode::OK);
    let sq_json = json_body(sq_resp).await;
    let selected_method_id = sq_json["selected_quote"]["method_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        sq_json["net_shipping"]["amount_minor"].as_i64(),
        Some(1_000)
    );

    // 9. Create Authoritative Checkout Quote & Confirm (Stripe Payment)
    let quote_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/storefront/checkouts")
                .header("x-ferqora-publishable-key", &pk_tok)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "cart_id": cart_id,
                        "customer_email": customer_email,
                        "shipping_address": ship_addr,
                        "shipping_method_id": selected_method_id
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
    let quote_fp = quote_json["quote_fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    let grand_total = quote_json["grand_total"]["amount_minor"].as_i64().unwrap();
    assert_eq!(
        quote_json["subtotal"]["amount_minor"].as_i64(),
        Some(27_000)
    );
    assert_eq!(
        quote_json["discount_total"]["amount_minor"].as_i64(),
        Some(2_700)
    );
    assert_eq!(
        quote_json["shipping_total"]["amount_minor"].as_i64(),
        Some(1_000)
    );

    let conf_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/storefront/checkouts/{checkout_id}/confirm"
                ))
                .header("x-ferqora-publishable-key", &pk_tok)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("idempotency-key", format!("idem-chk-a-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "quote_fingerprint": quote_fp,
                        "payment_provider": "stripe_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conf_resp.status(), StatusCode::ACCEPTED);
    let conf_json = json_body(conf_resp).await;
    let order_id_str = conf_json["order_id"].as_str().unwrap().to_string();
    let order_uuid = Uuid::parse_str(&order_id_str).unwrap();
    let order_number = conf_json["order_number"].as_str().unwrap().to_string();
    let pi_id_str = conf_json["payment_intent_id"].as_str().unwrap().to_string();
    let guest_tok = conf_json["guest_lookup_token"]
        .as_str()
        .unwrap()
        .to_string();

    // 10. Guest Order Lookup succeeds
    let lu_resp = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/api/v1/storefront/orders/lookup?order_number={order_number}&token={guest_tok}"
            ))
            .header("x-ferqora-publishable-key", &pk_tok)
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lu_resp.status(), StatusCode::OK);
    let order_json = json_body(lu_resp).await;
    let order_line_id = order_json["lines"][0]["id"].as_str().unwrap().to_string();

    // 11. Signed Stripe Webhook (`payment_intent.succeeded`) -> Commits Stock & Coupon Redemption
    let (pi_ref, acct_ref): (Option<String>, String) = sqlx::query_as(
        "SELECT provider_intent_ref, provider_account_ref FROM payment_intents WHERE id = $1",
    )
    .bind(Uuid::parse_str(&pi_id_str).unwrap())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    let wh_payload = serde_json::json!({
        "id": format!("evt_scena_{suffix}"),
        "account": acct_ref,
        "type": "payment_intent.succeeded",
        "data": {
            "object": {
                "id": pi_ref.unwrap(),
                "amount": grand_total,
                "currency": "USD",
                "status": "succeeded",
                "metadata": {
                    "store_id": store_id.to_string(),
                    "order_id": order_id_str,
                    "payment_intent_id": pi_id_str
                }
            }
        }
    })
    .to_string();
    let sig_header = sign_stripe_webhook_header(
        state
            .config
            .stripe_webhook_secret
            .expose_secret()
            .as_bytes(),
        chrono::Utc::now().timestamp(),
        wh_payload.as_bytes(),
    );
    let wh_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("stripe-signature", sig_header)
                .header("content-type", "application/json")
                .body(Body::from(wh_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wh_resp.status(), StatusCode::OK);

    // Assert financial conservation & committed coupon redemption & allocated stock (3 units allocated at wh-west since single-location preference!)
    assert_order_financial_conservation(&state.pool, store_id.as_uuid(), order_uuid).await;
    assert_inventory_conservation(&state.pool, store_id.as_uuid(), variant_uuid).await;

    let (redemption_status,): (String,) = sqlx::query_as(
        "SELECT status FROM coupon_redemptions WHERE store_id = $1 AND order_id = $2",
    )
    .bind(store_id.as_uuid())
    .bind(order_uuid)
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(redemption_status, "committed");

    // 12. Fulfillment -> Shipment -> Delivered via Admin HTTP APIs
    // Single-location allocation preference picked wh-west (5 units >= 3 requested)
    let ful_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/fulfillments")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-ful-a-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "order_id": order_id_str,
                        "location_id": loc2_id,
                        "lines": [{ "order_line_id": order_line_id, "quantity": 3 }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ful_resp.status(), StatusCode::CREATED);
    let ful_id = json_body(ful_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let shp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/fulfillments/{ful_id}/shipments"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-shp-a-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "carrier": "UPS",
                        "tracking_number": format!("1Z-SCENA-{suffix}"),
                        "lines": []
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(shp_resp.status(), StatusCode::CREATED);
    let shp_id = json_body(shp_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Update shipment -> delivered
    let deliv_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri(format!(
                    "/api/v1/admin/fulfillments/{ful_id}/shipments/{shp_id}"
                ))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"status":"delivered","expected_version":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deliv_resp.status(), StatusCode::OK);
    assert_eq!(
        json_body(deliv_resp).await["status"].as_str(),
        Some("delivered")
    );

    // Verify wh-west stock deducted exactly once: 5 -> 2 on_hand, 0 allocated
    let (oh_west, alloc_west): (i64, i64) = sqlx::query_as(
        "SELECT on_hand, allocated FROM inventory_balances WHERE store_id = $1 AND variant_id = $2 AND location_id = $3",
    )
    .bind(store_id.as_uuid())
    .bind(variant_uuid)
    .bind(Uuid::parse_str(&loc2_id).unwrap())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!((oh_west, alloc_west), (2, 0));

    // 13. Partial Return (1 of 3 units) -> Approve -> Receive -> Inspect(restock) -> Partial Refund -> Reconcile Succeeded
    let ret_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/returns")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-ret-a-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "order_id": order_id_str,
                        "reason": "Too large for recipient",
                        "resolution_type": "refund",
                        "lines": [{
                            "order_line_id": order_line_id,
                            "quantity": 1,
                            "location_id": loc2_id
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ret_resp.status(), StatusCode::CREATED);
    let ret_json = json_body(ret_resp).await;
    let ret_id = ret_json["id"].as_str().unwrap().to_string();
    let ret_line_id = ret_json["lines"][0]["id"].as_str().unwrap().to_string();

    for (status, ver) in [("approved", 1), ("received", 2)] {
        let u = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(format!("/api/v1/admin/returns/{ret_id}"))
                    .header("authorization", format!("Bearer {owner_tok}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "status": status, "expected_version": ver })
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(u.status(), StatusCode::OK);
    }

    let insp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/returns/{ret_id}/inspect"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "return_line_id": ret_line_id,
                        "item_condition": "unopened",
                        "disposition": "restock"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(insp.status(), StatusCode::OK);

    // Stock at wh-west restocked 2 -> 3
    let (oh_after_restock,): (i64,) = sqlx::query_as(
        "SELECT on_hand FROM inventory_balances WHERE store_id = $1 AND variant_id = $2 AND location_id = $3",
    )
    .bind(store_id.as_uuid())
    .bind(variant_uuid)
    .bind(Uuid::parse_str(&loc2_id).unwrap())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(oh_after_restock, 3);

    let ref_req = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/returns/{ret_id}/refund"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-rref-a-{suffix}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"reason":"Partial return 1/3 units"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ref_req.status(), StatusCode::ACCEPTED);
    let ref_id = json_body(ref_req).await["id"].as_str().unwrap().to_string();

    let rec = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/refunds/{ref_id}/reconcile"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-rec-a-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "succeeded": true,
                        "provider_refund_ref": format!("re_scena_{suffix}")
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rec.status(), StatusCode::OK);
    assert_eq!(json_body(rec).await["status"].as_str(), Some("succeeded"));

    // 14. Historical Order Snapshot Immutability: mutate live price & tax rule and verify historical order unchanged!
    sqlx::query("UPDATE prices SET amount_minor = 99999 WHERE store_id = $1 AND variant_id = $2")
        .bind(store_id.as_uuid())
        .bind(variant_uuid)
        .execute(&state.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE tax_rules SET rate_bps = 2500 WHERE store_id = $1")
        .bind(store_id.as_uuid())
        .execute(&state.pool)
        .await
        .unwrap();

    let ord_final = app
        .clone()
        .oneshot(
            Request::get(format!("/api/v1/admin/orders/{order_id_str}"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ord_final.status(), StatusCode::OK);
    let ord_final_json = json_body(ord_final).await;
    assert_eq!(
        ord_final_json["total"]["amount_minor"].as_i64(),
        Some(grand_total)
    );
    assert_eq!(
        ord_final_json["payment_status"].as_str(),
        Some("partially_refunded")
    );
    assert_eq!(
        ord_final_json["fulfillment_status"].as_str(),
        Some("fulfilled")
    );
    assert_inventory_conservation(&state.pool, store_id.as_uuid(), variant_uuid).await;
}

#[tokio::test]
async fn p3_09_scenario_b_c_e_f_vat_override_compound_tax_vnd_and_b2b_exemption() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());
    let suffix = Uuid::new_v4().simple().to_string();

    // -------------------------------------------------------------------------
    // Scenarios B (DE Inclusive VAT Override), C (CA+QC Compound Tax), F (B2B Exemption)
    // -------------------------------------------------------------------------
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &format!("p309-bcf-{}", &suffix[..8]),
        "P3-09 Multi-Tax Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let scope = StoreScopeGuard::new(store_id);
    let loc = default_location_id(&state.pool, store_id.as_uuid()).await;

    let pk_tok = format!("pk_bcf_{suffix}");
    PgIdentityRepository::create_api_key(
        &state.pool,
        store_id,
        "SF",
        &pk_tok,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();
    let owner_tok = format!("adm_bcf_{suffix}");
    let (owner_user, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("owner-bcf-{suffix}@ferqora.test"),
        SystemRole::Owner,
        &owner_tok,
        true,
        true,
    )
    .await
    .unwrap();

    // Create product ($119.00 gross / $100.00 net in DE 19% VAT)
    let mut tx = state.pool.begin().await.unwrap();
    let prod = PgCatalogRepository::create_product_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateProductInput {
            title: "Precision Meter".to_string(),
            handle: format!("meter-{}", &suffix[..8]),
            description_html: None,
            status: "active".to_string(),
            tax_class: "standard".to_string(),
            variants: vec![CreateVariantInput {
                sku: format!("SKU-BCF-{}", &suffix[..8]),
                title: "Pro".to_string(),
                price: Money::new(11_900, CurrencyCode::USD).unwrap(),
                requires_shipping: true,
                track_inventory: true,
                allow_backorder: false,
                weight_grams: 300,
                length_mm: None,
                width_mm: None,
                height_mm: None,
                shipping_class: "standard".to_string(),
            }],
        },
    )
    .await
    .unwrap();
    let var_id = prod.variants[0].id;
    PgInventoryRepository::adjust_stock_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &AdjustInventoryInput {
            variant_id: var_id,
            location_id: Some(loc),
            quantity_delta: 20,
            reason: "Seed".to_string(),
            reason_code: None,
            idempotency_key: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Configure Shipping Zone for DE + CA via HTTP
    let sz_r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/shipping/zones")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-sz-bcf-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"name":"DE+CA","country_codes":["DE","CA"],"region_codes":[],"postal_prefixes":[],"priority":5,"is_fallback":false,"active":true}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sz_r.status(), StatusCode::CREATED);
    let sz_id = json_body(sz_r).await["id"].as_str().unwrap().to_string();

    let sm_r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/shipping/methods")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-sm-bcf-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "zone_id": sz_id,
                        "code": "intl-std",
                        "name": "International Standard",
                        "carrier_code": "DHL",
                        "tax_class": "standard",
                        "active": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sm_r.status(), StatusCode::CREATED);
    let sm_id = json_body(sm_r).await["id"].as_str().unwrap().to_string();

    let sr_r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/shipping/rates")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-sr-bcf-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "method_id": sm_id,
                        "currency": "USD",
                        "rate_type": "flat",
                        "amount_minor": 1190,
                        "active": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sr_r.status(), StatusCode::CREATED);

    // Scenario B: DE tax zone with tax_inclusive_override = true (19% inclusive VAT)
    let tz_de = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/tax/zones")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-tzde-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"name":"Germany VAT","country_code":"DE","jurisdiction_code":"DE","authority_level":"country","tax_regime":"vat","tax_inclusive_override":true,"priority":5,"active":true}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tz_de.status(), StatusCode::CREATED);
    let tz_de_id = json_body(tz_de).await["id"].as_str().unwrap().to_string();

    let tr_de = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/tax/rules")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-trde-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "tax_zone_id": tz_de_id,
                        "name": "DE MwSt 19%",
                        "tax_class": "standard",
                        "rate_bps": 1900,
                        "tax_target": "both",
                        "priority": 10,
                        "calculation_order": 0,
                        "compound": false,
                        "active": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tr_de.status(), StatusCode::CREATED);

    // Checkout to DE -> verify checkout_sessions.tax_inclusive == true & zero double VAT!
    let cart_b =
        PgCartRepository::create_cart(&state.pool, scope, None, CurrencyCode::USD, "de-DE")
            .await
            .unwrap();
    let ctok_b = cart_b.cart_access_token.as_deref();
    PgCartRepository::add_or_increment_line(
        &state.pool,
        scope,
        cart_b.id,
        ctok_b,
        &AddCartLineInput {
            variant_id: var_id,
            quantity: 1,
            expected_version: 1,
        },
    )
    .await
    .unwrap();
    let quote_b = PgCheckoutOrchestrator::create_or_quote_checkout(
        &state.pool,
        scope,
        ctok_b,
        &CheckoutQuoteInput {
            cart_id: cart_b.id,
            customer_email: "de-buyer@ferqora.test".to_string(),
            shipping_address: Some(CheckoutAddress {
                recipient_name: "Hans".to_string(),
                company: None,
                line1: "Unter den Linden 1".to_string(),
                line2: None,
                city: "Berlin".to_string(),
                region_code: None,
                postal_code: "10117".to_string(),
                country_code: "DE".to_string(),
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
    // Gross 11900 + shipping 1190 = 13090 (NO double VAT added on top!)
    // Extracted VAT: 11900 - round(11900/1.19) = 1900; shipping VAT: 1190 - 1000 = 190 -> total tax = 2090!
    assert_eq!(quote_b.grand_total.amount_minor(), 13_090);
    assert_eq!(quote_b.tax_total.amount_minor(), 2_090);

    let (cs_tax_inc,): (bool,) = sqlx::query_as(
        "SELECT tax_inclusive FROM checkout_sessions WHERE store_id = $1 AND id = $2",
    )
    .bind(store_id.as_uuid())
    .bind(quote_b.id.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert!(
        cs_tax_inc,
        "checkout_sessions.tax_inclusive must persist zone override"
    );

    let (_, conf_b, _) = PgCheckoutOrchestrator::confirm_checkout(
        &state.pool,
        scope,
        quote_b.id,
        &format!("idem-scenb-{suffix}"),
        ctok_b,
        &CheckoutConfirmInput {
            quote_fingerprint: quote_b.quote_fingerprint,
            payment_provider: "manual_v1".to_string(),
            payment_method_type: None,
            return_url: None,
            require_3ds_action: false,
        },
    )
    .await
    .unwrap();
    assert_order_financial_conservation(&state.pool, store_id.as_uuid(), conf_b.order_id.as_uuid())
        .await;

    // Scenario F: B2B Exemption (Approved vs Expired) via HTTP
    let b2b_email = format!("b2b-exempt-{suffix}@corp.de");
    let b2b_cust_id = Uuid::new_v4();
    sqlx::query("INSERT INTO customers (id, store_id, email) VALUES ($1, $2, $3)")
        .bind(b2b_cust_id)
        .bind(store_id.as_uuid())
        .bind(&b2b_email)
        .execute(&state.pool)
        .await
        .unwrap();

    let ex_r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/tax/exemptions")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-ex-ok-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "customer_id": b2b_cust_id,
                        "customer_email": b2b_email,
                        "country_code": "DE",
                        "exemption_category": "b2b_reverse_charge",
                        "certificate_reference": "DE-VAT-998877665",
                        "status": "approved"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ex_r.status(), StatusCode::CREATED);
    let ex_id = Uuid::parse_str(json_body(ex_r).await["id"].as_str().unwrap()).unwrap();

    // Expired exemption for another customer must NOT waive tax
    let exp_email = format!("b2b-expired-{suffix}@corp.de");
    let ex_exp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/tax/exemptions")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-ex-exp-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "customer_email": exp_email,
                        "country_code": "DE",
                        "exemption_category": "b2b_reverse_charge",
                        "certificate_reference": "DE-VAT-EXPIRED",
                        "validation_status": "approved",
                        "starts_at": "2020-01-01T00:00:00Z",
                        "expires_at": "2021-01-01T00:00:00Z"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ex_exp.status(), StatusCode::CREATED);

    // Approved B2B buyer -> tax_total == 0, exemption_id stored on order_tax_lines
    let cart_f =
        PgCartRepository::create_cart(&state.pool, scope, None, CurrencyCode::USD, "de-DE")
            .await
            .unwrap();
    let ctok_f = cart_f.cart_access_token.as_deref();
    PgCartRepository::add_or_increment_line(
        &state.pool,
        scope,
        cart_f.id,
        ctok_f,
        &AddCartLineInput {
            variant_id: var_id,
            quantity: 1,
            expected_version: 1,
        },
    )
    .await
    .unwrap();
    let quote_f = PgCheckoutOrchestrator::create_or_quote_checkout(
        &state.pool,
        scope,
        ctok_f,
        &CheckoutQuoteInput {
            cart_id: cart_f.id,
            customer_email: b2b_email,
            shipping_address: Some(CheckoutAddress {
                recipient_name: "GmbH".to_string(),
                company: Some("Acme GmbH".to_string()),
                line1: "Strasse 1".to_string(),
                line2: None,
                city: "Munich".to_string(),
                region_code: None,
                postal_code: "80331".to_string(),
                country_code: "DE".to_string(),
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
    assert_eq!(quote_f.tax_total.amount_minor(), 0);
    let (_, conf_f, _) = PgCheckoutOrchestrator::confirm_checkout(
        &state.pool,
        scope,
        quote_f.id,
        &format!("idem-scenf-{suffix}"),
        ctok_f,
        &CheckoutConfirmInput {
            quote_fingerprint: quote_f.quote_fingerprint,
            payment_provider: "manual_v1".to_string(),
            payment_method_type: None,
            return_url: None,
            require_3ds_action: false,
        },
    )
    .await
    .unwrap();
    let (ex_recorded,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM order_tax_lines WHERE store_id = $1 AND order_id = $2 AND exemption_id = $3",
    )
    .bind(store_id.as_uuid())
    .bind(conf_f.order_id.as_uuid())
    .bind(ex_id)
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert!(
        ex_recorded >= 1,
        "Approved B2B exemption_id must be snapshotted on order_tax_lines"
    );

    // Expired B2B buyer -> tax is NOT waived!
    let cart_f_exp =
        PgCartRepository::create_cart(&state.pool, scope, None, CurrencyCode::USD, "de-DE")
            .await
            .unwrap();
    let ctok_f_exp = cart_f_exp.cart_access_token.as_deref();
    PgCartRepository::add_or_increment_line(
        &state.pool,
        scope,
        cart_f_exp.id,
        ctok_f_exp,
        &AddCartLineInput {
            variant_id: var_id,
            quantity: 1,
            expected_version: 1,
        },
    )
    .await
    .unwrap();
    let quote_f_exp = PgCheckoutOrchestrator::create_or_quote_checkout(
        &state.pool,
        scope,
        ctok_f_exp,
        &CheckoutQuoteInput {
            cart_id: cart_f_exp.id,
            customer_email: exp_email,
            shipping_address: Some(CheckoutAddress {
                recipient_name: "Expired GmbH".to_string(),
                company: None,
                line1: "Strasse 2".to_string(),
                line2: None,
                city: "Munich".to_string(),
                region_code: None,
                postal_code: "80331".to_string(),
                country_code: "DE".to_string(),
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
    assert_eq!(quote_f_exp.tax_total.amount_minor(), 2_090);

    // Scenario E: Zero-Decimal Currency (VND) full lifecycle + refund ceiling
    let (vnd_store, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &format!("p309-vnd-{}", &suffix[..8]),
        "P3-09 VND Store",
        CurrencyCode::VND,
    )
    .await
    .unwrap();
    let vnd_scope = StoreScopeGuard::new(vnd_store);
    let vnd_loc = default_location_id(&state.pool, vnd_store.as_uuid()).await;
    let vnd_owner_tok = format!("adm_vnd_{suffix}");
    let (vnd_owner, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        vnd_store,
        &format!("vnd-{suffix}@ferqora.test"),
        SystemRole::Owner,
        &vnd_owner_tok,
        true,
        true,
    )
    .await
    .unwrap();
    let mut tx = state.pool.begin().await.unwrap();
    let vnd_prod = PgCatalogRepository::create_product_in_tx(
        &mut tx,
        vnd_scope,
        vnd_owner,
        RequestId::new(),
        &CreateProductInput {
            title: "Ca Phe Rang Xay".to_string(),
            handle: format!("caphe-{}", &suffix[..8]),
            description_html: None,
            status: "active".to_string(),
            tax_class: "standard".to_string(),
            variants: vec![CreateVariantInput {
                sku: format!("VND-{}", &suffix[..8]),
                title: "500g".to_string(),
                price: Money::new(250_000, CurrencyCode::VND).unwrap(),
                requires_shipping: true,
                track_inventory: true,
                allow_backorder: false,
                weight_grams: 500,
                length_mm: None,
                width_mm: None,
                height_mm: None,
                shipping_class: "standard".to_string(),
            }],
        },
    )
    .await
    .unwrap();
    let vnd_var = vnd_prod.variants[0].id;
    PgInventoryRepository::adjust_stock_in_tx(
        &mut tx,
        vnd_scope,
        vnd_owner,
        RequestId::new(),
        &AdjustInventoryInput {
            variant_id: vnd_var,
            location_id: Some(vnd_loc),
            quantity_delta: 10,
            reason: "Seed VND".to_string(),
            reason_code: None,
            idempotency_key: None,
        },
    )
    .await
    .unwrap();
    // Seed VN 10% VAT rule
    let tz_vn = ferqora_tax::PgTaxRepository::create_zone_in_tx(
        &mut tx,
        vnd_scope,
        vnd_owner,
        RequestId::new(),
        &ferqora_tax::CreateTaxZoneInput {
            name: "Vietnam VAT".to_string(),
            country_code: "VN".to_string(),
            region_code: None,
            postal_prefix: None,
            jurisdiction_code: Some("VN".to_string()),
            authority_level: "country".to_string(),
            tax_regime: "vat".to_string(),
            tax_inclusive_override: Some(false),
            priority: 10,
            active: true,
        },
    )
    .await
    .unwrap();
    ferqora_tax::PgTaxRepository::create_rule_in_tx(
        &mut tx,
        vnd_scope,
        vnd_owner,
        RequestId::new(),
        &ferqora_tax::CreateTaxRuleInput {
            tax_zone_id: tz_vn.id,
            name: "VN VAT 10%".to_string(),
            tax_class: "standard".to_string(),
            rate_bps: 1000,
            tax_target: "merchandise".to_string(),
            priority: 10,
            calculation_order: 0,
            compound: false,
            starts_at: None,
            ends_at: None,
            active: true,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let cart_v =
        PgCartRepository::create_cart(&state.pool, vnd_scope, None, CurrencyCode::VND, "vi-VN")
            .await
            .unwrap();
    let ctok_v = cart_v.cart_access_token.as_deref();
    PgCartRepository::add_or_increment_line(
        &state.pool,
        vnd_scope,
        cart_v.id,
        ctok_v,
        &AddCartLineInput {
            variant_id: vnd_var,
            quantity: 2,
            expected_version: 1,
        },
    )
    .await
    .unwrap();
    let quote_v = PgCheckoutOrchestrator::create_or_quote_checkout(
        &state.pool,
        vnd_scope,
        ctok_v,
        &CheckoutQuoteInput {
            cart_id: cart_v.id,
            customer_email: "minh@ferqora.vn".to_string(),
            shipping_address: Some(CheckoutAddress {
                recipient_name: "Minh".to_string(),
                company: None,
                line1: "1 Le Loi".to_string(),
                line2: None,
                city: "Ho Chi Minh City".to_string(),
                region_code: Some("SG".to_string()),
                postal_code: "700000".to_string(),
                country_code: "VN".to_string(),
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
    // 2 * 250_000 = 500_000 subtotal + 50_000 (10% VAT) + 30_000 (default VN flat shipping) = 580_000 VND
    assert_eq!(quote_v.subtotal.amount_minor(), 500_000);
    assert_eq!(quote_v.tax_total.amount_minor(), 50_000);
    assert_eq!(quote_v.shipping_total.amount_minor(), 30_000);
    assert_eq!(quote_v.grand_total.amount_minor(), 580_000);

    let (_, conf_v, _) = PgCheckoutOrchestrator::confirm_checkout(
        &state.pool,
        vnd_scope,
        quote_v.id,
        &format!("idem-vnd-{suffix}"),
        ctok_v,
        &CheckoutConfirmInput {
            quote_fingerprint: quote_v.quote_fingerprint,
            payment_provider: "manual_v1".to_string(),
            payment_method_type: None,
            return_url: None,
            require_3ds_action: false,
        },
    )
    .await
    .unwrap();
    assert_order_financial_conservation(
        &state.pool,
        vnd_store.as_uuid(),
        conf_v.order_id.as_uuid(),
    )
    .await;

    // Confirm manual payment via HTTP, then verify partial refund works & exceeding ceiling fails 409
    let mp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/admin/orders/{}/payments/manual-confirm",
                    conf_v.order_id
                ))
                .header("authorization", format!("Bearer {vnd_owner_tok}"))
                .header("idempotency-key", format!("idem-vnd-mp-{suffix}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": conf_v.payment_intent_id,
                        "amount": { "amount_minor": 580000, "currency": "VND" },
                        "evidence_reference": "VCB-P309-001"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mp.status(), StatusCode::OK);

    let ref_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/orders/{}/refunds", conf_v.order_id))
                .header("authorization", format!("Bearer {vnd_owner_tok}"))
                .header("idempotency-key", format!("idem-vnd-r1-{suffix}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": conf_v.payment_intent_id,
                        "amount": { "amount_minor": 300000, "currency": "VND" },
                        "reason": "Partial VND refund"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ref_ok.status(), StatusCode::CREATED);

    let ref_over = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/orders/{}/refunds", conf_v.order_id))
                .header("authorization", format!("Bearer {vnd_owner_tok}"))
                .header("idempotency-key", format!("idem-vnd-r2-{suffix}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": conf_v.payment_intent_id,
                        "amount": { "amount_minor": 280001, "currency": "VND" },
                        "reason": "Exceeds captured ceiling by 1 VND"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ref_over.status(), StatusCode::CONFLICT);
    assert_eq!(
        json_body(ref_over).await["code"].as_str(),
        Some("REFUND_EXCEEDS_CAPTURED_AMOUNT")
    );
}

#[tokio::test]
async fn p3_09_scenario_d_digital_and_mixed_carts_and_fulfillment_guards() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());
    let suffix = Uuid::new_v4().simple().to_string();

    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &format!("p309-dig-{}", &suffix[..8]),
        "P3-09 Digital & Mixed Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let scope = StoreScopeGuard::new(store_id);
    let loc = default_location_id(&state.pool, store_id.as_uuid()).await;
    let owner_tok = format!("adm_dig_{suffix}");
    let (owner_user, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("owner-dig-{suffix}@ferqora.test"),
        SystemRole::Owner,
        &owner_tok,
        true,
        true,
    )
    .await
    .unwrap();

    // Create 1 Digital Product (requires_shipping = false, track_inventory = false, on_hand = 0)
    // and 1 Physical Product (requires_shipping = true, track_inventory = true, on_hand = 5)
    let mut tx = state.pool.begin().await.unwrap();
    let dig_prod = PgCatalogRepository::create_product_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateProductInput {
            title: "Rust Architecture E-Book".to_string(),
            handle: format!("ebook-{}", &suffix[..8]),
            description_html: None,
            status: "active".to_string(),
            tax_class: "zero".to_string(),
            variants: vec![CreateVariantInput {
                sku: format!("DIG-{}", &suffix[..8]),
                title: "PDF License".to_string(),
                price: Money::new(3_500, CurrencyCode::USD).unwrap(),
                requires_shipping: false,
                track_inventory: false,
                allow_backorder: false,
                weight_grams: 0,
                length_mm: None,
                width_mm: None,
                height_mm: None,
                shipping_class: "standard".to_string(),
            }],
        },
    )
    .await
    .unwrap();
    let dig_var = dig_prod.variants[0].id;

    let phys_prod = PgCatalogRepository::create_product_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateProductInput {
            title: "Hardcover Edition".to_string(),
            handle: format!("hardcover-{}", &suffix[..8]),
            description_html: None,
            status: "active".to_string(),
            tax_class: "standard".to_string(),
            variants: vec![CreateVariantInput {
                sku: format!("PHYS-{}", &suffix[..8]),
                title: "Print".to_string(),
                price: Money::new(5_000, CurrencyCode::USD).unwrap(),
                requires_shipping: true,
                track_inventory: true,
                allow_backorder: false,
                weight_grams: 800,
                length_mm: None,
                width_mm: None,
                height_mm: None,
                shipping_class: "standard".to_string(),
            }],
        },
    )
    .await
    .unwrap();
    let phys_var = phys_prod.variants[0].id;
    PgInventoryRepository::adjust_stock_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &AdjustInventoryInput {
            variant_id: phys_var,
            location_id: Some(loc),
            quantity_delta: 5,
            reason: "Seed print stock".to_string(),
            reason_code: None,
            idempotency_key: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Part 1: Digital-only cart (NO shipping address, NO inventory stock, ZERO shipping fee!)
    let cart_d =
        PgCartRepository::create_cart(&state.pool, scope, None, CurrencyCode::USD, "en-US")
            .await
            .unwrap();
    let ctok_d = cart_d.cart_access_token.as_deref();
    PgCartRepository::add_or_increment_line(
        &state.pool,
        scope,
        cart_d.id,
        ctok_d,
        &AddCartLineInput {
            variant_id: dig_var,
            quantity: 1,
            expected_version: 1,
        },
    )
    .await
    .unwrap();
    let quote_d = PgCheckoutOrchestrator::create_or_quote_checkout(
        &state.pool,
        scope,
        ctok_d,
        &CheckoutQuoteInput {
            cart_id: cart_d.id,
            customer_email: "digital@ferqora.test".to_string(),
            shipping_address: None,
            billing_address: Some(CheckoutAddress {
                recipient_name: "Digital Reader".to_string(),
                company: None,
                line1: "1 Cloud Way".to_string(),
                line2: None,
                city: "Austin".to_string(),
                region_code: Some("TX".to_string()),
                postal_code: "78701".to_string(),
                country_code: "US".to_string(),
                phone: None,
                ..Default::default()
            }),
            shipping_method_id: None,
            fx_quote_id: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(quote_d.shipping_total.amount_minor(), 0);
    assert_eq!(quote_d.tax_total.amount_minor(), 0); // zero tax_class
    assert_eq!(quote_d.grand_total.amount_minor(), 3_500);

    let (_, conf_d, _) = PgCheckoutOrchestrator::confirm_checkout(
        &state.pool,
        scope,
        quote_d.id,
        &format!("idem-dig-only-{suffix}"),
        ctok_d,
        &CheckoutConfirmInput {
            quote_fingerprint: quote_d.quote_fingerprint,
            payment_provider: "manual_v1".to_string(),
            payment_method_type: None,
            return_url: None,
            require_3ds_action: false,
        },
    )
    .await
    .unwrap();
    // Verify ZERO warehouse reservations created for untracked digital item
    let (res_cnt,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM inventory_reservations WHERE store_id = $1 AND order_id = $2",
    )
    .bind(store_id.as_uuid())
    .bind(conf_d.order_id.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(res_cnt, 0);

    // Part 2: Mixed cart (1 physical + 1 digital)
    let cart_m =
        PgCartRepository::create_cart(&state.pool, scope, None, CurrencyCode::USD, "en-US")
            .await
            .unwrap();
    let ctok_m = cart_m.cart_access_token.as_deref();
    PgCartRepository::add_or_increment_line(
        &state.pool,
        scope,
        cart_m.id,
        ctok_m,
        &AddCartLineInput {
            variant_id: dig_var,
            quantity: 1,
            expected_version: 1,
        },
    )
    .await
    .unwrap();
    PgCartRepository::add_or_increment_line(
        &state.pool,
        scope,
        cart_m.id,
        ctok_m,
        &AddCartLineInput {
            variant_id: phys_var,
            quantity: 1,
            expected_version: 2,
        },
    )
    .await
    .unwrap();
    let quote_m = PgCheckoutOrchestrator::create_or_quote_checkout(
        &state.pool,
        scope,
        ctok_m,
        &CheckoutQuoteInput {
            cart_id: cart_m.id,
            customer_email: "mixed@ferqora.test".to_string(),
            shipping_address: Some(CheckoutAddress {
                recipient_name: "Mixed Buyer".to_string(),
                company: None,
                line1: "2 Paper St".to_string(),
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
    assert_eq!(quote_m.subtotal.amount_minor(), 8_500);
    assert_eq!(quote_m.shipping_total.amount_minor(), 1_000); // physical item requires shipping
                                                              // Tax only on standard physical ($50.00 * 8.88% = $4.44 = 444 minor), zero on digital ($35.00 * 0% = 0)
    assert_eq!(quote_m.tax_total.amount_minor(), 444);

    let (_, conf_m, _) = PgCheckoutOrchestrator::confirm_checkout(
        &state.pool,
        scope,
        quote_m.id,
        &format!("idem-mixed-{suffix}"),
        ctok_m,
        &CheckoutConfirmInput {
            quote_fingerprint: quote_m.quote_fingerprint,
            payment_provider: "manual_v1".to_string(),
            payment_method_type: None,
            return_url: None,
            require_3ds_action: false,
        },
    )
    .await
    .unwrap();

    // Confirm manual payment
    let mp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/admin/orders/{}/payments/manual-confirm",
                    conf_m.order_id
                ))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-mix-mp-{suffix}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": conf_m.payment_intent_id,
                        "amount": quote_m.grand_total,
                        "evidence_reference": "WIRE-MIX-01"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mp.status(), StatusCode::OK);

    let ord_m = PgOrderRepository::get_order_by_id(&state.pool, scope, conf_m.order_id)
        .await
        .unwrap();
    let dig_ol = ord_m
        .lines
        .iter()
        .find(|l| l.variant_id == Some(dig_var))
        .unwrap();
    let phys_ol = ord_m
        .lines
        .iter()
        .find(|l| l.variant_id == Some(phys_var))
        .unwrap();

    // Attempting to include the digital line in a physical warehouse fulfillment MUST fail with 409 DIGITAL_LINE_NOT_SHIPPABLE!
    let bad_ful = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/fulfillments")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-bad-digful-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "order_id": conf_m.order_id,
                        "location_id": loc,
                        "lines": [{ "order_line_id": dig_ol.id, "quantity": 1 }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_ful.status(), StatusCode::CONFLICT);
    assert_eq!(
        json_body(bad_ful).await["code"].as_str(),
        Some("DIGITAL_LINE_NOT_SHIPPABLE")
    );

    // Fulfilling & shipping ONLY the physical line transitions the mixed order cleanly to `fulfilled`!
    let ok_ful = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/admin/orders/{}/fulfillments",
                    conf_m.order_id
                ))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-ok-physful-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "location_id": loc,
                        "carrier": "USPS",
                        "tracking_number": format!("USPS-MIX-{suffix}"),
                        "lines": [{ "order_line_id": phys_ol.id, "quantity": 1 }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_ful.status(), StatusCode::CREATED);

    let ord_m_after = PgOrderRepository::get_order_by_id(&state.pool, scope, conf_m.order_id)
        .await
        .unwrap();
    assert_eq!(ord_m_after.fulfillment_status, "fulfilled");
}

#[tokio::test]
async fn p3_09_concurrency_inventory_coupons_refunds_and_webhooks() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());
    let suffix = Uuid::new_v4().simple().to_string();

    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &format!("p309-conc-{}", &suffix[..8]),
        "P3-09 Concurrency Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let scope = StoreScopeGuard::new(store_id);
    let loc = default_location_id(&state.pool, store_id.as_uuid()).await;
    let owner_tok = format!("adm_conc_{suffix}");
    let (owner_user, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("owner-conc-{suffix}@ferqora.test"),
        SystemRole::Owner,
        &owner_tok,
        true,
        true,
    )
    .await
    .unwrap();

    // Seed SKU #1 with exactly 3 units (for 10v3 stock race) and SKU #2 with 20 units (for 10v3 coupon race)
    let mut tx = state.pool.begin().await.unwrap();
    let p_stock = PgCatalogRepository::create_product_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateProductInput {
            title: "Limited Drop Sneaker".to_string(),
            handle: format!("drop-{}", &suffix[..8]),
            description_html: None,
            status: "active".to_string(),
            tax_class: "standard".to_string(),
            variants: vec![CreateVariantInput {
                sku: format!("DROP-{}", &suffix[..8]),
                title: "US 10".to_string(),
                price: Money::new(10_000, CurrencyCode::USD).unwrap(),
                requires_shipping: true,
                track_inventory: true,
                allow_backorder: false,
                weight_grams: 500,
                length_mm: None,
                width_mm: None,
                height_mm: None,
                shipping_class: "standard".to_string(),
            }],
        },
    )
    .await
    .unwrap();
    let var_stock = p_stock.variants[0].id;
    PgInventoryRepository::adjust_stock_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &AdjustInventoryInput {
            variant_id: var_stock,
            location_id: Some(loc),
            quantity_delta: 3,
            reason: "Limited drop 3 units".to_string(),
            reason_code: None,
            idempotency_key: None,
        },
    )
    .await
    .unwrap();

    let p_coup = PgCatalogRepository::create_product_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateProductInput {
            title: "Coupon Race Hoodie".to_string(),
            handle: format!("hoodie-{}", &suffix[..8]),
            description_html: None,
            status: "active".to_string(),
            tax_class: "standard".to_string(),
            variants: vec![CreateVariantInput {
                sku: format!("HOOD-{}", &suffix[..8]),
                title: "M".to_string(),
                price: Money::new(8_000, CurrencyCode::USD).unwrap(),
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
    let var_coup = p_coup.variants[0].id;
    PgInventoryRepository::adjust_stock_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &AdjustInventoryInput {
            variant_id: var_coup,
            location_id: Some(loc),
            quantity_delta: 25,
            reason: "Plentiful hoodie stock".to_string(),
            reason_code: None,
            idempotency_key: None,
        },
    )
    .await
    .unwrap();

    let race_code = format!("RACE3{}", suffix[..5].to_uppercase());
    PgPromotionRepository::create_promotion_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreatePromotionInput {
            code: race_code.clone(),
            name: "Limited 3-Use Coupon".to_string(),
            description: None,
            status: "active".to_string(),
            priority: 10,
            stacking_policy: "exclusive".to_string(),
            is_automatic: false,
            discount_type: "fixed_amount_minor".to_string(),
            discount_value: 1_000,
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
            coupons: vec![CreateCouponCodeInput {
                code: race_code.clone(),
                max_uses: Some(3),
                max_uses_per_customer: 1,
                starts_at: None,
                ends_at: None,
            }],
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // -------------------------------------------------------------------------
    // 1. 10 Concurrent Buyers Competing for 3 Inventory Units
    // -------------------------------------------------------------------------
    let mut stock_quotes = Vec::with_capacity(10);
    for i in 0..10 {
        let c = PgCartRepository::create_cart(&state.pool, scope, None, CurrencyCode::USD, "en-US")
            .await
            .unwrap();
        let ct = c.cart_access_token.clone();
        PgCartRepository::add_or_increment_line(
            &state.pool,
            scope,
            c.id,
            ct.as_deref(),
            &AddCartLineInput {
                variant_id: var_stock,
                quantity: 1,
                expected_version: 1,
            },
        )
        .await
        .unwrap();
        let q = PgCheckoutOrchestrator::create_or_quote_checkout(
            &state.pool,
            scope,
            ct.as_deref(),
            &CheckoutQuoteInput {
                cart_id: c.id,
                customer_email: format!("stock-race-{i}@ferqora.test"),
                shipping_address: Some(CheckoutAddress {
                    recipient_name: format!("Buyer {i}"),
                    company: None,
                    line1: "1 Race Way".to_string(),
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
        stock_quotes.push((
            q.id,
            q.quote_fingerprint,
            ct,
            format!("idem-srace-{i}-{suffix}"),
        ));
    }

    let barrier = Arc::new(tokio::sync::Barrier::new(10));
    let mut handles = Vec::new();
    for (qid, fp, ct, idem) in stock_quotes {
        let pool = state.pool.clone();
        let b = barrier.clone();
        handles.push(tokio::spawn(async move {
            b.wait().await;
            PgCheckoutOrchestrator::confirm_checkout(
                &pool,
                scope,
                qid,
                &idem,
                ct.as_deref(),
                &CheckoutConfirmInput {
                    quote_fingerprint: fp,
                    payment_provider: "stripe_v1".to_string(),
                    payment_method_type: None,
                    return_url: None,
                    require_3ds_action: false,
                },
            )
            .await
        }));
    }
    let mut stock_winners = Vec::new();
    let mut stock_losers = 0usize;
    for h in handles {
        match h.await.unwrap() {
            Ok((_, resp, _)) => stock_winners.push(resp),
            Err(_) => stock_losers += 1,
        }
    }
    assert_eq!(stock_winners.len(), 3, "Exactly 3 buyers must win 3 units");
    assert_eq!(
        stock_losers, 7,
        "Exactly 7 buyers must lose 10v3 stock race"
    );
    assert_inventory_conservation(&state.pool, store_id.as_uuid(), var_stock.as_uuid()).await;

    let (oh, res, alloc): (i64, i64, i64) = sqlx::query_as(
        "SELECT on_hand, reserved, allocated FROM inventory_balances WHERE store_id = $1 AND variant_id = $2",
    )
    .bind(store_id.as_uuid())
    .bind(var_stock.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!((oh, res, alloc, oh - res - alloc), (3, 3, 0, 0));

    // -------------------------------------------------------------------------
    // 2. 10 Concurrent Buyers Competing for 3 Coupon Redemptions
    // -------------------------------------------------------------------------
    let mut coupon_quotes = Vec::with_capacity(10);
    for i in 0..10 {
        let c = PgCartRepository::create_cart(&state.pool, scope, None, CurrencyCode::USD, "en-US")
            .await
            .unwrap();
        let ct = c.cart_access_token.clone();
        PgCartRepository::add_or_increment_line(
            &state.pool,
            scope,
            c.id,
            ct.as_deref(),
            &AddCartLineInput {
                variant_id: var_coup,
                quantity: 1,
                expected_version: 1,
            },
        )
        .await
        .unwrap();
        PgCartRepository::apply_coupon(
            &state.pool,
            scope,
            c.id,
            ct.as_deref(),
            &ApplyCartCouponInput {
                code: race_code.clone(),
                expected_version: Some(2),
            },
        )
        .await
        .unwrap();
        let q = PgCheckoutOrchestrator::create_or_quote_checkout(
            &state.pool,
            scope,
            ct.as_deref(),
            &CheckoutQuoteInput {
                cart_id: c.id,
                customer_email: format!("coup-race-{i}@ferqora.test"),
                shipping_address: Some(CheckoutAddress {
                    recipient_name: format!("Coupon Buyer {i}"),
                    company: None,
                    line1: "2 Race Way".to_string(),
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
        coupon_quotes.push((
            q.id,
            q.quote_fingerprint,
            ct,
            format!("idem-crace-{i}-{suffix}"),
        ));
    }

    let c_barrier = Arc::new(tokio::sync::Barrier::new(10));
    let mut c_handles = Vec::new();
    for (qid, fp, ct, idem) in coupon_quotes {
        let pool = state.pool.clone();
        let b = c_barrier.clone();
        c_handles.push(tokio::spawn(async move {
            b.wait().await;
            PgCheckoutOrchestrator::confirm_checkout(
                &pool,
                scope,
                qid,
                &idem,
                ct.as_deref(),
                &CheckoutConfirmInput {
                    quote_fingerprint: fp,
                    payment_provider: "manual_v1".to_string(),
                    payment_method_type: None,
                    return_url: None,
                    require_3ds_action: false,
                },
            )
            .await
        }));
    }
    let mut coup_winners = 0usize;
    let mut coup_losers = 0usize;
    for h in c_handles {
        match h.await.unwrap() {
            Ok(_) => coup_winners += 1,
            Err(_) => coup_losers += 1,
        }
    }
    assert_eq!(coup_winners, 3, "Exactly 3 buyers must win 3-use coupon");
    assert_eq!(
        coup_losers, 7,
        "Exactly 7 buyers must be rejected once coupon exhausted"
    );

    let (active_redemptions,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM coupon_redemptions WHERE store_id = $1 AND status IN ('reserved', 'committed')",
    )
    .bind(store_id.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(active_redemptions, 3);

    // -------------------------------------------------------------------------
    // 3. Duplicate & Out-of-Order Stripe Webhooks + Concurrent Refund Cap Race
    // -------------------------------------------------------------------------
    let winner = &stock_winners[0];
    let ord_win = PgOrderRepository::get_order_by_id(&state.pool, scope, winner.order_id)
        .await
        .unwrap();
    let captured_minor = ord_win.total.amount_minor();

    let (w_pi_ref, w_acct_ref): (Option<String>, String) = sqlx::query_as(
        "SELECT provider_intent_ref, provider_account_ref FROM payment_intents WHERE id = $1",
    )
    .bind(winner.payment_intent_id.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    let w_pi_ref = w_pi_ref.unwrap();

    let succ_payload = serde_json::json!({
        "id": format!("evt_conc_ok_{suffix}"),
        "account": w_acct_ref,
        "type": "payment_intent.succeeded",
        "data": {
            "object": {
                "id": w_pi_ref,
                "amount": captured_minor,
                "currency": "USD",
                "status": "succeeded",
                "metadata": {
                    "store_id": store_id.to_string(),
                    "order_id": winner.order_id.to_string(),
                    "payment_intent_id": winner.payment_intent_id.to_string()
                }
            }
        }
    })
    .to_string();
    let succ_sig = sign_stripe_webhook_header(
        state
            .config
            .stripe_webhook_secret
            .expose_secret()
            .as_bytes(),
        chrono::Utc::now().timestamp(),
        succ_payload.as_bytes(),
    );

    // Send 3 duplicate succeeded webhooks -> must be idempotent (single capture)
    for _ in 0..3 {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/integrations/payments/stripe/webhook")
                    .header("stripe-signature", &succ_sig)
                    .header("content-type", "application/json")
                    .body(Body::from(succ_payload.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    // Send out-of-order payment_failed webhook AFTER capture -> must NOT revert paid order!
    let fail_payload = serde_json::json!({
        "id": format!("evt_conc_fail_late_{suffix}"),
        "account": w_acct_ref,
        "type": "payment_intent.payment_failed",
        "data": {
            "object": {
                "id": w_pi_ref,
                "amount": captured_minor,
                "currency": "USD",
                "status": "requires_payment_method",
                "metadata": {
                    "store_id": store_id.to_string(),
                    "order_id": winner.order_id.to_string(),
                    "payment_intent_id": winner.payment_intent_id.to_string()
                }
            }
        }
    })
    .to_string();
    let fail_sig = sign_stripe_webhook_header(
        state
            .config
            .stripe_webhook_secret
            .expose_secret()
            .as_bytes(),
        chrono::Utc::now().timestamp(),
        fail_payload.as_bytes(),
    );
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("stripe-signature", &fail_sig)
                .header("content-type", "application/json")
                .body(Body::from(fail_payload))
                .unwrap(),
        )
        .await
        .unwrap();

    let ord_after_wh = PgOrderRepository::get_order_by_id(&state.pool, scope, winner.order_id)
        .await
        .unwrap();
    assert_eq!(ord_after_wh.order_status, "confirmed");
    assert_eq!(ord_after_wh.payment_status, "paid");

    // 5 concurrent partial refund attempts each requesting 40% of captured amount -> at most 2 can succeed!
    let chunk_minor = (captured_minor * 40) / 100;
    let r_barrier = Arc::new(tokio::sync::Barrier::new(5));
    let mut r_handles = Vec::new();
    for i in 0..5 {
        let app_c = app.clone();
        let b = r_barrier.clone();
        let tok = owner_tok.clone();
        let oid = winner.order_id;
        let pid = winner.payment_intent_id;
        let suf = suffix.clone();
        r_handles.push(tokio::spawn(async move {
            b.wait().await;
            let resp = app_c
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/admin/orders/{oid}/refunds"))
                        .header("authorization", format!("Bearer {tok}"))
                        .header("idempotency-key", format!("idem-rrace-{i}-{suf}"))
                        .header("x-step-up-verified", "true")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "payment_intent_id": pid,
                                "amount": { "amount_minor": chunk_minor, "currency": "USD" },
                                "reason": format!("Concurrent refund #{i}")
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
    let mut ref_ok_cnt = 0usize;
    let mut ref_conflict_cnt = 0usize;
    for h in r_handles {
        match h.await.unwrap() {
            StatusCode::CREATED => ref_ok_cnt += 1,
            StatusCode::CONFLICT => ref_conflict_cnt += 1,
            other => panic!("Unexpected concurrent refund status: {other}"),
        }
    }
    assert_eq!(ref_ok_cnt, 2, "At most 2x40% = 80% refunds may succeed");
    assert_eq!(
        ref_conflict_cnt, 3,
        "Remaining 3x40% refunds must hit 409 cap"
    );

    let (total_refunded,): (i64,) = sqlx::query_as(
        "SELECT COALESCE(SUM(amount_minor), 0)::bigint FROM payment_refunds WHERE store_id = $1 AND order_id = $2 AND status <> 'failed'",
    )
    .bind(store_id.as_uuid())
    .bind(winner.order_id.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert!(total_refunded <= captured_minor);
    assert_eq!(total_refunded, chunk_minor * 2);

    // -------------------------------------------------------------------------
    // 4. Quarantine / Damaged Return Never Becomes Sellable Stock
    // -------------------------------------------------------------------------
    let ful_w = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/admin/orders/{}/fulfillments",
                    winner.order_id
                ))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-ful-w-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "location_id": loc,
                        "carrier": "DHL",
                        "tracking_number": format!("DHL-W-{suffix}"),
                        "lines": [{ "order_line_id": ord_win.lines[0].id, "quantity": 1 }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ful_w.status(), StatusCode::CREATED);

    let (oh_before_dmg,): (i64,) = sqlx::query_as(
        "SELECT on_hand FROM inventory_balances WHERE store_id = $1 AND variant_id = $2",
    )
    .bind(store_id.as_uuid())
    .bind(var_stock.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();

    let ret_d = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/returns")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-ret-dmg-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "order_id": winner.order_id,
                        "reason": "Water damaged box",
                        "resolution_type": "refund",
                        "lines": [{
                            "order_line_id": ord_win.lines[0].id,
                            "quantity": 1,
                            "location_id": loc
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ret_d.status(), StatusCode::CREATED);
    let ret_d_json = json_body(ret_d).await;
    let ret_d_id = ret_d_json["id"].as_str().unwrap().to_string();
    let ret_d_line = ret_d_json["lines"][0]["id"].as_str().unwrap().to_string();

    for (st, ver) in [("approved", 1), ("received", 2)] {
        let u = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PATCH)
                    .uri(format!("/api/v1/admin/returns/{ret_d_id}"))
                    .header("authorization", format!("Bearer {owner_tok}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({ "status": st, "expected_version": ver }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(u.status(), StatusCode::OK);
    }

    let insp_d = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/returns/{ret_d_id}/inspect"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "return_line_id": ret_d_line,
                        "item_condition": "damaged",
                        "disposition": "quarantine"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(insp_d.status(), StatusCode::OK);

    let (oh_after_dmg,): (i64,) = sqlx::query_as(
        "SELECT on_hand FROM inventory_balances WHERE store_id = $1 AND variant_id = $2",
    )
    .bind(store_id.as_uuid())
    .bind(var_stock.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(
        oh_after_dmg, oh_before_dmg,
        "Damaged/quarantined return must NEVER increment sellable on_hand inventory!"
    );
}

#[tokio::test]
async fn p3_09_security_guest_lookup_rate_limit_api_key_lifecycle_and_step_up_edge_cases() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());
    let suffix = Uuid::new_v4().simple().to_string();

    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &format!("p309-sec-{}", &suffix[..8]),
        "P3-09 Security Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let pk_tok = format!("pk_sec_{suffix}");
    PgIdentityRepository::create_api_key(
        &state.pool,
        store_id,
        "SF",
        &pk_tok,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();

    let owner_tok = format!("adm_sec_ok_{suffix}");
    let (_, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("owner-sec-{suffix}@ferqora.test"),
        SystemRole::Owner,
        &owner_tok,
        true,
        true,
    )
    .await
    .unwrap();

    let owner_expired_su_tok = format!("adm_sec_expsu_{suffix}");
    let (_, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("owner-expsu-{suffix}@ferqora.test"),
        SystemRole::Owner,
        &owner_expired_su_tok,
        true,
        false, // no active step_up_verified_until!
    )
    .await
    .unwrap();

    // 1. Step-Up MFA Edge Cases on PATCH /admin/store
    // 1a. Header = "false" -> 403 INVALID_STEP_UP_HEADER
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("x-step-up-verified", "false")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"Bypass Attempt"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(r).await["code"].as_str(),
        Some("INVALID_STEP_UP_HEADER")
    );

    // 1b. Header = "" (empty) -> 403 INVALID_STEP_UP_HEADER
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("x-step-up-verified", "   ")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"Blank Header Attempt"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(r).await["code"].as_str(),
        Some("INVALID_STEP_UP_HEADER")
    );

    // 1c. Header = "true" BUT DB session has no active step_up_verified_until -> 403 STEP_UP_MFA_REQUIRED!
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {owner_expired_su_tok}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"name":"Expired DB Step-Up Attempt"}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(r).await["code"].as_str(),
        Some("STEP_UP_MFA_REQUIRED")
    );

    // 2. Integration API Key Revocation & Expiration Enforcement
    let rev_tok = format!("int_rev_{suffix}");
    let rev_id = PgIdentityRepository::create_api_key(
        &state.pool,
        store_id,
        "Revocable Key",
        &rev_tok,
        "integration_scoped",
        &[PermissionScope::OrdersRead],
    )
    .await
    .unwrap();
    // Works before revocation
    let r = app
        .clone()
        .oneshot(
            Request::get("/api/v1/integrations/orders")
                .header("authorization", format!("Bearer {rev_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // Revoke key -> immediately fails with 401!
    sqlx::query("UPDATE api_keys SET revoked_at = now() WHERE id = $1")
        .bind(rev_id)
        .execute(&state.pool)
        .await
        .unwrap();
    let r = app
        .clone()
        .oneshot(
            Request::get("/api/v1/integrations/orders")
                .header("authorization", format!("Bearer {rev_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // Expired key -> immediately fails with 401!
    let exp_tok = format!("int_exp_{suffix}");
    let exp_id = PgIdentityRepository::create_api_key(
        &state.pool,
        store_id,
        "Expired Key",
        &exp_tok,
        "integration_scoped",
        &[PermissionScope::OrdersRead],
    )
    .await
    .unwrap();
    sqlx::query("UPDATE api_keys SET expires_at = now() - interval '1 minute' WHERE id = $1")
        .bind(exp_id)
        .execute(&state.pool)
        .await
        .unwrap();
    let r = app
        .clone()
        .oneshot(
            Request::get("/api/v1/integrations/orders")
                .header("authorization", format!("Bearer {exp_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // 3. Guest Order Lookup Rate Limiting (20 req/min allowed, 21st returns 429 RATE_LIMIT_EXCEEDED!)
    let dummy_tok = "a".repeat(64);
    for i in 0..20 {
        let r = app
            .clone()
            .oneshot(
                Request::get(format!(
                    "/api/v1/storefront/orders/lookup?order_number=FQ-NOPE{i}&token={dummy_tok}"
                ))
                .header("x-ferqora-publishable-key", &pk_tok)
                .body(Body::empty())
                .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::NOT_FOUND,
            "Attempt {i} should return 404"
        );
    }
    let throttled = app
        .clone()
        .oneshot(
            Request::get(format!(
                "/api/v1/storefront/orders/lookup?order_number=FQ-NOPE21&token={dummy_tok}"
            ))
            .header("x-ferqora-publishable-key", &pk_tok)
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(throttled.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        json_body(throttled).await["code"].as_str(),
        Some("RATE_LIMIT_EXCEEDED")
    );
}

#[tokio::test]
async fn p3_09_financial_conservation_property_sweep_and_performance_baseline() {
    // -------------------------------------------------------------------------
    // Part A: Deterministic Property Sweep over Promotion + Shipping + Tax Engines
    // -------------------------------------------------------------------------
    let store_uuid = Uuid::new_v4();
    let now = chrono::Utc::now();
    let currencies = [
        CurrencyCode::USD,
        CurrencyCode::EUR,
        CurrencyCode::VND,
        CurrencyCode::KWD,
    ];
    let bps_rates = [0u32, 500, 888, 1000, 1900];
    let disc_bps_list = [0u32, 750, 1500, 3333];

    let mut cases_checked = 0usize;
    for &currency in &currencies {
        for &rate_bps in &bps_rates {
            for &disc_bps in &disc_bps_list {
                for &inclusive in &[false, true] {
                    let v1 = VariantId::new();
                    let v2 = VariantId::new();
                    let v3 = VariantId::new();
                    let p1 = Money::new(1_001, currency).unwrap();
                    let p2 = Money::new(2_333, currency).unwrap();
                    let p3 = Money::new(3_777, currency).unwrap();
                    let sub_minor = 1_001 * 3 + 2_333 + 3_777 * 2; // 12_890

                    let candidates = if disc_bps > 0 {
                        vec![PromotionCandidate {
                            promotion: Promotion {
                                id: Uuid::new_v4(),
                                store_id: store_uuid,
                                code: "SWEEP".to_string(),
                                name: "Sweep".to_string(),
                                description: None,
                                status: PromotionStatus::Active,
                                priority: 1,
                                stacking_policy: PromotionStackingPolicy::Exclusive,
                                is_automatic: true,
                                benefit: PromotionBenefit::PercentageDiscount {
                                    bps: disc_bps,
                                    max_discount: None,
                                },
                                condition: PromotionCondition::default(),
                                starts_at: None,
                                ends_at: None,
                                is_exclusive: true,
                                version: 1,
                            },
                            coupon: None,
                            customer_redemption_count: 0,
                        }]
                    } else {
                        vec![]
                    };

                    let eval_ctx = PromotionEvaluationContext {
                        store_id: store_uuid,
                        currency,
                        customer_id: None,
                        customer_email: None,
                        customer_group_ids: vec![],
                        is_first_order: true,
                        applied_coupon_codes: vec![],
                        cart_total: Money::new(sub_minor, currency).unwrap(),
                        shipping_amount: Money::new(0, currency).unwrap(),
                        lines: vec![
                            EvaluationLine {
                                variant_id: v1,
                                product_id: None,
                                category_ids: vec![],
                                quantity: 3,
                                unit_price: p1,
                            },
                            EvaluationLine {
                                variant_id: v2,
                                product_id: None,
                                category_ids: vec![],
                                quantity: 1,
                                unit_price: p2,
                            },
                            EvaluationLine {
                                variant_id: v3,
                                product_id: None,
                                category_ids: vec![],
                                quantity: 2,
                                unit_price: p3,
                            },
                        ],
                        at: now,
                    };
                    let promo_res = PromotionEngine::evaluate(&candidates, &eval_ctx).unwrap();
                    let allocated_disc: i64 = promo_res
                        .line_discount_totals
                        .iter()
                        .map(|a| a.amount.amount_minor())
                        .sum();
                    // Conservation: sum of penny-allocated line discounts == total order discount
                    assert_eq!(allocated_disc, promo_res.total_discount.amount_minor());
                    assert!(promo_res.total_discount.amount_minor() <= sub_minor);

                    let zone_id = Uuid::new_v4();
                    let tax_snap = TaxCatalogSnapshot {
                        zones: vec![TaxZone {
                            id: zone_id,
                            store_id: store_uuid,
                            name: "Sweep Zone".to_string(),
                            country_code: "US".to_string(),
                            region_code: None,
                            postal_prefix: None,
                            jurisdiction_code: "US".to_string(),
                            authority_level: TaxAuthorityLevel::Country,
                            tax_regime: TaxRegime::SalesTax,
                            tax_inclusive_override: Some(inclusive),
                            priority: 1,
                            version: 1,
                            active: true,
                            created_at: now,
                            updated_at: now,
                        }],
                        rules: vec![TaxRule {
                            id: Uuid::new_v4(),
                            store_id: store_uuid,
                            tax_zone_id: zone_id,
                            name: "Sweep Tax".to_string(),
                            tax_class: TaxClass::Standard,
                            rate_bps,
                            tax_target: TaxTarget::Merchandise,
                            priority: 1,
                            calculation_order: 0,
                            compound: false,
                            starts_at: None,
                            ends_at: None,
                            version: 1,
                            active: true,
                            created_at: now,
                            updated_at: now,
                        }],
                        registrations: vec![],
                        exemptions: vec![],
                    };
                    let net_total = sub_minor - promo_res.total_discount.amount_minor();
                    let tax_ctx = TaxCalculationContext {
                        store_id: store_uuid,
                        currency,
                        store_tax_inclusive: inclusive,
                        destination_country: "US".to_string(),
                        destination_region: None,
                        destination_postal_code: None,
                        customer_id: None,
                        customer_email: None,
                        lines: vec![TaxableLineInput {
                            line_key: "L1".to_string(),
                            tax_class: TaxClass::Standard,
                            post_discount_amount: Money::new(net_total, currency).unwrap(),
                        }],
                        shipping: None,
                        at: now,
                    };
                    let tax_res = TaxEngine::calculate(&tax_snap, &tax_ctx).unwrap();
                    let comp_sum: i64 = tax_res
                        .line_breakdowns
                        .iter()
                        .flat_map(|b| b.components.iter())
                        .map(|c| c.tax_amount.amount_minor())
                        .sum();
                    assert_eq!(comp_sum, tax_res.total_tax.amount_minor());
                    if inclusive {
                        assert!(tax_res.total_tax.amount_minor() <= net_total);
                    }
                    cases_checked += 1;
                }
            }
        }
    }
    assert_eq!(cases_checked, 160);

    // -------------------------------------------------------------------------
    // Part B: P3-09-10 Reproducible PostgreSQL-Backed Performance Baseline
    // -------------------------------------------------------------------------
    let state = setup_state().await;
    let app = build_api_router(state.clone());
    let suffix = Uuid::new_v4().simple().to_string();

    let (store_id, channel_id) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &format!("p309-perf-{}", &suffix[..8]),
        "P3-09 Perf Baseline Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let scope = StoreScopeGuard::new(store_id);
    let loc = default_location_id(&state.pool, store_id.as_uuid()).await;
    let pk_tok = format!("pk_perf_{suffix}");
    PgIdentityRepository::create_api_key(
        &state.pool,
        store_id,
        "Perf SF",
        &pk_tok,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();
    let owner_tok = format!("adm_perf_{suffix}");
    let (owner_user, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("perf-{suffix}@ferqora.test"),
        SystemRole::Owner,
        &owner_tok,
        true,
        true,
    )
    .await
    .unwrap();

    // Seed 25 active products with stock for realistic list/detail/quote timings
    let mut first_handle = String::new();
    let mut first_var = VariantId::new();
    let mut tx = state.pool.begin().await.unwrap();
    for i in 0..25 {
        let h = format!("perf-item-{i}-{}", &suffix[..6]);
        let p = PgCatalogRepository::create_product_in_tx(
            &mut tx,
            scope,
            owner_user,
            RequestId::new(),
            &CreateProductInput {
                title: format!("Perf Item {i}"),
                handle: h.clone(),
                description_html: None,
                status: "active".to_string(),
                tax_class: "standard".to_string(),
                variants: vec![CreateVariantInput {
                    sku: format!("PERF-{i}-{}", &suffix[..6]),
                    title: "Std".to_string(),
                    price: Money::new(2_500 + i * 100, CurrencyCode::USD).unwrap(),
                    requires_shipping: true,
                    track_inventory: true,
                    allow_backorder: false,
                    weight_grams: 300,
                    length_mm: None,
                    width_mm: None,
                    height_mm: None,
                    shipping_class: "standard".to_string(),
                }],
            },
        )
        .await
        .unwrap();
        PgInventoryRepository::adjust_stock_in_tx(
            &mut tx,
            scope,
            owner_user,
            RequestId::new(),
            &AdjustInventoryInput {
                variant_id: p.variants[0].id,
                location_id: Some(loc),
                quantity_delta: 500,
                reason: "Perf seed".to_string(),
                reason_code: None,
                idempotency_key: None,
            },
        )
        .await
        .unwrap();
        if i == 0 {
            first_handle = h;
            first_var = p.variants[0].id;
        }
    }
    tx.commit().await.unwrap();

    fn summarize_us(name: &str, mut samples: Vec<u128>) {
        samples.sort_unstable();
        let n = samples.len();
        let p50 = samples[n / 2] as f64 / 1000.0;
        let p95 = samples[((n * 95) / 100).min(n - 1)] as f64 / 1000.0;
        println!("PERF_BASELINE | {name:<32} | n={n:>2} | p50={p50:>6.2}ms | p95={p95:>6.2}ms");
    }

    const SAMPLES: usize = 20;

    // 1. Storefront catalog listing
    let mut s = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t0 = Instant::now();
        let r = app
            .clone()
            .oneshot(
                Request::get("/api/v1/storefront/products?limit=20")
                    .header("x-ferqora-publishable-key", &pk_tok)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        s.push(t0.elapsed().as_micros());
    }
    summarize_us("storefront_catalog_list", s);

    // 2. Storefront product detail
    let mut s = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t0 = Instant::now();
        let r = app
            .clone()
            .oneshot(
                Request::get(format!("/api/v1/storefront/products/{first_handle}"))
                    .header("x-ferqora-publishable-key", &pk_tok)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        s.push(t0.elapsed().as_micros());
    }
    summarize_us("storefront_product_detail", s);

    // 3. Pricing resolution
    let mut s = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t0 = Instant::now();
        let ctx = PricingContext {
            store_id: store_id.as_uuid(),
            variant_id: first_var,
            currency: CurrencyCode::USD,
            sales_channel_id: Some(channel_id.as_uuid()),
            customer_group_id: None,
            quantity: 2,
            at: chrono::Utc::now(),
        };
        let _ = PricingEngine::resolve_detailed(&state.pool, &ctx)
            .await
            .unwrap();
        s.push(t0.elapsed().as_micros());
    }
    summarize_us("pricing_resolution", s);

    // 4. Shipping quotation (engine + DB catalog load)
    let mut s = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t0 = Instant::now();
        let mut tx = state.pool.begin().await.unwrap();
        let ship_cat =
            ferqora_shipping::PgShippingRepository::load_catalog_snapshot_in_tx(&mut tx, scope)
                .await
                .unwrap();
        tx.commit().await.unwrap();
        let ctx = ShippingRateContext {
            store_id: store_id.as_uuid(),
            currency: CurrencyCode::USD,
            destination: Some(ShippingAddress {
                country_code: "US".to_string(),
                region_code: Some("TX".to_string()),
                postal_code: Some("78701".to_string()),
            }),
            lines: vec![ShippingPackageLine {
                variant_id: first_var,
                sku: "PERF-0".to_string(),
                quantity: 1,
                requires_shipping: true,
                weight_grams: 300,
                length_mm: None,
                width_mm: None,
                height_mm: None,
                shipping_class: "standard".to_string(),
            }],
            dimensional_config: None,
            pre_discount_subtotal: Money::new(2_500, CurrencyCode::USD).unwrap(),
            post_discount_subtotal: Money::new(2_500, CurrencyCode::USD).unwrap(),
            selected_method_id: None,
            at: chrono::Utc::now(),
        };
        let _ = ShippingEngine::evaluate(&ship_cat, &ctx).unwrap();
        s.push(t0.elapsed().as_micros());
    }
    summarize_us("shipping_quotation", s);

    // 5. Tax calculation (engine + DB snapshot)
    let mut s = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t0 = Instant::now();
        let mut tx = state.pool.begin().await.unwrap();
        let tax_cat = ferqora_tax::PgTaxRepository::load_catalog_snapshot_in_tx(&mut tx, scope)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let tctx = TaxCalculationContext {
            store_id: store_id.as_uuid(),
            currency: CurrencyCode::USD,
            store_tax_inclusive: false,
            destination_country: "US".to_string(),
            destination_region: Some("TX".to_string()),
            destination_postal_code: Some("78701".to_string()),
            customer_id: None,
            customer_email: None,
            lines: vec![TaxableLineInput {
                line_key: "L1".to_string(),
                tax_class: TaxClass::Standard,
                post_discount_amount: Money::new(2_500, CurrencyCode::USD).unwrap(),
            }],
            shipping: None,
            at: chrono::Utc::now(),
        };
        let _ = TaxEngine::calculate(&tax_cat, &tctx).unwrap();
        s.push(t0.elapsed().as_micros());
    }
    summarize_us("tax_calculation", s);

    // 6. Checkout quote, Checkout confirm & Order retrieval
    let mut sq = Vec::with_capacity(10);
    let mut sc = Vec::with_capacity(10);
    let mut so = Vec::with_capacity(10);
    for i in 0..10 {
        let c = PgCartRepository::create_cart(&state.pool, scope, None, CurrencyCode::USD, "en-US")
            .await
            .unwrap();
        let ct = c.cart_access_token.as_deref();
        PgCartRepository::add_or_increment_line(
            &state.pool,
            scope,
            c.id,
            ct,
            &AddCartLineInput {
                variant_id: first_var,
                quantity: 1,
                expected_version: 1,
            },
        )
        .await
        .unwrap();

        let t0 = Instant::now();
        let q = PgCheckoutOrchestrator::create_or_quote_checkout(
            &state.pool,
            scope,
            ct,
            &CheckoutQuoteInput {
                cart_id: c.id,
                customer_email: format!("perf-{i}@ferqora.test"),
                shipping_address: Some(CheckoutAddress {
                    recipient_name: "Perf".to_string(),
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
        sq.push(t0.elapsed().as_micros());

        let t1 = Instant::now();
        let (_, conf, _) = PgCheckoutOrchestrator::confirm_checkout(
            &state.pool,
            scope,
            q.id,
            &format!("idem-perf-chk-{i}-{suffix}"),
            ct,
            &CheckoutConfirmInput {
                quote_fingerprint: q.quote_fingerprint,
                payment_provider: "manual_v1".to_string(),
                payment_method_type: None,
                return_url: None,
                require_3ds_action: false,
            },
        )
        .await
        .unwrap();
        sc.push(t1.elapsed().as_micros());

        let t2 = Instant::now();
        let _ = PgOrderRepository::get_order_by_id(&state.pool, scope, conf.order_id)
            .await
            .unwrap();
        so.push(t2.elapsed().as_micros());
    }
    summarize_us("checkout_quote_creation", sq);
    summarize_us("checkout_confirm_and_alloc", sc);
    summarize_us("order_retrieval", so);

    // 7. Admin inventory listing
    let mut s = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let t0 = Instant::now();
        let r = app
            .clone()
            .oneshot(
                Request::get("/api/v1/admin/inventory/balances?limit=25")
                    .header("authorization", format!("Bearer {owner_tok}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        s.push(t0.elapsed().as_micros());
    }
    summarize_us("admin_inventory_listing", s);
}

#[tokio::test]
async fn p3_09_live_tcp_api_server_restart_late_payment_shortage_and_serialization_retry() {
    use std::sync::atomic::{AtomicU32, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    // 1. Test `run_with_serialization_retry` recovering from transient PostgreSQL 40001 serialization conflict
    let attempts = Arc::new(AtomicU32::new(0));
    let attempts_c = attempts.clone();
    let recovered = run_with_serialization_retry(4, move || {
        let a = attempts_c.clone();
        async move {
            let cur = a.fetch_add(1, Ordering::SeqCst) + 1;
            if cur < 3 {
                Err(DomainError::Database(
                    "ERROR: 40001: could not serialize access due to concurrent update".to_string(),
                ))
            } else {
                Ok(42_u32)
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(recovered, 42);
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    // 2. Late-Payment Stock Shortage Reconciliation (no negative stock!)
    let state = setup_state().await;
    let suffix = Uuid::new_v4().simple().to_string();
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &format!("p309-late-{}", &suffix[..8]),
        "P3-09 Late Payment Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let scope = StoreScopeGuard::new(store_id);
    let loc = default_location_id(&state.pool, store_id.as_uuid()).await;
    let (owner_user, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("late-{suffix}@ferqora.test"),
        SystemRole::Owner,
        &format!("adm_late_{suffix}"),
        true,
        true,
    )
    .await
    .unwrap();

    let mut tx = state.pool.begin().await.unwrap();
    let prod = PgCatalogRepository::create_product_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateProductInput {
            title: "Last Unit Watch".to_string(),
            handle: format!("watch-{}", &suffix[..8]),
            description_html: None,
            status: "active".to_string(),
            tax_class: "standard".to_string(),
            variants: vec![CreateVariantInput {
                sku: format!("WATCH-{}", &suffix[..8]),
                title: "Chrono".to_string(),
                price: Money::new(20_000, CurrencyCode::USD).unwrap(),
                requires_shipping: true,
                track_inventory: true,
                allow_backorder: false,
                weight_grams: 200,
                length_mm: None,
                width_mm: None,
                height_mm: None,
                shipping_class: "standard".to_string(),
            }],
        },
    )
    .await
    .unwrap();
    let var_id = prod.variants[0].id;
    PgInventoryRepository::adjust_stock_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &AdjustInventoryInput {
            variant_id: var_id,
            location_id: Some(loc),
            quantity_delta: 1,
            reason: "Single unit".to_string(),
            reason_code: None,
            idempotency_key: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let cart1 = PgCartRepository::create_cart(&state.pool, scope, None, CurrencyCode::USD, "en-US")
        .await
        .unwrap();
    let ctok1 = cart1.cart_access_token.as_deref();
    PgCartRepository::add_or_increment_line(
        &state.pool,
        scope,
        cart1.id,
        ctok1,
        &AddCartLineInput {
            variant_id: var_id,
            quantity: 1,
            expected_version: 1,
        },
    )
    .await
    .unwrap();
    let quote1 = PgCheckoutOrchestrator::create_or_quote_checkout(
        &state.pool,
        scope,
        ctok1,
        &CheckoutQuoteInput {
            cart_id: cart1.id,
            customer_email: "late1@ferqora.test".to_string(),
            shipping_address: Some(CheckoutAddress {
                recipient_name: "Late Buyer".to_string(),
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
    let (_, conf1, _) = PgCheckoutOrchestrator::confirm_checkout(
        &state.pool,
        scope,
        quote1.id,
        &format!("idem-late1-{suffix}"),
        ctok1,
        &CheckoutConfirmInput {
            quote_fingerprint: quote1.quote_fingerprint,
            payment_provider: "manual_v1".to_string(),
            payment_method_type: None,
            return_url: None,
            require_3ds_action: false,
        },
    )
    .await
    .unwrap();

    // Force-expire Buyer 1's reservation and sweep it, then adjust stock down to 0 (simulating another buyer taking the unit)
    sqlx::query(
        "UPDATE inventory_reservations SET expires_at = now() - interval '5 minutes' WHERE store_id = $1 AND order_id = $2",
    )
    .bind(store_id.as_uuid())
    .bind(conf1.order_id.as_uuid())
    .execute(&state.pool)
    .await
    .unwrap();
    let released = PgInventoryRepository::sweep_expired_reservations(&state.pool, 20)
        .await
        .unwrap();
    assert!(!released.is_empty());

    let mut tx = state.pool.begin().await.unwrap();
    PgInventoryRepository::adjust_stock_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &AdjustInventoryInput {
            variant_id: var_id,
            location_id: Some(loc),
            quantity_delta: -1,
            reason: "Sold to competing buyer after expiry".to_string(),
            reason_code: None,
            idempotency_key: None,
        },
    )
    .await
    .unwrap();
    // Now late payment arrives for Buyer 1 -> must NOT drive stock negative; must record reconciliation exception!
    PgPaymentRepository::confirm_manual_payment_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        conf1.order_id,
        &ManualPaymentConfirmInput {
            payment_intent_id: conf1.payment_intent_id,
            amount: quote1.grand_total,
            evidence_reference: "WIRE-LATE-001".to_string(),
            note: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    assert_inventory_conservation(&state.pool, store_id.as_uuid(), var_id.as_uuid()).await;
    let excs = PgInventoryRepository::list_reconciliation_exceptions(
        &state.pool,
        scope,
        Some(conf1.order_id),
    )
    .await
    .unwrap();
    assert_eq!(excs.len(), 1);
    assert_eq!(excs[0].exception_type, "late_payment_stock_shortage");

    // 3. Live TCP API Server Startup -> HTTP Smoke Test -> Graceful Shutdown -> Restart Verification
    for cycle in 1..=2 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = build_api_router(state.clone());
        let (tx_shut, rx_shut) = tokio::sync::oneshot::channel::<()>();
        let srv = tokio::spawn(async move {
            ferqora_api::serve_with_shutdown(listener, router, async {
                let _ = rx_shut.await;
            })
            .await
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(
                format!("GET /readyz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).await.unwrap();
        assert!(
            buf.contains("200 OK")
                && buf.contains(&format!("\"schema_version\":{LATEST_SCHEMA_VERSION}")),
            "Cycle {cycle} TCP /readyz failed: {buf}"
        );

        let _ = tx_shut.send(());
        srv.await.unwrap().unwrap();
    }
}
