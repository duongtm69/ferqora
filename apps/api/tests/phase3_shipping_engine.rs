//! Phase 3-04 Integration & Concurrency Test Suite for `ferqora-shipping` and `ferqora-api`
//! covering all P3-04-10 scenarios against real PostgreSQL 16.

mod common;

use std::{collections::HashMap, sync::Arc};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_foundation::{CurrencyCode, MigrationRunner};
use ferqora_identity::{PgIdentityRepository, SystemRole};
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

async fn json_body(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!({}))
}

#[tokio::test]
async fn p3_04_geographic_zones_tiered_rates_checkout_invalidation_and_immutable_snapshots() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());

    let slug_a = format!("p304-a-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let slug_b = format!("p304-b-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let (store_a, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &slug_a,
        "P3-04 Store A",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let (store_b, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &slug_b,
        "P3-04 Store B",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    // Clear the default seeded shipping zone on Store A so we can test custom overlapping zones cleanly
    sqlx::query("DELETE FROM shipping_zones WHERE store_id = $1")
        .bind(store_a.as_uuid())
        .execute(&state.pool)
        .await
        .unwrap();

    let owner_a = format!("adm_p304_a_{}", Uuid::new_v4().simple());
    let owner_b = format!("adm_p304_b_{}", Uuid::new_v4().simple());
    let support_a = format!("sup_p304_a_{}", Uuid::new_v4().simple());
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
        &format!("sup-a-{}@ferqora.app", Uuid::new_v4().simple()),
        SystemRole::SupportAgent,
        &support_a,
        true,
        false,
    )
    .await
    .unwrap();

    let pk_a = format!("pk_live_{}", Uuid::new_v4().simple());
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

    // 1. RBAC Negative Test: SupportAgent cannot create a shipping zone -> 403 Forbidden
    let unauth_zone = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/shipping/zones")
                .header("authorization", format!("Bearer {support_a}"))
                .header("idempotency-key", "idem-sz-unauth-01")
                .header("content-type", "application/json")
                .body(Body::from(
                    r#"{"name":"Illegal Zone","country_codes":["US"]}"#,
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_zone.status(), StatusCode::FORBIDDEN);

    // 2. Admin creates 3 overlapping US shipping zones:
    //    - Zone 1: US Country-Wide (`country_codes: ["US"]`, priority 5) -> Flat $15.00 (1500 minor)
    //    - Zone 2: California Region (`country_codes: ["US"], region_codes: ["CA"]`, priority 5) -> Weight-tiered:
    //              <= 1000g: $9.00 (900 minor), 1001..=5000g: $18.00 (1800 minor), free_over_subtotal: $200.00 (20000 minor)
    //    - Zone 3: SF Postal 941* (`country_codes: ["US"], region_codes: ["CA"], postal_prefixes: ["941"]`, priority 5) -> Flat $5.00 (500 minor)
    let z_us_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/shipping/zones")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", "idem-sz-us-country")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "name": "US National",
                        "country_codes": ["US"],
                        "priority": 5
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(z_us_resp.status(), StatusCode::CREATED);
    let z_us_id = json_body(z_us_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let z_ca_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/shipping/zones")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", "idem-sz-us-ca-region")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "name": "California Region",
                        "country_codes": ["US"],
                        "region_codes": ["CA"],
                        "priority": 5
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(z_ca_resp.status(), StatusCode::CREATED);
    let z_ca_id = json_body(z_ca_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let z_sf_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/shipping/zones")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", "idem-sz-sf-postal")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "name": "San Francisco 941 Metro",
                        "country_codes": ["US"],
                        "region_codes": ["CA"],
                        "postal_prefixes": ["941"],
                        "priority": 5
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(z_sf_resp.status(), StatusCode::CREATED);
    let z_sf_id = json_body(z_sf_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Cross-store isolation: Store B cannot mutate Store A's shipping zone -> 404 Not Found
    let cross_zone_patch = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/admin/shipping/zones/{z_us_id}"))
                .header("authorization", format!("Bearer {owner_b}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"active":false}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_zone_patch.status(), StatusCode::NOT_FOUND);

    // Create methods & rates for each zone
    let m_us_id = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/shipping/methods")
                    .header("authorization", format!("Bearer {owner_a}"))
                    .header("idempotency-key", "idem-sm-us-nat")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "zone_id": z_us_id,
                            "code": "us-nat-ground",
                            "name": "US National Ground",
                            "carrier_code": "UPS",
                            "priority": 10
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_string();

    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/shipping/rates")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", "idem-sr-us-nat-1")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "method_id": m_us_id,
                        "currency": "USD",
                        "rate_type": "flat",
                        "amount_minor": 1500
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let m_ca_id = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/shipping/methods")
                    .header("authorization", format!("Bearer {owner_a}"))
                    .header("idempotency-key", "idem-sm-ca-reg")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "zone_id": z_ca_id,
                            "code": "ca-weight-tiered",
                            "name": "California Weight-Tiered",
                            "carrier_code": "FEDEX",
                            "priority": 10,
                            "max_weight_grams": 5000
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // CA light tier (0..=1000g -> $9.00, free over $200.00) and heavy tier (1001..=5000g -> $18.00, free over $200.00)
    for (min_w, max_w, amt, idem) in [
        (0, 1000, 900, "idem-sr-ca-light"),
        (1001, 5000, 1800, "idem-sr-ca-heavy"),
    ] {
        let r_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/shipping/rates")
                    .header("authorization", format!("Bearer {owner_a}"))
                    .header("idempotency-key", idem)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "method_id": m_ca_id,
                            "currency": "USD",
                            "rate_type": "weight_tiered",
                            "min_weight_grams": min_w,
                            "max_weight_grams": max_w,
                            "amount_minor": amt,
                            "free_over_subtotal_minor": 20000
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_resp.status(), StatusCode::CREATED);
    }

    let m_sf_id = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/shipping/methods")
                    .header("authorization", format!("Bearer {owner_a}"))
                    .header("idempotency-key", "idem-sm-sf-bike")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "zone_id": z_sf_id,
                            "code": "sf-local-courier",
                            "name": "SF Local Courier",
                            "priority": 10
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let r_sf_id = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/shipping/rates")
                    .header("authorization", format!("Bearer {owner_a}"))
                    .header("idempotency-key", "idem-sr-sf-flat")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "method_id": m_sf_id,
                            "currency": "USD",
                            "rate_type": "flat",
                            "amount_minor": 500
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 3. Seed 1 physical product (weight_grams: 600g, price: $50.00 = 5000 minor) and 1 digital product (requires_shipping: false, price: $20.00)
    let phys_prod = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/products")
                    .header("authorization", format!("Bearer {owner_a}"))
                    .header("idempotency-key", "idem-prod-phys-600g")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "handle": "espresso-scale",
                            "title": "Precision Espresso Scale",
                            "status": "active",
                            "tax_class": "standard",
                            "variants": [{
                                "sku": "SCALE-600G",
                                "title": "Black Aluminum (600g)",
                                "price": { "amount_minor": 5000, "currency": "USD" },
                                "requires_shipping": true,
                                "weight_grams": 600
                            }]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let phys_var_id = phys_prod["variants"][0]["id"].as_str().unwrap().to_string();

    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/inventory/adjustments")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", "idem-inv-phys-600g")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": phys_var_id,
                        "quantity_delta": 50,
                        "reason": "Seed stock"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let dig_prod = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/products")
                    .header("authorization", format!("Bearer {owner_a}"))
                    .header("idempotency-key", "idem-prod-dig-ebook")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "handle": "barista-masterclass",
                            "title": "Barista Digital Guide",
                            "status": "active",
                            "tax_class": "standard",
                            "variants": [{
                                "sku": "DIG-GUIDE-01",
                                "title": "PDF Download",
                                "price": { "amount_minor": 2000, "currency": "USD" },
                                "requires_shipping": false,
                                "track_inventory": false,
                                "allow_backorder": true,
                                "weight_grams": 0
                            }]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let dig_var_id = dig_prod["variants"][0]["id"].as_str().unwrap().to_string();

    // 4. Digital-only cart test: requires_shipping == false, shipping_total == 0, no shipping address required!
    let dig_cart = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/storefront/carts")
                    .header("x-ferqora-publishable-key", &pk_a)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"currency":"USD"}"#))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let dig_cart_id = dig_cart["id"].as_str().unwrap().to_string();
    let dig_cart_tok = dig_cart["cart_access_token"].as_str().unwrap().to_string();

    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/storefront/carts/{dig_cart_id}/lines"))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &dig_cart_tok)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": dig_var_id,
                        "quantity": 1,
                        "expected_version": 1
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let dig_ship_quote = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/shipping/quotes")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &dig_cart_tok)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "cart_id": dig_cart_id }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dig_ship_quote.status(), StatusCode::OK);
    let dig_sq_json = json_body(dig_ship_quote).await;
    assert_eq!(dig_sq_json["requires_shipping"], false);
    assert_eq!(dig_sq_json["net_shipping"]["amount_minor"], 0);

    // 5. Physical cart: add 1 unit of SCALE-600G (600g, $50.00)
    let cart = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/storefront/carts")
                    .header("x-ferqora-publishable-key", &pk_a)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"currency":"USD"}"#))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let cart_id = cart["id"].as_str().unwrap().to_string();
    let cart_tok = cart["cart_access_token"].as_str().unwrap().to_string();

    let add_phys = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/storefront/carts/{cart_id}/lines"))
                    .header("x-ferqora-publishable-key", &pk_a)
                    .header("x-ferqora-cart-token", &cart_tok)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "variant_id": phys_var_id,
                            "quantity": 1,
                            "expected_version": 1
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let phys_line_id = add_phys["lines"][0]["id"].as_str().unwrap().to_string();

    // 5A. Destination in unconfigured country "JP" -> 422 SHIPPING_UNAVAILABLE
    let jp_quote = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/shipping/quotes")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "cart_id": cart_id,
                        "shipping_address": {
                            "recipient_name": "Kenji",
                            "line1": "1-1 Chiyoda",
                            "city": "Tokyo",
                            "postal_code": "100-0001",
                            "country_code": "JP"
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(jp_quote.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(json_body(jp_quote).await["code"], "SHIPPING_UNAVAILABLE");

    // 5B. Destination in SF (US, CA, 94107) -> Postal prefix zone wins ($5.00 = 500 minor)
    let sf_quote = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/storefront/shipping/quotes")
                    .header("x-ferqora-publishable-key", &pk_a)
                    .header("x-ferqora-cart-token", &cart_tok)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "cart_id": cart_id,
                            "shipping_address": {
                                "recipient_name": "SF Buyer",
                                "line1": "500 Terry Francois",
                                "city": "San Francisco",
                                "region_code": "CA",
                                "postal_code": "94107",
                                "country_code": "US"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        sf_quote["selected_quote"]["method_code"],
        "sf-local-courier"
    );
    assert_eq!(sf_quote["net_shipping"]["amount_minor"], 500);

    // 5C. Destination in Los Angeles (US, CA, 90001) at qty=1 (600g) -> CA Region light tier wins ($9.00 = 900 minor)
    let la_addr = serde_json::json!({
        "recipient_name": "LA Buyer",
        "line1": "100 Sunset Blvd",
        "city": "Los Angeles",
        "region_code": "CA",
        "postal_code": "90001",
        "country_code": "US"
    });
    let la_quote_1 = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/storefront/shipping/quotes")
                    .header("x-ferqora-publishable-key", &pk_a)
                    .header("x-ferqora-cart-token", &cart_tok)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "cart_id": cart_id,
                            "shipping_address": la_addr
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        la_quote_1["selected_quote"]["method_code"],
        "ca-weight-tiered"
    );
    assert_eq!(la_quote_1["package"]["billable_weight_grams"], 600);
    assert_eq!(la_quote_1["net_shipping"]["amount_minor"], 900);

    // 5D. Increase cart quantity to 2 (1200g, $100.00) -> switches to CA heavy tier ($18.00 = 1800 minor)
    app.clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!(
                    "/api/v1/storefront/carts/{cart_id}/lines/{phys_line_id}"
                ))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"quantity":2,"expected_version":2}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    let la_quote_2 = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/storefront/shipping/quotes")
                    .header("x-ferqora-publishable-key", &pk_a)
                    .header("x-ferqora-cart-token", &cart_tok)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "cart_id": cart_id,
                            "shipping_address": la_addr
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(la_quote_2["package"]["billable_weight_grams"], 1200);
    assert_eq!(la_quote_2["net_shipping"]["amount_minor"], 1800);

    // 6. Quote checkout in SF ($5.00 shipping), then mutate the SF shipping rate to $7.00 -> old quote_fingerprint must be rejected with 409!
    let sf_co = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/storefront/checkouts")
                    .header("x-ferqora-publishable-key", &pk_a)
                    .header("x-ferqora-cart-token", &cart_tok)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "cart_id": cart_id,
                            "customer_email": "sfbuyer@example.com",
                            "shipping_address": {
                                "recipient_name": "SF Buyer",
                                "line1": "500 Terry Francois",
                                "city": "San Francisco",
                                "region_code": "CA",
                                "postal_code": "94107",
                                "country_code": "US"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let checkout_id = sf_co["id"].as_str().unwrap().to_string();
    let old_fp = sf_co["quote_fingerprint"].as_str().unwrap().to_string();
    assert_eq!(sf_co["shipping_total"]["amount_minor"], 500);

    // Admin updates SF flat rate from 500 ($5.00) to 700 ($7.00) with optimistic concurrency check
    let upd_rate_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/admin/shipping/rates/{r_sf_id}"))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"amount_minor":700,"expected_version":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upd_rate_resp.status(), StatusCode::OK);

    // Repeating with stale expected_version: 1 fails with 409 Conflict
    let stale_ver_rate = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/admin/shipping/rates/{r_sf_id}"))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"amount_minor":800,"expected_version":1}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_ver_rate.status(), StatusCode::CONFLICT);

    // Confirming checkout with old_fp must fail with 409 Conflict (checkout was invalidated by shipping rate update!)
    let stale_confirm = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/storefront/checkouts/{checkout_id}/confirm"
                ))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("idempotency-key", "idem-sf-stale-confirm-1")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "quote_fingerprint": old_fp,
                        "payment_provider": "stripe_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale_confirm.status(), StatusCode::CONFLICT);

    // Re-quote checkout -> gets new $7.00 shipping rate and confirms cleanly
    let re_co = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/storefront/checkouts")
                    .header("x-ferqora-publishable-key", &pk_a)
                    .header("x-ferqora-cart-token", &cart_tok)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "cart_id": cart_id,
                            "customer_email": "sfbuyer@example.com",
                            "shipping_address": {
                                "recipient_name": "SF Buyer",
                                "line1": "500 Terry Francois",
                                "city": "San Francisco",
                                "region_code": "CA",
                                "postal_code": "94107",
                                "country_code": "US"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(re_co["shipping_total"]["amount_minor"], 700);
    let new_fp = re_co["quote_fingerprint"].as_str().unwrap().to_string();

    let confirm_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/storefront/checkouts/{checkout_id}/confirm"
                ))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("idempotency-key", "idem-sf-fresh-confirm-1")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "quote_fingerprint": new_fp,
                        "payment_provider": "stripe_v1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(confirm_ok.status(), StatusCode::ACCEPTED);
    let confirm_json = json_body(confirm_ok).await;
    let order_id = Uuid::parse_str(confirm_json["order_id"].as_str().unwrap()).unwrap();

    // 7. Verify immutable `order_shipping_lines` snapshot in PostgreSQL remains at 700 even if rate is updated again to 1200!
    app.oneshot(
        Request::builder()
            .method("PATCH")
            .uri(format!("/api/v1/admin/shipping/rates/{r_sf_id}"))
            .header("authorization", format!("Bearer {owner_a}"))
            .header("content-type", "application/json")
            .body(Body::from(r#"{"amount_minor":1200,"expected_version":2}"#))
            .unwrap(),
    )
    .await
    .unwrap();

    let (snap_code, snap_name, snap_amt, snap_ver): (String, String, i64, i64) = sqlx::query_as(
        r#"
        SELECT code_snapshot, name_snapshot, amount_minor, rate_version_snapshot
          FROM order_shipping_lines
         WHERE store_id = $1 AND order_id = $2
        "#,
    )
    .bind(store_a.as_uuid())
    .bind(order_id)
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(snap_code, "sf-local-courier");
    assert_eq!(snap_name, "SF Local Courier");
    assert_eq!(snap_amt, 700);
    assert!(snap_ver >= 3);

    state.pool.close().await;
}

#[tokio::test]
async fn p3_04_promotions_interplay_double_free_shipping_guard_disabled_method_and_vnd_e2e() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());

    let slug = format!("p304-vnd-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &slug,
        "P3-04 VND Store",
        CurrencyCode::VND,
    )
    .await
    .unwrap();

    // Clear default zones so we configure exact VND zones and thresholds
    sqlx::query("DELETE FROM shipping_zones WHERE store_id = $1")
        .bind(store_id.as_uuid())
        .execute(&state.pool)
        .await
        .unwrap();

    let owner_token = format!("adm_p304_vnd_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("owner-vnd-{}@ferqora.app", Uuid::new_v4().simple()),
        SystemRole::Owner,
        &owner_token,
        true,
        true,
    )
    .await
    .unwrap();

    let pk = format!("pk_live_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_api_key(
        &state.pool,
        store_id,
        "Storefront VND",
        &pk,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();

    // 1. Create Vietnam shipping zone + active method `vn-std` (40,000 VND flat, free_over_subtotal: 500,000 VND)
    //    + disabled method `vn-disabled`
    let zone_id = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/shipping/zones")
                    .header("authorization", format!("Bearer {owner_token}"))
                    .header("idempotency-key", "idem-vnd-zone-1")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "name": "Vietnam Nationwide",
                            "country_codes": ["VN"],
                            "priority": 10
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let m_std_id = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/shipping/methods")
                    .header("authorization", format!("Bearer {owner_token}"))
                    .header("idempotency-key", "idem-vnd-m-std")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "zone_id": zone_id,
                            "code": "vn-std",
                            "name": "Vietnam Standard",
                            "priority": 10,
                            "active": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let m_dis_id = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/shipping/methods")
                    .header("authorization", format!("Bearer {owner_token}"))
                    .header("idempotency-key", "idem-vnd-m-dis")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "zone_id": zone_id,
                            "code": "vn-disabled",
                            "name": "Disabled Method",
                            "priority": 20,
                            "active": false
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await["id"]
        .as_str()
        .unwrap()
        .to_string();

    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/shipping/rates")
                .header("authorization", format!("Bearer {owner_token}"))
                .header("idempotency-key", "idem-vnd-r-std")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "method_id": m_std_id,
                        "currency": "VND",
                        "rate_type": "flat",
                        "amount_minor": 40000,
                        "free_over_subtotal_minor": 500000
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    // 2. Create physical product (300,000 VND, 500g) and automatic FreeShipping promotion
    let prod = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/admin/products")
                    .header("authorization", format!("Bearer {owner_token}"))
                    .header("idempotency-key", "idem-vnd-prod-coffee")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "handle": "arabica-beans",
                            "title": "Da Lat Arabica Beans",
                            "status": "active",
                            "tax_class": "standard",
                            "variants": [{
                                "sku": "ARABICA-500G",
                                "title": "500g Whole Bean",
                                "price": { "amount_minor": 300000, "currency": "VND" },
                                "requires_shipping": true,
                                "weight_grams": 500
                            }]
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let var_id = prod["variants"][0]["id"].as_str().unwrap().to_string();

    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/inventory/adjustments")
                .header("authorization", format!("Bearer {owner_token}"))
                .header("idempotency-key", "idem-vnd-inv-coffee")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": var_id,
                        "quantity_delta": 30,
                        "reason": "Seed VND stock"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    // Create automatic FreeShipping promotion (`FREESHIP_VN`)
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/promotions")
                .header("authorization", format!("Bearer {owner_token}"))
                .header("idempotency-key", "idem-vnd-promo-freeship")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "code": "FREESHIP_VN",
                        "name": "Free Shipping Vietnam",
                        "status": "active",
                        "priority": 10,
                        "stacking_policy": "combinable",
                        "is_automatic": true,
                        "discount_type": "free_shipping",
                        "discount_value": 0,
                        "currency": "VND"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let cart = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/storefront/carts")
                    .header("x-ferqora-publishable-key", &pk)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"currency":"VND"}"#))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let cart_id = cart["id"].as_str().unwrap().to_string();
    let cart_tok = cart["cart_access_token"].as_str().unwrap().to_string();

    // Add 1 unit (300,000 VND < 500,000 VND threshold -> base shipping is 40,000 VND, discounted by FREESHIP_VN promo = 40,000 VND discount)
    let add_1 = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/v1/storefront/carts/{cart_id}/lines"))
                    .header("x-ferqora-publishable-key", &pk)
                    .header("x-ferqora-cart-token", &cart_tok)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "variant_id": var_id,
                            "quantity": 1,
                            "expected_version": 1
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    let line_id = add_1["lines"][0]["id"].as_str().unwrap().to_string();

    // Selecting disabled shipping method `m_dis_id` must be rejected with 422 SHIPPING_METHOD_INELIGIBLE
    let dis_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/shipping/quotes")
                .header("x-ferqora-publishable-key", &pk)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "cart_id": cart_id,
                        "selected_method_id": m_dis_id,
                        "shipping_address": {
                            "recipient_name": "Minh",
                            "line1": "1 Le Loi",
                            "city": "Ho Chi Minh City",
                            "postal_code": "700000",
                            "country_code": "VN"
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dis_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        json_body(dis_resp).await["code"],
        "SHIPPING_METHOD_INELIGIBLE"
    );

    // At qty=1 (300,000 VND): base shipping = 40,000 VND, promo shipping_discount = 40,000 VND, net_shipping = 0 VND
    let q1 = json_body(
        app.clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/v1/storefront/shipping/quotes")
                    .header("x-ferqora-publishable-key", &pk)
                    .header("x-ferqora-cart-token", &cart_tok)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "cart_id": cart_id,
                            "shipping_address": {
                                "recipient_name": "Minh",
                                "line1": "1 Le Loi",
                                "city": "Ho Chi Minh City",
                                "postal_code": "700000",
                                "country_code": "VN"
                            }
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        q1["selected_quote"]["effective_amount"]["amount_minor"],
        40000
    );
    assert_eq!(q1["shipping_discount"]["amount_minor"], 40000);
    assert_eq!(q1["net_shipping"]["amount_minor"], 0);

    // Increase qty to 2 (600,000 VND >= 500,000 VND free_over_subtotal threshold):
    // Rate itself becomes 0 VND (`free_threshold_applied = true`), and FREESHIP_VN promotion MUST NOT apply a second 40,000 VND discount (`shipping_discount == 0`)!
    app.clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!(
                    "/api/v1/storefront/carts/{cart_id}/lines/{line_id}"
                ))
                .header("x-ferqora-publishable-key", &pk)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("content-type", "application/json")
                .body(Body::from(r#"{"quantity":2,"expected_version":2}"#))
                .unwrap(),
        )
        .await
        .unwrap();

    let q2 = json_body(
        app.oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/storefront/shipping/quotes")
                .header("x-ferqora-publishable-key", &pk)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "cart_id": cart_id,
                        "shipping_address": {
                            "recipient_name": "Minh",
                            "line1": "1 Le Loi",
                            "city": "Ho Chi Minh City",
                            "postal_code": "700000",
                            "country_code": "VN"
                        }
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(q2["selected_quote"]["free_threshold_applied"], true);
    assert_eq!(q2["selected_quote"]["effective_amount"]["amount_minor"], 0);
    assert_eq!(q2["shipping_discount"]["amount_minor"], 0);
    assert_eq!(q2["net_shipping"]["amount_minor"], 0);

    state.pool.close().await;
}
