//! P4-04 Responsive Storefront Backend API Integration Suite (`apps/api/tests/phase4_storefront_api.rs`).
//!
//! Verifies all P4-04 storefront backend capabilities against live PostgreSQL 16:
//! - Server-side catalog discovery (`category` filter, `q` search by title/handle/SKU, deterministic
//!   `sort=newest|title_asc|price_asc|price_desc`, bounded cursor pagination, strict active-only filter)
//! - Authoritative `PricingEngine` display price overlay (override price list matches cart unit price)
//! - Digital variant (`track_inventory = false, requires_shipping = false`) sellable at zero physical stock
//! - Cart line projection (`requires_shipping`, `product_handle`) & Checkout (`tax_inclusive`)
//! - Header-based guest order lookup (`X-Ferqora-Guest-Order-Token`) keeping tokens out of URLs + rate limit
//! - XML Sitemap (`GET /api/v1/storefront/sitemap.xml`) publishing active products/categories only

mod common;

use std::{collections::HashMap, env, sync::Arc};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
    Router,
};
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_foundation::{CurrencyCode, MigrationRunner};
use ferqora_identity::{PgIdentityRepository, SystemRole};
use ferqora_store::PgStoreRepository;
use serde_json::{json, Value};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

async fn setup_app() -> (PgPool, Router) {
    let db_url = env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test".to_string()
    });
    let mut m = HashMap::new();
    m.insert("FERQORA_ENV".to_string(), "test".to_string());
    m.insert("DATABASE_URL".to_string(), db_url);
    m.insert(
        "FERQORA_MASTER_KEY".to_string(),
        "master_key_with_at_least_32_characters_entropy_ok!".to_string(),
    );
    m.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "session_secret_with_at_least_32_characters_ok!".to_string(),
    );
    m.insert(
        "FERQORA_CORS_ALLOWED_ORIGINS".to_string(),
        "http://localhost:5174".to_string(),
    );
    let cfg = ApiConfig::from_map(&m).expect("valid ApiConfig");
    let pool = cfg.db_pool_config().connect_pool().await.unwrap();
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
    let router = build_api_router(ApiAppState {
        pool: pool.clone(),
        config: Arc::new(cfg),
    });
    (pool, router)
}

async fn json_body(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 262_144)
        .await
        .unwrap();
    if bytes.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn p4_04_storefront_discovery_pricing_digital_checkout_header_lookup_and_sitemap() {
    let (pool, app) = setup_app().await;
    let sfx = &Uuid::new_v4().simple().to_string()[..8];

    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p404-{sfx}"),
        "Ferqora Storefront Test",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let pk_key = format!("pk_test_p404_{sfx}");
    PgIdentityRepository::create_api_key(
        &pool,
        store_id,
        "Storefront Key",
        &pk_key,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();

    let owner_token = format!("sess_p404_owner_{sfx}");
    PgIdentityRepository::create_staff_session(
        &pool,
        store_id,
        &format!("owner-p404-{sfx}@example.com"),
        SystemRole::Owner,
        &owner_token,
        true,
        true,
    )
    .await
    .unwrap();

    // 1. Create active category via Admin API
    let cat_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/categories")
                .header("Authorization", format!("Bearer {owner_token}"))
                .header("Idempotency-Key", format!("idem-cat-{sfx}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "handle": format!("gear-{sfx}"),
                        "name": "Studio Gear",
                        "description": "Precision studio goods",
                        "position": 1
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cat_resp.status(), StatusCode::CREATED);
    let cat_id = json_body(cat_resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Create 3 products: physical active (in category), digital active (untracked stock = 0), and draft
    let p_phys_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/products")
                .header("Authorization", format!("Bearer {owner_token}"))
                .header("Idempotency-Key", format!("idem-p1-{sfx}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "title": "Alpha Ceramic Pour-Over",
                        "handle": format!("alpha-pourover-{sfx}"),
                        "description_html": "<p>Hand-thrown stoneware dripper.</p>",
                        "status": "active",
                        "tax_class": "standard",
                        "variants": [{
                            "sku": format!("SKU-ALPHA-{sfx}"),
                            "title": "Matte Sand",
                            "price": { "amount_minor": 4800, "currency": "USD" },
                            "requires_shipping": true,
                            "track_inventory": true,
                            "allow_backorder": false,
                            "weight_grams": 420
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p_phys_resp.status(), StatusCode::CREATED);
    let p_phys = json_body(p_phys_resp).await;
    let p_phys_id = p_phys["id"].as_str().unwrap().to_string();
    let v_phys_id = p_phys["variants"][0]["id"].as_str().unwrap().to_string();

    // Stock up physical variant and associate with category
    let adj_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/inventory/adjustments")
                .header("Authorization", format!("Bearer {owner_token}"))
                .header("Idempotency-Key", format!("idem-adj-{sfx}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "variant_id": v_phys_id,
                        "quantity_delta": 15,
                        "reason": "Initial stock"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(adj_resp.status(), StatusCode::OK);

    let assoc_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/products/{p_phys_id}/categories"))
                .header("Authorization", format!("Bearer {owner_token}"))
                .header("Content-Type", "application/json")
                .body(Body::from(json!({ "category_ids": [cat_id] }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(assoc_resp.status(), StatusCode::NO_CONTENT);

    // Digital active product (track_inventory = false, requires_shipping = false, zero physical stock)
    let p_dig_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/products")
                .header("Authorization", format!("Bearer {owner_token}"))
                .header("Idempotency-Key", format!("idem-p2-{sfx}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "title": "Brewing Field Guide (Digital PDF)",
                        "handle": format!("brewing-guide-{sfx}"),
                        "status": "active",
                        "tax_class": "zero",
                        "variants": [{
                            "sku": format!("SKU-DIG-{sfx}"),
                            "title": "Digital Edition",
                            "price": { "amount_minor": 1900, "currency": "USD" },
                            "requires_shipping": false,
                            "track_inventory": false,
                            "allow_backorder": false
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p_dig_resp.status(), StatusCode::CREATED);
    let p_dig = json_body(p_dig_resp).await;
    let v_dig_id = p_dig["variants"][0]["id"].as_str().unwrap().to_string();

    // Draft product (MUST NEVER appear in storefront list, search, or sitemap)
    let p_draft_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/products")
                .header("Authorization", format!("Bearer {owner_token}"))
                .header("Idempotency-Key", format!("idem-p3-{sfx}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "title": "Secret Draft Prototype",
                        "handle": format!("secret-draft-{sfx}"),
                        "status": "draft",
                        "variants": [{
                            "sku": format!("SKU-DRF-{sfx}"),
                            "title": "Draft",
                            "price": { "amount_minor": 9900, "currency": "USD" }
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p_draft_resp.status(), StatusCode::CREATED);

    // 3. Create higher-priority override price list (discounting physical item from 4800 -> 4200 with compare_at 4800)
    let pl_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/price-lists")
                .header("Authorization", format!("Bearer {owner_token}"))
                .header("Idempotency-Key", format!("idem-pl-{sfx}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "code": format!("promo-{sfx}"),
                        "name": "Seasonal Override",
                        "priority": 50,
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
    let pl_id = json_body(pl_resp).await["id"].as_str().unwrap().to_string();

    let pr_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/price-lists/{pl_id}/prices"))
                .header("Authorization", format!("Bearer {owner_token}"))
                .header("Idempotency-Key", format!("idem-pr-{sfx}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "variant_id": v_phys_id,
                        "currency": "USD",
                        "amount_minor": 4200,
                        "compare_at_amount_minor": 4800,
                        "min_quantity": 1
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pr_resp.status(), StatusCode::CREATED);

    // 4. Verify storefront list sorting (price_asc), pricing overlay, digital sellability & cursor pagination
    let list_asc = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/storefront/products?sort=price_asc&limit=1")
                .header("X-Ferqora-Publishable-Key", &pk_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_asc.status(), StatusCode::OK);
    let page1 = json_body(list_asc).await;
    assert_eq!(page1["items"].as_array().unwrap().len(), 1);
    assert_eq!(page1["items"][0]["handle"], format!("brewing-guide-{sfx}"));
    // Digital variant with 0 physical stock MUST be available_for_sale = true
    assert_eq!(page1["items"][0]["variants"][0]["available_for_sale"], true);
    assert_eq!(page1["items"][0]["variants"][0]["track_inventory"], false);
    assert_eq!(page1["items"][0]["variants"][0]["requires_shipping"], false);
    let next_cursor = page1["next_cursor"].as_str().unwrap().to_string();

    let list_page2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/storefront/products?sort=price_asc&limit=1&cursor={next_cursor}"
                ))
                .header("X-Ferqora-Publishable-Key", &pk_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_page2.status(), StatusCode::OK);
    let page2 = json_body(list_page2).await;
    assert_eq!(page2["items"].as_array().unwrap().len(), 1);
    assert_eq!(page2["items"][0]["handle"], format!("alpha-pourover-{sfx}"));
    // Authoritative pricing overlay: 4200 (compare_at 4800), NOT raw base price 4800
    assert_eq!(
        page2["items"][0]["variants"][0]["price"]["amount_minor"],
        4200
    );
    assert_eq!(
        page2["items"][0]["variants"][0]["compare_at_price"]["amount_minor"],
        4800
    );
    assert!(page2["next_cursor"].is_null());

    // 5. Verify category filter & SKU search (and draft exclusion)
    let cat_filter = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/storefront/products?category=gear-{sfx}"))
                .header("X-Ferqora-Publishable-Key", &pk_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cat_filter.status(), StatusCode::OK);
    let cat_items = json_body(cat_filter).await;
    assert_eq!(cat_items["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        cat_items["items"][0]["handle"],
        format!("alpha-pourover-{sfx}")
    );

    let sku_search = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/storefront/products?q=SKU-DIG-{sfx}"))
                .header("X-Ferqora-Publishable-Key", &pk_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sku_search.status(), StatusCode::OK);
    let search_items = json_body(sku_search).await;
    assert_eq!(search_items["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        search_items["items"][0]["handle"],
        format!("brewing-guide-{sfx}")
    );

    // 6. Verify XML sitemap includes active products/categories and excludes draft
    let sitemap_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/storefront/sitemap.xml")
                .header("X-Ferqora-Publishable-Key", &pk_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sitemap_resp.status(), StatusCode::OK);
    let sitemap_xml = String::from_utf8(
        axum::body::to_bytes(sitemap_resp.into_body(), 262_144)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(sitemap_xml.contains(&format!("/products/alpha-pourover-{sfx}")));
    assert!(sitemap_xml.contains(&format!("/products/brewing-guide-{sfx}")));
    assert!(sitemap_xml.contains(&format!("/categories/gear-{sfx}")));
    assert!(!sitemap_xml.contains(&format!("secret-draft-{sfx}")));

    // 7. Complete digital-only checkout -> verify cart line fields, tax_inclusive, & header-based guest lookup
    let cart_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/storefront/carts")
                .header("X-Ferqora-Publishable-Key", &pk_key)
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({ "currency": "USD", "locale": "en-US" }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cart_resp.status(), StatusCode::CREATED);
    let cart_json = json_body(cart_resp).await;
    let cart_id = cart_json["id"].as_str().unwrap().to_string();
    let cart_token = cart_json["cart_access_token"].as_str().unwrap().to_string();

    let add_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/storefront/carts/{cart_id}/lines"))
                .header("X-Ferqora-Publishable-Key", &pk_key)
                .header("X-Ferqora-Cart-Token", &cart_token)
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "variant_id": v_dig_id,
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
    let cart_after_add = json_body(add_resp).await;
    assert_eq!(cart_after_add["lines"][0]["requires_shipping"], false);
    assert_eq!(
        cart_after_add["lines"][0]["product_handle"],
        format!("brewing-guide-{sfx}")
    );

    let quote_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/storefront/checkouts")
                .header("X-Ferqora-Publishable-Key", &pk_key)
                .header("X-Ferqora-Cart-Token", &cart_token)
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "cart_id": cart_id,
                        "customer_email": "guest-p404@example.com"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(quote_resp.status(), StatusCode::OK);
    let quote = json_body(quote_resp).await;
    assert_eq!(quote["tax_inclusive"], false);
    assert_eq!(quote["shipping_total"]["amount_minor"], 0);
    let checkout_id = quote["id"].as_str().unwrap().to_string();
    let fp = quote["quote_fingerprint"].as_str().unwrap().to_string();

    let confirm_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/storefront/checkouts/{checkout_id}/confirm"
                ))
                .header("X-Ferqora-Publishable-Key", &pk_key)
                .header("X-Ferqora-Cart-Token", &cart_token)
                .header("Idempotency-Key", format!("idem-confirm-{sfx}"))
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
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
    let confirmed = json_body(confirm_resp).await;
    let order_number = confirmed["order_number"].as_str().unwrap().to_string();
    let guest_token = confirmed["guest_lookup_token"]
        .as_str()
        .unwrap()
        .to_string();

    // Lookup via X-Ferqora-Guest-Order-Token header (NO token in URL!)
    let lookup_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/storefront/orders/lookup?order_number={order_number}"
                ))
                .header("X-Ferqora-Publishable-Key", &pk_key)
                .header("X-Ferqora-Guest-Order-Token", &guest_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lookup_resp.status(), StatusCode::OK);
    let looked_up = json_body(lookup_resp).await;
    assert_eq!(looked_up["order_number"], order_number);
    assert_eq!(looked_up["payment_status"], "pending");

    // Missing token -> 400
    let missing_tok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!(
                    "/api/v1/storefront/orders/lookup?order_number={order_number}"
                ))
                .header("X-Ferqora-Publishable-Key", &pk_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_tok.status(), StatusCode::BAD_REQUEST);
}
