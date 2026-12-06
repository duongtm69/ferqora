//! Phase 3-06 Real PostgreSQL 16 Integration & Concurrency Test Suite
//! Covers P3-06-10 items 1–47:
//! - Multi-location deterministic allocation & split fulfillment
//! - Idempotent reservations, commitment, expiration sweeping, race commit-vs-expire
//! - Late payment success stock-shortage reconciliation exception (zero negative inventory)
//! - Concurrency: 10 buyers vs 3 units, multi-location concurrent reservations, concurrent
//!   expiry workers, concurrent adjustment + reservation
//! - Fulfillment state machine, multi-location split fulfillment, partial shipments,
//!   duplicate shipment idempotency, over-shipment rejection, delivery confirmation, cancellation
//! - Returns lifecycle, RBAC guard, mandatory receipt before inspection, idempotent restock,
//!   quarantine/damaged non-sellable isolation, durable refund request -> fail -> retry ->
//!   delayed reconciliation, over-refund ceiling protection
//! - Cycle counts: expected/reserved/allocated snapshot, discrepancy escalation, approval
//!   without altering reserved/allocated, duplicate approval rejection, movement immutability

mod common;

use std::{collections::HashMap, sync::Arc};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_catalog::{CreateProductInput, CreateVariantInput, PgCatalogRepository};
use ferqora_checkout::{
    CheckoutAddress, CheckoutConfirmInput, CheckoutQuoteInput, PgCheckoutOrchestrator,
};
use ferqora_foundation::{
    sign_stripe_webhook_header, CheckoutId, CurrencyCode, LocationId, MigrationRunner, Money,
    OrderId, PaymentIntentId, RequestId, ReservationId, StoreId, UserId, VariantId,
};
use ferqora_identity::{PgIdentityRepository, SystemRole};
use ferqora_inventory::{
    run_with_serialization_retry, AdjustInventoryInput, AllocationPolicy, PgInventoryRepository,
};
use ferqora_payment::PgPaymentRepository;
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
    vars.insert(
        "FERQORA_STRIPE_WEBHOOK_SECRET".to_string(),
        "whsec_test_p306_secret_0123456789abcdef".to_string(),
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
    let bytes = axum::body::to_bytes(resp.into_body(), 131_072)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!({}))
}

async fn seed_store_with_product(
    state: &ApiAppState,
    prefix: &str,
    initial_stock: i64,
    price_minor: i64,
) -> (StoreId, String, UserId, VariantId, LocationId) {
    let slug = format!("{prefix}-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &slug,
        &format!("Store {prefix}"),
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let owner_tok = format!("tok_{prefix}_{}", Uuid::new_v4().simple());
    let (owner_user, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("{prefix}-owner-{}@test.com", Uuid::new_v4().simple()),
        SystemRole::Owner,
        &owner_tok,
        true,
        true,
    )
    .await
    .unwrap();

    let scope = StoreScopeGuard::new(store_id);
    let mut tx = state.pool.begin().await.unwrap();
    let prod = PgCatalogRepository::create_product_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateProductInput {
            title: format!("Widget {prefix}"),
            handle: format!("widget-{slug}"),
            description_html: Some("<p>Test</p>".to_string()),
            status: "active".to_string(),
            tax_class: "standard".to_string(),
            variants: vec![CreateVariantInput {
                sku: format!("SKU-{}", &Uuid::new_v4().simple().to_string()[..8]),
                title: "Default".to_string(),
                price: Money::new(price_minor, CurrencyCode::USD).unwrap(),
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

    let variant_id = prod.variants[0].id;
    let (default_loc_uuid,): (Uuid,) = sqlx::query_as(
        "SELECT id FROM inventory_locations WHERE store_id = $1 AND active = true ORDER BY priority ASC, created_at ASC LIMIT 1",
    )
    .bind(store_id.as_uuid())
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    let default_loc = LocationId::from_uuid(default_loc_uuid);
    if initial_stock > 0 {
        PgInventoryRepository::adjust_stock_in_tx(
            &mut tx,
            scope,
            owner_user,
            RequestId::new(),
            &AdjustInventoryInput {
                variant_id,
                location_id: Some(default_loc),
                quantity_delta: initial_stock,
                reason: "Initial test stock seed".to_string(),
                reason_code: Some("initial_seed".to_string()),
                idempotency_key: None,
            },
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();

    (store_id, owner_tok, owner_user, variant_id, default_loc)
}

async fn place_and_pay_order(
    state: &ApiAppState,
    store_id: StoreId,
    variant_id: VariantId,
    qty: u32,
    pay_via_stripe: bool,
) -> (OrderId, Uuid, PaymentIntentId) {
    let scope = StoreScopeGuard::new(store_id);
    let cart = ferqora_cart::PgCartRepository::create_cart(
        &state.pool,
        scope,
        None,
        CurrencyCode::USD,
        "en-US",
    )
    .await
    .unwrap();
    let cart_token = cart.cart_access_token.clone().unwrap();
    ferqora_cart::PgCartRepository::add_or_increment_line(
        &state.pool,
        scope,
        cart.id,
        Some(&cart_token),
        &ferqora_cart::AddCartLineInput {
            variant_id,
            quantity: qty,
            expected_version: cart.version,
        },
    )
    .await
    .unwrap();

    let quote = PgCheckoutOrchestrator::create_or_quote_checkout(
        &state.pool,
        scope,
        Some(&cart_token),
        &CheckoutQuoteInput {
            cart_id: cart.id,
            customer_email: "buyer@test.com".to_string(),
            shipping_address: Some(CheckoutAddress {
                recipient_name: "Alice Buyer".to_string(),
                company: None,
                line1: "100 Main St".to_string(),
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

    let confirm_idem = format!("co-idem-{}", Uuid::new_v4());
    let (_, conf, _) = PgCheckoutOrchestrator::confirm_checkout(
        &state.pool,
        scope,
        quote.id,
        &confirm_idem,
        Some(&cart_token),
        &CheckoutConfirmInput {
            quote_fingerprint: quote.quote_fingerprint.clone(),
            payment_provider: "stripe_v1".to_string(),
            payment_method_type: None,
            return_url: None,
            require_3ds_action: false,
        },
    )
    .await
    .unwrap();

    let order_id = conf.order_id;
    let pi_id = conf.payment_intent_id;

    let (order_line_id,): (Uuid,) =
        sqlx::query_as("SELECT id FROM order_lines WHERE store_id = $1 AND order_id = $2 LIMIT 1")
            .bind(store_id.as_uuid())
            .bind(order_id.as_uuid())
            .fetch_one(&state.pool)
            .await
            .unwrap();

    if pay_via_stripe {
        let (pi_ref, acct_ref, amount_minor): (Option<String>, String, i64) = sqlx::query_as(
            "SELECT provider_intent_ref, provider_account_ref, amount_minor FROM payment_intents WHERE id = $1",
        )
        .bind(pi_id.as_uuid())
        .fetch_one(&state.pool)
        .await
        .unwrap();

        let event_payload = serde_json::json!({
            "id": format!("evt_{}", Uuid::new_v4().simple()),
            "account": acct_ref,
            "type": "payment_intent.succeeded",
            "data": {
                "object": {
                    "id": pi_ref.unwrap_or_else(|| format!("pi_{}", pi_id.as_uuid().simple())),
                    "amount": amount_minor,
                    "currency": "USD",
                    "status": "succeeded",
                    "metadata": {
                        "store_id": store_id.to_string(),
                        "order_id": order_id.to_string(),
                        "payment_intent_id": pi_id.to_string()
                    }
                }
            }
        })
        .to_string();
        let now_secs = chrono::Utc::now().timestamp();
        let sig = sign_stripe_webhook_header(
            b"whsec_test_p306_secret_0123456789abcdef",
            now_secs,
            event_payload.as_bytes(),
        );
        let wh_res = PgPaymentRepository::process_stripe_webhook(
            &state.pool,
            b"whsec_test_p306_secret_0123456789abcdef",
            now_secs,
            &sig,
            event_payload.as_bytes(),
        )
        .await
        .unwrap();
        assert!(wh_res.received);
    }

    (order_id, order_line_id, pi_id)
}

// =============================================================================
// TEST 1: Multi-location allocation, idempotent reservation, expiry, late payment
//         shortage reconciliation, and cross-store isolation
// =============================================================================
#[tokio::test]
async fn p3_06_reservations_multilocation_split_idempotency_expiry_and_late_payment() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());

    let (store_a, owner_a, owner_a_id, var_a, loc_a1) =
        seed_store_with_product(&state, "inv1a", 2, 2500).await;
    let (_store_b, owner_b, _, _, _) = seed_store_with_product(&state, "inv1b", 10, 2500).await;
    let scope_a = StoreScopeGuard::new(store_a);

    // 1. Create second location WH-B (priority 20) via HTTP API
    let loc_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/inventory/locations")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", format!("loc-b-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "code": "wh_west",
                        "name": "West Distribution Center",
                        "location_type": "distribution_center",
                        "country_code": "US",
                        "region_code": "CA",
                        "priority": 20,
                        "active": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(loc_resp.status(), StatusCode::CREATED);
    let loc_b_json = json_body(loc_resp).await;
    let loc_a2: LocationId = loc_b_json["id"].as_str().unwrap().parse().unwrap();

    // Update WH-B priority via PATCH
    let patch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/admin/inventory/locations/{loc_a2}"))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"priority": 15, "expected_version": 1}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_resp.status(), StatusCode::OK);
    assert_eq!(json_body(patch_resp).await["priority"], 15);

    // Cross-store isolation: Store B must NOT see Store A's locations
    let loc_b_list = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/inventory/locations")
                .header("authorization", format!("Bearer {owner_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let b_locs = json_body(loc_b_list).await;
    assert!(!b_locs["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l["id"].as_str() == Some(&loc_a2.to_string())));

    // Seed 4 units at WH-B via HTTP adjustment (auto-creates balance row!)
    let adj_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/inventory/adjustments")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", format!("adj-whb-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": var_a,
                        "location_id": loc_a2,
                        "quantity_delta": 4,
                        "reason": "Initial West DC receiving",
                        "reason_code": "receiving"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(adj_resp.status(), StatusCode::OK);

    // 2. Reject split when policy.allow_split_fulfillment == false (request 5: WH-A has 2, WH-B has 4)
    let mut tx = state.pool.begin().await.unwrap();
    let no_split = AllocationPolicy {
        allow_split_fulfillment: false,
        ..Default::default()
    };
    let err = PgInventoryRepository::allocate_and_reserve_in_tx(
        &mut tx,
        scope_a,
        CheckoutId::new(),
        None,
        &[(var_a, 5)],
        &no_split,
        15,
        Some("idem-nosplit"),
    )
    .await
    .unwrap_err();
    assert!(format!("{err:?}").contains("INSUFFICIENT_STOCK"));
    tx.rollback().await.unwrap();

    // 3. Multi-location split reservation (request 5 -> 2 from loc_a1 + 3 from loc_a2) + idempotency
    let co1 = CheckoutId::new();
    let idem1 = format!("res-split-{}", Uuid::new_v4());
    let mut tx = state.pool.begin().await.unwrap();
    let (res1, plans1) = PgInventoryRepository::allocate_and_reserve_in_tx(
        &mut tx,
        scope_a,
        co1,
        None,
        &[(var_a, 5)],
        &AllocationPolicy::default(),
        15,
        Some(&idem1),
    )
    .await
    .unwrap();
    assert_eq!(res1.len(), 2);
    assert!(plans1[0].is_split);
    // Replay with identical idempotency key inside tx -> returns same 2 reservations, NO double reserve!
    let (res1_dup, _) = PgInventoryRepository::allocate_and_reserve_in_tx(
        &mut tx,
        scope_a,
        co1,
        None,
        &[(var_a, 5)],
        &AllocationPolicy::default(),
        15,
        Some(&idem1),
    )
    .await
    .unwrap();
    assert_eq!(res1_dup.len(), 2);
    assert_eq!(res1_dup[0].id, res1[0].id);
    tx.commit().await.unwrap();

    // Verify persisted balances: loc_a1 (oh=2, res=2, alloc=0, ats=0), loc_a2 (oh=4, res=3, alloc=0, ats=1)
    let bal1 = PgInventoryRepository::get_stock_level(&state.pool, scope_a, var_a, loc_a1)
        .await
        .unwrap();
    let bal2 = PgInventoryRepository::get_stock_level(&state.pool, scope_a, var_a, loc_a2)
        .await
        .unwrap();
    assert_eq!(
        (
            bal1.on_hand,
            bal1.reserved,
            bal1.allocated,
            bal1.available_to_sell
        ),
        (2, 2, 0, 0)
    );
    assert_eq!(
        (
            bal2.on_hand,
            bal2.reserved,
            bal2.allocated,
            bal2.available_to_sell
        ),
        (4, 3, 0, 1)
    );

    // Reject double allocation (requesting 2 more when only 1 available)
    let mut tx = state.pool.begin().await.unwrap();
    let double_err = PgInventoryRepository::allocate_and_reserve_in_tx(
        &mut tx,
        scope_a,
        CheckoutId::new(),
        None,
        &[(var_a, 2)],
        &AllocationPolicy::default(),
        15,
        None,
    )
    .await
    .unwrap_err();
    assert!(format!("{double_err:?}").contains("INSUFFICIENT_STOCK"));
    tx.rollback().await.unwrap();

    // Commit reservation for loc_a1 (qty=2): reserved -> allocated, available unchanged (0)
    let res_loc1 = res1.iter().find(|r| r.location_id == loc_a1).unwrap().id;
    let res_loc2 = res1.iter().find(|r| r.location_id == loc_a2).unwrap().id;
    let mut tx = state.pool.begin().await.unwrap();
    let committed = PgInventoryRepository::commit_reservation_in_tx(&mut tx, scope_a, res_loc1)
        .await
        .unwrap();
    assert_eq!(committed.status.as_str(), "committed");
    tx.commit().await.unwrap();
    let bal1_after = PgInventoryRepository::get_stock_level(&state.pool, scope_a, var_a, loc_a1)
        .await
        .unwrap();
    assert_eq!(
        (
            bal1_after.on_hand,
            bal1_after.reserved,
            bal1_after.allocated,
            bal1_after.available_to_sell
        ),
        (2, 0, 2, 0),
        "Commit must convert reserved->allocated without increasing available"
    );

    // Expire second reservation (loc_a2 qty=3) via sweeper
    sqlx::query(
        "UPDATE inventory_reservations SET expires_at = now() - interval '5 minutes' WHERE id = $1",
    )
    .bind(res_loc2.as_uuid())
    .execute(&state.pool)
    .await
    .unwrap();
    let swept = PgInventoryRepository::sweep_expired_reservations(&state.pool, 50)
        .await
        .unwrap();
    assert!(!swept.is_empty());
    let bal2_after_exp =
        PgInventoryRepository::get_stock_level(&state.pool, scope_a, var_a, loc_a2)
            .await
            .unwrap();
    assert_eq!(
        (
            bal2_after_exp.on_hand,
            bal2_after_exp.reserved,
            bal2_after_exp.allocated,
            bal2_after_exp.available_to_sell
        ),
        (4, 0, 0, 4),
        "Expired reservation must release reserved stock cleanly"
    );

    // 4. Late payment success after reservation expiration when stock is gone!
    // Place an unpaid order for 4 units (all remaining stock at loc_a2), expire its reservation,
    // adjust stock down to 0, then deliver late Stripe `payment_intent.succeeded` webhook!
    let (late_order_id, _, late_pi_id) =
        place_and_pay_order(&state, store_a, var_a, 4, false).await;
    sqlx::query("UPDATE inventory_reservations SET expires_at = now() - interval '5 minutes' WHERE order_id = $1")
        .bind(late_order_id.as_uuid())
        .execute(&state.pool)
        .await
        .unwrap();
    let _ = PgInventoryRepository::sweep_expired_reservations(&state.pool, 50)
        .await
        .unwrap();

    // Remove the 4 available units at loc_a2 so stock is now unavailable when late webhook arrives
    let mut tx = state.pool.begin().await.unwrap();
    PgInventoryRepository::adjust_stock_in_tx(
        &mut tx,
        scope_a,
        owner_a_id,
        RequestId::new(),
        &AdjustInventoryInput {
            variant_id: var_a,
            location_id: Some(loc_a2),
            quantity_delta: -4,
            reason: "Sold to walk-in buyer".to_string(),
            reason_code: Some("walk_in_sale".to_string()),
            idempotency_key: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Deliver late Stripe webhook `payment_intent.succeeded`
    let (pi_ref, acct_ref, amount_minor): (Option<String>, String, i64) = sqlx::query_as(
        "SELECT provider_intent_ref, provider_account_ref, amount_minor FROM payment_intents WHERE id = $1",
    )
    .bind(late_pi_id.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    let event_payload = serde_json::json!({
        "id": format!("evt_late_{}", Uuid::new_v4().simple()),
        "account": acct_ref,
        "type": "payment_intent.succeeded",
        "data": {
            "object": {
                "id": pi_ref.unwrap(),
                "amount": amount_minor,
                "currency": "USD",
                "status": "succeeded",
                "metadata": {
                    "store_id": store_a.to_string(),
                    "order_id": late_order_id.to_string(),
                    "payment_intent_id": late_pi_id.to_string()
                }
            }
        }
    })
    .to_string();
    let now_secs = chrono::Utc::now().timestamp();
    let sig = sign_stripe_webhook_header(
        b"whsec_test_p306_secret_0123456789abcdef",
        now_secs,
        event_payload.as_bytes(),
    );
    let wh = PgPaymentRepository::process_stripe_webhook(
        &state.pool,
        b"whsec_test_p306_secret_0123456789abcdef",
        now_secs,
        &sig,
        event_payload.as_bytes(),
    )
    .await
    .unwrap();
    assert!(wh.received);

    // Assert payment evidence preserved, order NOT falsely confirmed, zero negative stock, exception logged!
    let (pi_status, recon_status): (String, String) =
        sqlx::query_as("SELECT status, reconciliation_status FROM payment_intents WHERE id = $1")
            .bind(late_pi_id.as_uuid())
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(pi_status, "captured");
    assert_eq!(recon_status, "needs_reconciliation");

    let (ord_status,): (String,) = sqlx::query_as("SELECT order_status FROM orders WHERE id = $1")
        .bind(late_order_id.as_uuid())
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(
        ord_status, "placed",
        "Order must NOT be marked confirmed when late payment cannot allocate stock"
    );

    let bal2_final = PgInventoryRepository::get_stock_level(&state.pool, scope_a, var_a, loc_a2)
        .await
        .unwrap();
    assert_eq!(
        bal2_final.available_to_sell, 0,
        "Available must never go negative"
    );

    let exc_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/v1/admin/inventory/reconciliation-exceptions?order_id={late_order_id}"
                ))
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exc_resp.status(), StatusCode::OK);
    let exc_json = json_body(exc_resp).await;
    assert_eq!(exc_json["items"].as_array().unwrap().len(), 1);
    assert_eq!(
        exc_json["items"][0]["exception_type"],
        "late_payment_stock_shortage"
    );
}

// =============================================================================
// TEST 2: Concurrency — 10 buyers vs 3 units, multi-location concurrent reserve,
//         commit-vs-expire race, concurrent expiry workers, concurrent adjust
// =============================================================================
#[tokio::test]
async fn p3_06_concurrency_buyers_race_expiry_commit_and_workers() {
    let state = setup_state().await;
    let (store_id, _, owner_id, var_id, loc1) =
        seed_store_with_product(&state, "conc", 3, 1500).await;
    let scope = StoreScopeGuard::new(store_id);

    // 1. 10 concurrent buyers compete for 3 units -> EXACTLY 3 succeed, 7 fail, zero oversell!
    let mut handles = Vec::new();
    for _ in 0..10 {
        let pool = state.pool.clone();
        handles.push(tokio::spawn(async move {
            run_with_serialization_retry(4, || {
                let pool = pool.clone();
                async move {
                    let mut tx = pool.begin().await?;
                    let res = PgInventoryRepository::allocate_and_reserve_in_tx(
                        &mut tx,
                        scope,
                        CheckoutId::new(),
                        None,
                        &[(var_id, 1)],
                        &AllocationPolicy::default(),
                        15,
                        None,
                    )
                    .await?;
                    tx.commit().await?;
                    Ok(res.0)
                }
            })
            .await
        }));
    }
    let mut winners = 0_usize;
    let mut losers = 0_usize;
    let mut winner_res_ids: Vec<ReservationId> = Vec::new();
    for h in handles {
        match h.await.unwrap() {
            Ok(rs) => {
                winners += 1;
                winner_res_ids.push(rs[0].id);
            }
            Err(_) => losers += 1,
        }
    }
    assert_eq!(winners, 3, "Exactly 3 of 10 buyers must win 3 units");
    assert_eq!(
        losers, 7,
        "Exactly 7 of 10 buyers must lose with INSUFFICIENT_STOCK"
    );

    let bal = PgInventoryRepository::get_stock_level(&state.pool, scope, var_id, loc1)
        .await
        .unwrap();
    assert_eq!(
        (
            bal.on_hand,
            bal.reserved,
            bal.allocated,
            bal.available_to_sell
        ),
        (3, 3, 0, 0)
    );

    // 2. Race reservation commitment against expiration sweeper (must yield EXACTLY ONE transition!)
    let target_res = winner_res_ids[0];
    sqlx::query(
        "UPDATE inventory_reservations SET expires_at = now() - interval '1 second' WHERE id = $1",
    )
    .bind(target_res.as_uuid())
    .execute(&state.pool)
    .await
    .unwrap();

    let p1 = state.pool.clone();
    let p2 = state.pool.clone();
    let (commit_r, sweep_r) = tokio::join!(
        async move {
            let mut tx = p1.begin().await.unwrap();
            let r =
                PgInventoryRepository::commit_reservation_in_tx(&mut tx, scope, target_res).await;
            if r.is_ok() {
                let _ = tx.commit().await;
            }
            r
        },
        async move { PgInventoryRepository::sweep_expired_reservations(&p2, 50).await }
    );
    let _ = (commit_r, sweep_r);

    // Follow-up sweeper tick catches any row skipped by SKIP LOCKED during an aborted commit
    let _ = PgInventoryRepository::sweep_expired_reservations(&state.pool, 50)
        .await
        .unwrap();

    let (final_res_status,): (String,) =
        sqlx::query_as("SELECT status FROM inventory_reservations WHERE id = $1")
            .bind(target_res.as_uuid())
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert!(
        final_res_status == "committed" || final_res_status == "expired",
        "Race must result in exactly one valid state (got {final_res_status})"
    );

    // 3. Concurrent expiry workers racing on remaining 2 expired reservations -> zero double-release!
    for rid in &winner_res_ids[1..] {
        sqlx::query("UPDATE inventory_reservations SET expires_at = now() - interval '5 minutes' WHERE id = $1")
            .bind(rid.as_uuid())
            .execute(&state.pool)
            .await
            .unwrap();
    }
    let pw1 = state.pool.clone();
    let pw2 = state.pool.clone();
    let (w1, w2) = tokio::join!(
        async move {
            PgInventoryRepository::sweep_expired_reservations(&pw1, 50)
                .await
                .unwrap()
        },
        async move {
            PgInventoryRepository::sweep_expired_reservations(&pw2, 50)
                .await
                .unwrap()
        }
    );
    let total_released: usize = w1
        .iter()
        .chain(w2.iter())
        .filter(|e| e.store_id == store_id)
        .count();
    assert_eq!(
        total_released, 2,
        "2 expired reservations must be released exactly once across 2 workers"
    );

    // 4. Concurrent adjustment (+5) and reservation (2) at 2 locations -> strict balance conservation!
    let mut tx = state.pool.begin().await.unwrap();
    let loc2 = PgInventoryRepository::create_location_in_tx(
        &mut tx,
        scope,
        owner_id,
        RequestId::new(),
        &ferqora_inventory::CreateStockLocationInput {
            code: "wh_conc_2".to_string(),
            name: "Concurrent WH 2".to_string(),
            location_type: "warehouse".to_string(),
            country_code: "US".to_string(),
            region_code: None,
            postal_code: None,
            priority: 10,
            active: true,
            capabilities: vec!["ship_to_customer".to_string()],
            shipping_zone_ids: vec![],
            allow_split_fulfillment: true,
        },
    )
    .await
    .unwrap();
    PgInventoryRepository::ensure_stock_level_in_tx(&mut tx, scope, var_id, loc2.id, 4, false)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let pa = state.pool.clone();
    let pb = state.pool.clone();
    let (adj_res, res_res) = tokio::join!(
        async move {
            let mut tx = pa.begin().await.unwrap();
            let b = PgInventoryRepository::adjust_stock_in_tx(
                &mut tx,
                scope,
                owner_id,
                RequestId::new(),
                &AdjustInventoryInput {
                    variant_id: var_id,
                    location_id: Some(loc2.id),
                    quantity_delta: 5,
                    reason: "Concurrent restock".to_string(),
                    reason_code: Some("receiving".to_string()),
                    idempotency_key: None,
                },
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
            b
        },
        async move {
            let mut tx = pb.begin().await.unwrap();
            let r = PgInventoryRepository::allocate_and_reserve_in_tx(
                &mut tx,
                scope,
                CheckoutId::new(),
                None,
                &[(var_id, 2)],
                &AllocationPolicy::default(),
                15,
                None,
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
            r
        }
    );
    let _ = (adj_res, res_res);
    let levels = PgInventoryRepository::list_stock_levels(&state.pool, scope, Some(var_id), None)
        .await
        .unwrap();
    let sum_on_hand: i64 = levels.iter().map(|l| l.on_hand).sum();
    let sum_reserved: i64 = levels.iter().map(|l| l.reserved).sum();
    let sum_allocated: i64 = levels.iter().map(|l| l.allocated).sum();
    let sum_ats: i64 = levels.iter().map(|l| l.available_to_sell).sum();
    assert_eq!(sum_on_hand, 12); // 3 + 4 + 5
    assert_eq!(sum_reserved, 2);
    assert_eq!(sum_on_hand - sum_reserved - sum_allocated, sum_ats);
}

// =============================================================================
// TEST 3: Fulfillment workflow — split locations, partial shipments, idempotent
//         deduction, over-shipment guard, delivery confirmation, cancellation
// =============================================================================
#[tokio::test]
async fn p3_06_fulfillment_split_partial_shipments_idempotent_deduction_and_cancel() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());

    let (store_id, owner_tok, owner_id, var_id, loc1) =
        seed_store_with_product(&state, "ful3", 2, 5000).await;
    let scope = StoreScopeGuard::new(store_id);

    // Create WH-2 with 3 units so a 4-unit order splits deterministically: 2@loc1 + 2@loc2
    let mut tx = state.pool.begin().await.unwrap();
    let loc2 = PgInventoryRepository::create_location_in_tx(
        &mut tx,
        scope,
        owner_id,
        RequestId::new(),
        &ferqora_inventory::CreateStockLocationInput {
            code: "wh_ful_2".to_string(),
            name: "Second WH".to_string(),
            location_type: "warehouse".to_string(),
            country_code: "US".to_string(),
            region_code: None,
            postal_code: None,
            priority: 20,
            active: true,
            capabilities: vec!["ship_to_customer".to_string()],
            shipping_zone_ids: vec![],
            allow_split_fulfillment: true,
        },
    )
    .await
    .unwrap();
    PgInventoryRepository::ensure_stock_level_in_tx(&mut tx, scope, var_id, loc2.id, 3, false)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // Place & pay for 4 units (allocated: 2@loc1, 2@loc2)
    let (order_id, order_line_id, _) = place_and_pay_order(&state, store_id, var_id, 4, true).await;

    // Create Fulfillment 1 at loc1 (qty 2) and Fulfillment 2 at loc2 (qty 2)
    let f1_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/fulfillments")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("f1-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "order_id": order_id,
                        "location_id": loc1,
                        "lines": [{"order_line_id": order_line_id, "quantity": 2}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(f1_resp.status(), StatusCode::CREATED);
    let f1 = json_body(f1_resp).await;
    let f1_id = f1["id"].as_str().unwrap().to_string();
    let f1_line_id = f1["lines"][0]["id"].as_str().unwrap().to_string();

    // Order must STILL be `unfulfilled` until shipped!
    let (ord_f_status,): (String,) =
        sqlx::query_as("SELECT fulfillment_status FROM orders WHERE id = $1")
            .bind(order_id.as_uuid())
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(ord_f_status, "unfulfilled");

    // Advance F1: allocated -> picking -> packed
    for (next_st, ver) in [("picking", 1), ("packed", 2)] {
        let p = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/admin/fulfillments/{f1_id}"))
                    .header("authorization", format!("Bearer {owner_tok}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({"status": next_st, "expected_version": ver}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(p.status(), StatusCode::OK);
    }

    // Partial Shipment 1a: ship 1 of 2 units at loc1 + duplicate idempotency replay
    let ship1_idem = format!("shp-1a-{}", Uuid::new_v4());
    let ship1_body = serde_json::json!({
        "carrier": "UPS",
        "tracking_number": "1Z-PARTIAL-1",
        "lines": [{"fulfillment_line_id": f1_line_id, "quantity": 1}]
    })
    .to_string();
    let s1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/fulfillments/{f1_id}/shipments"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", &ship1_idem)
                .header("content-type", "application/json")
                .body(Body::from(ship1_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s1.status(), StatusCode::CREATED);
    let s1_json = json_body(s1).await;
    let s1_id = s1_json["id"].as_str().unwrap().to_string();

    // Replay duplicate shipment confirmation -> MUST NOT deduct stock twice!
    let s1_dup = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/fulfillments/{f1_id}/shipments"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", &ship1_idem)
                .header("content-type", "application/json")
                .body(Body::from(ship1_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s1_dup.status(), StatusCode::CREATED);

    let bal1_mid = PgInventoryRepository::get_stock_level(&state.pool, scope, var_id, loc1)
        .await
        .unwrap();
    assert_eq!(
        (bal1_mid.on_hand, bal1_mid.allocated),
        (1, 1),
        "Partial shipment of 1 unit must deduct on_hand & allocated by exactly 1 even on replay"
    );

    // Reject over-shipment (requesting 2 when only 1 left on F1)
    let over_s = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/fulfillments/{f1_id}/shipments"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("shp-over-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "carrier": "UPS",
                        "tracking_number": "1Z-OVER",
                        "lines": [{"fulfillment_line_id": f1_line_id, "quantity": 2}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(over_s.status(), StatusCode::CONFLICT);

    // Order is `partially_fulfilled` (1 of 4 shipped)
    let (ord_f_mid,): (String,) =
        sqlx::query_as("SELECT fulfillment_status FROM orders WHERE id = $1")
            .bind(order_id.as_uuid())
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(ord_f_mid, "partially_fulfilled");

    // Cannot cancel F1 now that 1 unit shipped!
    let cancel_shipped = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/admin/fulfillments/{f1_id}"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"status": "cancelled", "expected_version": 4}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cancel_shipped.status(), StatusCode::CONFLICT);

    // Ship remaining 1 unit of F1 (multiple shipments per fulfillment!)
    let s1b = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/fulfillments/{f1_id}/shipments"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("shp-1b-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "carrier": "UPS",
                        "tracking_number": "1Z-PARTIAL-2",
                        "lines": [{"fulfillment_line_id": f1_line_id, "quantity": 1}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s1b.status(), StatusCode::CREATED);
    let s1b_id = json_body(s1b).await["id"].as_str().unwrap().to_string();

    // Deliver both shipments of F1 -> F1 becomes `delivered`
    for sid in [s1_id, s1b_id] {
        let d = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!(
                        "/api/v1/admin/fulfillments/{f1_id}/shipments/{sid}"
                    ))
                    .header("authorization", format!("Bearer {owner_tok}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({"status": "delivered", "expected_version": 1})
                            .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(d.status(), StatusCode::OK);
    }
    let f1_get = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!("/api/v1/admin/fulfillments/{f1_id}"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(json_body(f1_get).await["status"], "delivered");

    // Create F2 at loc2 (qty 2), test cancelling an unshipped fulfillment first, then recreate & ship!
    let f2_temp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/fulfillments")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("f2-tmp-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "order_id": order_id,
                        "location_id": loc2.id,
                        "lines": [{"order_line_id": order_line_id, "quantity": 2}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(f2_temp.status(), StatusCode::CREATED);
    let f2_tmp_id = json_body(f2_temp).await["id"].as_str().unwrap().to_string();

    let cancel_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/admin/fulfillments/{f2_tmp_id}"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"status": "cancelled", "expected_version": 1}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cancel_ok.status(), StatusCode::OK);

    // Recreate F2 and ship all 2 units at loc2 -> order becomes `fulfilled`!
    let f2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/fulfillments")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("f2-real-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "order_id": order_id,
                        "location_id": loc2.id,
                        "lines": [{"order_line_id": order_line_id, "quantity": 2}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let f2_id = json_body(f2).await["id"].as_str().unwrap().to_string();
    let s2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/fulfillments/{f2_id}/shipments"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("shp-2-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "carrier": "FedEx",
                        "tracking_number": "FX-88888"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s2.status(), StatusCode::CREATED);

    let (ord_f_final,): (String,) =
        sqlx::query_as("SELECT fulfillment_status FROM orders WHERE id = $1")
            .bind(order_id.as_uuid())
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(ord_f_final, "fulfilled");

    let bal1_end = PgInventoryRepository::get_stock_level(&state.pool, scope, var_id, loc1)
        .await
        .unwrap();
    let bal2_end = PgInventoryRepository::get_stock_level(&state.pool, scope, var_id, loc2.id)
        .await
        .unwrap();
    assert_eq!((bal1_end.on_hand, bal1_end.allocated), (0, 0));
    assert_eq!((bal2_end.on_hand, bal2_end.allocated), (1, 0));
}

// =============================================================================
// TEST 4: Returns — RBAC, mandatory receipt before inspection, idempotent restock,
//         quarantine isolation, durable refund fail -> retry -> reconcile, over-refund guard
// =============================================================================
#[tokio::test]
async fn p3_06_returns_inspection_restock_quarantine_and_durable_refund_reconciliation() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());

    let (store_id, owner_tok, owner_id, var_id, loc1) =
        seed_store_with_product(&state, "ret4", 10, 4000).await;
    let scope = StoreScopeGuard::new(store_id);

    // Create CatalogManager (lacks ReturnsWrite & RefundsApprove -> 403)
    let unauth_tok = format!("cat_ret4_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("cat-ret4-{}@test.com", Uuid::new_v4().simple()),
        SystemRole::CatalogManager,
        &unauth_tok,
        true,
        false,
    )
    .await
    .unwrap();

    // Place, pay, and ship an order for 4 units ($40 each -> $160 + shipping + tax)
    let (order_id, order_line_id, pi_id) =
        place_and_pay_order(&state, store_id, var_id, 4, true).await;
    let f = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/fulfillments")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("f-ret4-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "order_id": order_id,
                        "location_id": loc1,
                        "lines": [{"order_line_id": order_line_id, "quantity": 4}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let f_id = json_body(f).await["id"].as_str().unwrap().to_string();
    let s = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/fulfillments/{f_id}/shipments"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("s-ret4-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"carrier": "DHL", "tracking_number": "DHL-RET4"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s.status(), StatusCode::CREATED);

    // Stock after shipping 4 of 10: on_hand = 6, allocated = 0, ats = 6
    let bal_pre = PgInventoryRepository::get_stock_level(&state.pool, scope, var_id, loc1)
        .await
        .unwrap();
    assert_eq!((bal_pre.on_hand, bal_pre.available_to_sell), (6, 6));

    // 1. Create partial return for 2 of 4 units
    let ret1_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/returns")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("ret1-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "order_id": order_id,
                        "reason": "Wrong size ordered",
                        "resolution_type": "refund",
                        "lines": [{"order_line_id": order_line_id, "quantity": 2}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ret1_resp.status(), StatusCode::CREATED);
    let ret1 = json_body(ret1_resp).await;
    let ret1_id = ret1["id"].as_str().unwrap().to_string();
    let ret1_line_id: Uuid = ret1["lines"][0]["id"].as_str().unwrap().parse().unwrap();
    let snapshot_refund_minor = ret1["refund_amount_minor"].as_i64().unwrap();
    assert!(
        snapshot_refund_minor >= 8000,
        "Refund amount must derive from order_lines snapshot"
    );

    // Unauthorized CatalogManager cannot approve return -> 403
    let unauth_approve = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/admin/returns/{ret1_id}"))
                .header("authorization", format!("Bearer {unauth_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"status": "approved", "expected_version": 1}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_approve.status(), StatusCode::FORBIDDEN);

    // Approve return -> stock MUST NOT restock yet!
    let appr = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/admin/returns/{ret1_id}"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"status": "approved", "expected_version": 1}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(appr.status(), StatusCode::OK);
    assert_eq!(
        PgInventoryRepository::get_stock_level(&state.pool, scope, var_id, loc1)
            .await
            .unwrap()
            .on_hand,
        6,
        "Approving a return must NOT increase on_hand"
    );

    // Attempting inspection BEFORE physical receipt -> rejected with 409!
    let early_insp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/returns/{ret1_id}/inspect"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "return_line_id": ret1_line_id,
                        "item_condition": "unopened",
                        "disposition": "restock"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(early_insp.status(), StatusCode::CONFLICT);

    // Mark physically `received` -> still not restocked until inspected!
    let recv = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/admin/returns/{ret1_id}"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"status": "received", "expected_version": 2}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(recv.status(), StatusCode::OK);
    assert_eq!(
        PgInventoryRepository::get_stock_level(&state.pool, scope, var_id, loc1)
            .await
            .unwrap()
            .on_hand,
        6
    );

    // Inspect as `unopened` + `restock` -> increases on_hand from 6 -> 8!
    let insp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/returns/{ret1_id}/inspect"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "return_line_id": ret1_line_id,
                        "item_condition": "unopened",
                        "disposition": "restock",
                        "execute_restock": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(insp.status(), StatusCode::OK);
    assert_eq!(json_body(insp).await["status"], "inspected");
    assert_eq!(
        PgInventoryRepository::get_stock_level(&state.pool, scope, var_id, loc1)
            .await
            .unwrap()
            .on_hand,
        8
    );

    // Calling restock a second time -> strictly idempotent, on_hand stays 8!
    let mut tx = state.pool.begin().await.unwrap();
    let _ = PgInventoryRepository::restock_return_line_in_tx(
        &mut tx,
        scope,
        owner_id,
        RequestId::new(),
        ret1_id.parse().unwrap(),
        ret1_line_id,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(
        PgInventoryRepository::get_stock_level(&state.pool, scope, var_id, loc1)
            .await
            .unwrap()
            .on_hand,
        8,
        "Duplicate restock must NEVER increment on_hand twice"
    );

    // 2. Second return (1 damaged unit) -> quarantine disposition MUST NOT increase sellable stock!
    let ret2_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/orders/{order_id}/returns"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("ret2-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "reason": "Arrived cracked",
                        "resolution_type": "refund",
                        "lines": [{"order_line_id": order_line_id, "quantity": 1}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ret2_resp.status(), StatusCode::CREATED);
    let ret2 = json_body(ret2_resp).await;
    let ret2_id = ret2["id"].as_str().unwrap().to_string();
    let ret2_line_id: Uuid = ret2["lines"][0]["id"].as_str().unwrap().parse().unwrap();

    for (st, ver) in [("approved", 1), ("received", 2)] {
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/admin/returns/{ret2_id}"))
                    .header("authorization", format!("Bearer {owner_tok}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({"status": st, "expected_version": ver}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
    }
    let insp_dmg = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/returns/{ret2_id}/inspect"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "return_line_id": ret2_line_id,
                        "item_condition": "damaged",
                        "disposition": "quarantine",
                        "execute_restock": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(insp_dmg.status(), StatusCode::OK);
    let bal_after_dmg = PgInventoryRepository::get_stock_level(&state.pool, scope, var_id, loc1)
        .await
        .unwrap();
    assert_eq!(
        (bal_after_dmg.on_hand, bal_after_dmg.available_to_sell),
        (8, 8),
        "Quarantined damaged return must NEVER increase sellable inventory"
    );

    // 3. Durable return refund request -> idempotency -> provider failure -> retry -> delayed success!
    let rref_idem = format!("rref-1-{}", Uuid::new_v4());
    let ref_req = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/returns/{ret1_id}/refund"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", &rref_idem)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!({}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ref_req.status(), StatusCode::ACCEPTED);
    let ref_json = json_body(ref_req).await;
    assert_eq!(ref_json["status"], "requested");
    let refund1_id = ref_json["id"].as_str().unwrap().to_string();

    // Duplicate refund request -> returns exact same refund ID!
    let ref_dup = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/returns/{ret1_id}/refund"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", &rref_idem)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!({}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ref_dup.status(), StatusCode::ACCEPTED);
    assert_eq!(json_body(ref_dup).await["id"], refund1_id);

    // Simulate provider failure on attempt 1
    let fail_rec = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/refunds/{refund1_id}/reconcile"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "succeeded": false,
                        "failure_reason": "provider_timeout_504"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fail_rec.status(), StatusCode::OK);
    assert_eq!(json_body(fail_rec).await["status"], "failed");

    // Retry refund via new idempotency key (since prior failed) -> restocked goods MUST stay 8!
    let ref_retry = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/returns/{ret1_id}/refund"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("rref-retry-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!({}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ref_retry.status(), StatusCode::ACCEPTED);
    let refund2_id = json_body(ref_retry).await["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(refund2_id, refund1_id);

    // Mark processing then reconcile delayed provider success
    let mut tx = state.pool.begin().await.unwrap();
    let proc = PgPaymentRepository::mark_refund_processing_in_tx(
        &mut tx,
        scope,
        refund2_id.parse().unwrap(),
        Some("re_delayed_ok_001"),
    )
    .await
    .unwrap();
    assert_eq!(proc.status, "processing");
    tx.commit().await.unwrap();

    let succ_rec = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/refunds/{refund2_id}/reconcile"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "succeeded": true,
                        "provider_refund_ref": "re_delayed_ok_001"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(succ_rec.status(), StatusCode::OK);
    assert_eq!(json_body(succ_rec).await["status"], "succeeded");
    assert_eq!(
        PgInventoryRepository::get_stock_level(&state.pool, scope, var_id, loc1)
            .await
            .unwrap()
            .on_hand,
        8,
        "Refund retry must NOT restock goods a second time"
    );

    // Cumulative over-refund attempt exceeding captured amount -> rejected!
    let (captured_minor,): (i64,) =
        sqlx::query_as("SELECT captured_amount_minor FROM payment_intents WHERE id = $1")
            .bind(pi_id.as_uuid())
            .fetch_one(&state.pool)
            .await
            .unwrap();
    let mut tx = state.pool.begin().await.unwrap();
    let over_err = PgPaymentRepository::request_refund_in_tx(
        &mut tx,
        scope,
        owner_id,
        RequestId::new(),
        order_id,
        pi_id,
        None,
        &format!("over-ref-{}", Uuid::new_v4()),
        Money::new(captured_minor, CurrencyCode::USD).unwrap(),
        "Attempted over refund",
    )
    .await
    .unwrap_err();
    assert!(format!("{over_err:?}").contains("REFUND_EXCEEDS_CAPTURED_AMOUNT"));
    tx.rollback().await.unwrap();
}

// =============================================================================
// TEST 5: Cycle counts — expected/reserved/allocated snapshot, discrepancy,
//         approval without touching reserved/allocated, duplicate guard, ledger immutability
// =============================================================================
#[tokio::test]
async fn p3_06_cycle_counts_discrepancy_approval_and_ledger_immutability() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());

    let (store_id, owner_tok, _, var_id, loc1) =
        seed_store_with_product(&state, "cc5", 20, 1000).await;
    let scope = StoreScopeGuard::new(store_id);

    // Reserve 3 units and commit 2 units so accounting is: on_hand=20, reserved=3, allocated=2, ats=15
    let mut tx = state.pool.begin().await.unwrap();
    let (r_held, _) = PgInventoryRepository::allocate_and_reserve_in_tx(
        &mut tx,
        scope,
        CheckoutId::new(),
        None,
        &[(var_id, 3)],
        &AllocationPolicy::default(),
        15,
        None,
    )
    .await
    .unwrap();
    let (r_to_commit, _) = PgInventoryRepository::allocate_and_reserve_in_tx(
        &mut tx,
        scope,
        CheckoutId::new(),
        None,
        &[(var_id, 2)],
        &AllocationPolicy::default(),
        15,
        None,
    )
    .await
    .unwrap();
    let _ = r_held;
    PgInventoryRepository::commit_reservation_in_tx(&mut tx, scope, r_to_commit[0].id)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // 1. Start cycle count (discrepancy_threshold = 2)
    let cc_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/inventory/cycle-counts")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("cc-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "location_id": loc1,
                        "variant_ids": [var_id],
                        "reason_code": "quarterly_audit",
                        "discrepancy_threshold": 2
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cc_create.status(), StatusCode::CREATED);
    let cc = json_body(cc_create).await;
    let cc_id = cc["id"].as_str().unwrap().to_string();
    assert_eq!(cc["lines"][0]["expected_on_hand"], 20);
    assert_eq!(cc["lines"][0]["reserved_snapshot"], 3);
    assert_eq!(cc["lines"][0]["allocated_snapshot"], 2);

    // 2. Submit physical count = 16 (variance = -4, exceeds threshold 2 -> requires_escalation = true)
    let cc_sub = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/inventory/cycle-counts/{cc_id}/submit"
                ))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "expected_version": 1,
                        "lines": [{"variant_id": var_id, "counted_on_hand": 16}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cc_sub.status(), StatusCode::OK);
    let cc_sub_json = json_body(cc_sub).await;
    assert_eq!(cc_sub_json["status"], "submitted");
    assert_eq!(cc_sub_json["requires_escalation"], true);
    assert_eq!(cc_sub_json["lines"][0]["variance"], -4);

    // 3. Approve cycle count -> generates -4 `cycle_count_adjustment`, preserves reserved=3 & allocated=2!
    let cc_app = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/inventory/cycle-counts/{cc_id}/approve"
                ))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "expected_version": 2,
                        "notes": "Verified shrinkage during Q4 count"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cc_app.status(), StatusCode::OK);
    let cc_app_json = json_body(cc_app).await;
    assert_eq!(cc_app_json["status"], "closed");
    assert_eq!(cc_app_json["lines"][0]["adjustment_applied"], true);
    let mov_id = cc_app_json["lines"][0]["adjustment_movement_id"]
        .as_str()
        .unwrap()
        .to_string();

    let bal_after = PgInventoryRepository::get_stock_level(&state.pool, scope, var_id, loc1)
        .await
        .unwrap();
    assert_eq!(
        (
            bal_after.on_hand,
            bal_after.reserved,
            bal_after.allocated,
            bal_after.available_to_sell
        ),
        (16, 3, 2, 11),
        "Cycle count approval must preserve reserved & allocated accounting strictly"
    );

    // 4. Reject duplicate approval -> 409 CYCLE_COUNT_ALREADY_APPROVED!
    let dup_app = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/api/v1/admin/inventory/cycle-counts/{cc_id}/approve"
                ))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"expected_version": 3}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dup_app.status(), StatusCode::CONFLICT);

    // 5. Verify append-only `inventory_movements` immutability at DB trigger level!
    let upd_err = sqlx::query("UPDATE inventory_movements SET quantity_delta = 999 WHERE id = $1")
        .bind(Uuid::parse_str(&mov_id).unwrap())
        .execute(&state.pool)
        .await
        .unwrap_err();
    assert!(
        upd_err.to_string().contains("IMMUTABLE_LEDGER_VIOLATION"),
        "UPDATE on inventory_movements must be blocked by DB trigger"
    );
    let del_err = sqlx::query("DELETE FROM inventory_movements WHERE id = $1")
        .bind(Uuid::parse_str(&mov_id).unwrap())
        .execute(&state.pool)
        .await
        .unwrap_err();
    assert!(
        del_err.to_string().contains("IMMUTABLE_LEDGER_VIOLATION"),
        "DELETE on inventory_movements must be blocked by DB trigger"
    );

    // Verify movement appears via GET /api/v1/admin/inventory/movements
    let mov_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/v1/admin/inventory/movements?variant_id={var_id}&movement_type=cycle_count_adjustment"
                ))
                .header("authorization", format!("Bearer {owner_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mov_resp.status(), StatusCode::OK);
    let mov_json = json_body(mov_resp).await;
    assert_eq!(mov_json["items"].as_array().unwrap().len(), 1);
    assert_eq!(mov_json["items"][0]["quantity_delta"], -4);
}
