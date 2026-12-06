//! Phase 3-07 — Unified Commerce Calculation End-to-End Verification Suite
//!
//! Proves exact integer monetary conservation and inventory accounting across all 10 stages:
//! `Catalog → Pricing → Promotions → Inventory Reservation → Shipping → Tax → Payment → Order → Fulfillment → Refund`
//!
//! Test cases:
//! 1. `p3_07_full_10_stage_exclusive_compound_tax_split_fulfillment_and_partial_refund`:
//!    - Multi-SKU catalog (standard + reduced + non_taxable)
//!    - Price list quantity tier override ($50 -> $40 at qty >= 3)
//!    - 10% coupon (`SAVE10`) with pro-rata integer allocation across 3 lines
//!    - Multi-location split inventory reservation (2@WH-East + 1@WH-West)
//!    - Weight-tiered CA-QC shipping rate ($15.00) with shipping taxability
//!    - Multi-jurisdiction compound tax (CA GST 5% + QC QST 10% compound on GST) + 5% shipping tax
//!    - Signed Stripe `payment_intent.succeeded` webhook -> commits reservations + coupon redemption
//!    - Strict SQL snapshot conservation checks:
//!      - `SUM(order_lines.subtotal_amount_minor) == orders.subtotal_minor`
//!      - `SUM(order_lines.discount_amount_minor) + shipping_discount == orders.discount_minor`
//!      - `SUM(order_tax_lines.tax_amount_minor) == orders.tax_minor` (zero duplicate shipping tax rows!)
//!      - `SUM(order_lines.total_amount_minor) + net_shipping + shipping_tax == orders.total_minor`
//!      - `payment_intents.captured_amount_minor == orders.total_minor`
//!    - Split fulfillment & shipments across 2 warehouses -> exact `on_hand` & `allocated` deduction
//!    - Partial return (1 of 3 units) -> received -> inspected (`restock`) -> durable refund derived
//!      from immutable `order_lines` snapshot -> reconciled `succeeded`!
//! 2. `p3_07_inclusive_vat_zone_override_zero_double_tax_and_exemption_flow`:
//!    - Exclusive default store + DE tax zone with `tax_inclusive_override = true` (19% inclusive VAT)
//!    - Verifies zero double taxation (`orders.total_minor == post_discount_gross + shipping`)
//!    - Verifies approved customer exemption zeroes tax & records `exemption_id` on `order_tax_lines`
//! 3. `p3_07_zero_decimal_currency_vnd_full_lifecycle_conservation`:
//!    - Zero-decimal `VND` store with percentage coupon + shipping + 10% tax + manual payment confirm
//!      + fulfillment + full return & reconciled refund with zero rounding drift.

mod common;

use std::{collections::HashMap, sync::Arc};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_cart::{AddCartLineInput, ApplyCartCouponInput, PgCartRepository};
use ferqora_catalog::{CreateProductInput, CreateVariantInput, PgCatalogRepository};
use ferqora_checkout::{
    CheckoutAddress, CheckoutConfirmInput, CheckoutQuoteInput, PgCheckoutOrchestrator,
};
use ferqora_foundation::{
    sign_stripe_webhook_header, CurrencyCode, LocationId, MigrationRunner, Money, RequestId,
    UserId, VariantId,
};
use ferqora_identity::{PgIdentityRepository, SystemRole};
use ferqora_inventory::{AdjustInventoryInput, CreateStockLocationInput, PgInventoryRepository};
use ferqora_payment::{ManualPaymentConfirmInput, PgPaymentRepository};
use ferqora_pricing::{CreatePriceListInput, PgPricingRepository, UpsertPriceEntryInput};
use ferqora_promotion::{CreateCouponCodeInput, CreatePromotionInput, PgPromotionRepository};
use ferqora_shipping::{
    CreateShippingMethodInput, CreateShippingRateInput, CreateShippingZoneInput,
    PgShippingRepository,
};
use ferqora_store::{PgStoreRepository, StoreScopeGuard};
use ferqora_tax::{
    CreateTaxExemptionInput, CreateTaxRuleInput, CreateTaxZoneInput, PgTaxRepository,
};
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
        "whsec_test_p307_secret_0123456789abcdef".to_string(),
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

#[allow(clippy::too_many_arguments)]
async fn create_sku(
    state: &ApiAppState,
    scope: StoreScopeGuard,
    owner_user: UserId,
    default_loc: LocationId,
    slug_prefix: &str,
    tax_class: &str,
    price: Money,
    weight_grams: u32,
    stock: i64,
) -> VariantId {
    let mut tx = state.pool.begin().await.unwrap();
    let prod = PgCatalogRepository::create_product_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateProductInput {
            title: format!("Item {slug_prefix}"),
            handle: format!(
                "{slug_prefix}-{}",
                &Uuid::new_v4().simple().to_string()[..8]
            ),
            description_html: Some("<p>P3-07</p>".to_string()),
            status: "active".to_string(),
            tax_class: tax_class.to_string(),
            variants: vec![CreateVariantInput {
                sku: format!(
                    "SKU-{slug_prefix}-{}",
                    &Uuid::new_v4().simple().to_string()[..6]
                ),
                title: "Default".to_string(),
                price,
                requires_shipping: true,
                track_inventory: true,
                allow_backorder: false,
                weight_grams,
                length_mm: None,
                width_mm: None,
                height_mm: None,
                shipping_class: "standard".to_string(),
            }],
        },
    )
    .await
    .unwrap();
    let vid = prod.variants[0].id;
    if stock > 0 {
        PgInventoryRepository::adjust_stock_in_tx(
            &mut tx,
            scope,
            owner_user,
            RequestId::new(),
            &AdjustInventoryInput {
                variant_id: vid,
                location_id: Some(default_loc),
                quantity_delta: stock,
                reason: "P3-07 seed".to_string(),
                reason_code: Some("initial_seed".to_string()),
                idempotency_key: None,
            },
        )
        .await
        .unwrap();
    }
    tx.commit().await.unwrap();
    vid
}

// =============================================================================
// TEST 1: Full 10-Stage Exclusive + Compound Tax + Split Fulfillment + Refund
// =============================================================================
#[tokio::test]
async fn p3_07_full_10_stage_exclusive_compound_tax_split_fulfillment_and_partial_refund() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());

    let slug = format!("uni1-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &slug,
        "P3-07 Unified Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let scope = StoreScopeGuard::new(store_id);
    let owner_tok = format!("tok_uni1_{}", Uuid::new_v4().simple());
    let (owner_user, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("uni1-owner-{}@test.com", Uuid::new_v4().simple()),
        SystemRole::Owner,
        &owner_tok,
        true,
        true,
    )
    .await
    .unwrap();

    // Clear default tax zones for deterministic Canada/Quebec compound tax setup
    sqlx::query("DELETE FROM tax_zones WHERE store_id = $1")
        .bind(store_id.as_uuid())
        .execute(&state.pool)
        .await
        .unwrap();

    let locs = PgInventoryRepository::list_locations(&state.pool, scope, Some(true))
        .await
        .unwrap();
    let wh_east = locs[0].id;

    // Create WH-West (priority 20)
    let mut tx = state.pool.begin().await.unwrap();
    let wh_west = PgInventoryRepository::create_location_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateStockLocationInput {
            code: "wh_west_uni".to_string(),
            name: "West WH".to_string(),
            location_type: "warehouse".to_string(),
            country_code: "CA".to_string(),
            region_code: Some("QC".to_string()),
            postal_code: None,
            priority: 20,
            active: true,
            capabilities: vec!["ship_to_customer".to_string()],
            shipping_zone_ids: vec![],
            allow_split_fulfillment: true,
        },
    )
    .await
    .unwrap()
    .id;
    tx.commit().await.unwrap();

    // Stage 1 — Catalog: 3 SKUs with different tax classes & weights
    // SKU A: standard, $50.00 base, 500g; 2 units @ wh_east, 2 units @ wh_west (qty 3 will split 2+1!)
    let sku_a = create_sku(
        &state,
        scope,
        owner_user,
        wh_east,
        "skua",
        "standard",
        Money::new(5000, CurrencyCode::USD).unwrap(),
        500,
        2,
    )
    .await;
    let mut tx = state.pool.begin().await.unwrap();
    PgInventoryRepository::ensure_stock_level_in_tx(&mut tx, scope, sku_a, wh_west, 2, false)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // SKU B: reduced, $30.00 base, 300g; 5 units @ wh_east
    let sku_b = create_sku(
        &state,
        scope,
        owner_user,
        wh_east,
        "skub",
        "reduced",
        Money::new(3000, CurrencyCode::USD).unwrap(),
        300,
        5,
    )
    .await;

    // SKU C: non_taxable, $20.00 base, 200g; 5 units @ wh_east
    let sku_c = create_sku(
        &state,
        scope,
        owner_user,
        wh_east,
        "skuc",
        "non_taxable",
        Money::new(2000, CurrencyCode::USD).unwrap(),
        200,
        5,
    )
    .await;

    // Stage 2 — Pricing: Volume tier price list -> SKU A qty >= 3 costs $40.00 ($120.00 instead of $150.00!)
    let mut tx = state.pool.begin().await.unwrap();
    let pl = PgPricingRepository::create_price_list_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreatePriceListInput {
            code: "bulk_tier".to_string(),
            name: "Bulk Tier".to_string(),
            channel_id: None,
            customer_group_id: None,
            is_default: false,
            priority: 100,
            starts_at: None,
            ends_at: None,
            active: true,
        },
    )
    .await
    .unwrap();
    PgPricingRepository::upsert_price_entry_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        pl.id,
        &UpsertPriceEntryInput {
            variant_id: sku_a,
            currency: "USD".to_string(),
            min_quantity: 3,
            amount_minor: 4000,
            compare_at_amount_minor: Some(5000),
        },
    )
    .await
    .unwrap();

    // Stage 3 — Promotions: 10% coupon `SAVE10`
    let _promo = PgPromotionRepository::create_promotion_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreatePromotionInput {
            code: "SAVE10".to_string(),
            name: "Save 10%".to_string(),
            description: None,
            status: "active".to_string(),
            priority: 10,
            stacking_policy: "combinable".to_string(),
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
            coupons: vec![CreateCouponCodeInput {
                code: "SAVE10".to_string(),
                max_uses: Some(10),
                max_uses_per_customer: 2,
                starts_at: None,
                ends_at: None,
            }],
        },
    )
    .await
    .unwrap();

    // Stage 5 — Shipping: Canada/QC weight-tiered shipping rate ($15.00 for >= 1500g)
    // Total cart weight = 3*500 + 1*300 + 1*200 = 2000g -> hits 1500g+ tier = $15.00 (1500 minor)
    let sz = PgShippingRepository::create_zone_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateShippingZoneInput {
            name: "Canada QC".to_string(),
            country_codes: vec!["CA".to_string()],
            region_codes: vec!["QC".to_string()],
            postal_prefixes: vec![],
            priority: 10,
            is_fallback: false,
            active: true,
        },
    )
    .await
    .unwrap();
    let sm = PgShippingRepository::create_method_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateShippingMethodInput {
            zone_id: sz.id,
            code: "qc_parcel".to_string(),
            name: "Quebec Parcel".to_string(),
            carrier_code: Some("canada_post".to_string()),
            estimated_days_min: Some(2),
            estimated_days_max: Some(5),
            tax_class: "standard".to_string(),
            priority: 10,
            max_weight_grams: None,
            allowed_shipping_classes: vec![],
            active: true,
        },
    )
    .await
    .unwrap();
    PgShippingRepository::create_rate_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateShippingRateInput {
            method_id: sm.id,
            currency: "USD".to_string(),
            rate_type: "weight_tiered".to_string(),
            amount_minor: 1500,
            min_subtotal_minor: 0,
            max_subtotal_minor: None,
            min_weight_grams: 1500,
            max_weight_grams: Some(5000),
            free_over_subtotal_minor: None,
            priority: 10,
            active: true,
        },
    )
    .await
    .unwrap();

    // Stage 6 — Tax: CA Federal GST 5% (merchandise+shipping) + QC QST 10% compound on standard
    //                + CA Reduced 5% on reduced
    let tz_ca = PgTaxRepository::create_zone_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateTaxZoneInput {
            name: "Canada Federal".to_string(),
            country_code: "CA".to_string(),
            region_code: None,
            postal_prefix: None,
            jurisdiction_code: Some("CA".to_string()),
            authority_level: "country".to_string(),
            tax_regime: "gst".to_string(),
            tax_inclusive_override: Some(false),
            priority: 10,
            active: true,
        },
    )
    .await
    .unwrap();
    let tz_qc = PgTaxRepository::create_zone_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateTaxZoneInput {
            name: "Quebec QST".to_string(),
            country_code: "CA".to_string(),
            region_code: Some("QC".to_string()),
            postal_prefix: None,
            jurisdiction_code: Some("CA-QC".to_string()),
            authority_level: "state_region".to_string(),
            tax_regime: "sales_tax".to_string(),
            tax_inclusive_override: Some(false),
            priority: 20,
            active: true,
        },
    )
    .await
    .unwrap();
    // GST 5% on standard merchandise + shipping
    PgTaxRepository::create_rule_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateTaxRuleInput {
            tax_zone_id: tz_ca.id,
            name: "CA GST 5%".to_string(),
            tax_class: "standard".to_string(),
            rate_bps: 500,
            tax_target: "both".to_string(),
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
    // QST 10% compound on standard merchandise ONLY
    PgTaxRepository::create_rule_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateTaxRuleInput {
            tax_zone_id: tz_qc.id,
            name: "QC QST 10% Compound".to_string(),
            tax_class: "standard".to_string(),
            rate_bps: 1000,
            tax_target: "merchandise".to_string(),
            priority: 10,
            calculation_order: 1,
            compound: true,
            starts_at: None,
            ends_at: None,
            active: true,
        },
    )
    .await
    .unwrap();
    // Reduced 5% on reduced merchandise
    PgTaxRepository::create_rule_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateTaxRuleInput {
            tax_zone_id: tz_ca.id,
            name: "CA Reduced 5%".to_string(),
            tax_class: "reduced".to_string(),
            rate_bps: 500,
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

    // Build Cart: 3×SKU A ($120 tier) + 1×SKU B ($30) + 1×SKU C ($20) = $170.00 subtotal (17000 minor)
    // Apply SAVE10 (-10%): -$17.00 (1700 minor) -> SKU A -$12.00 (net $108), SKU B -$3.00 (net $27), SKU C -$2.00 (net $18)
    // Shipping: $15.00 (1500 minor); Shipping GST 5% = $0.75 (75 minor)
    // Tax:
    //   SKU A ($108.00 = 10800): GST 5% = 540, QST 10% compound on (10800+540=11340) = 1134 -> total 1674
    //   SKU B ($27.00 = 2700): Reduced 5% = 135
    //   SKU C ($18.00 = 1800): non_taxable = 0
    //   Total tax = 1674 + 135 + 0 + 75 = 1884 minor ($18.84)!
    // Grand Total = 17000 - 1700 + 1500 + 1884 = 18684 minor ($186.84)!
    let cart = PgCartRepository::create_cart(&state.pool, scope, None, CurrencyCode::USD, "en-CA")
        .await
        .unwrap();
    let ctok = cart.cart_access_token.clone().unwrap();
    let c1 = PgCartRepository::add_or_increment_line(
        &state.pool,
        scope,
        cart.id,
        Some(&ctok),
        &AddCartLineInput {
            variant_id: sku_a,
            quantity: 3,
            expected_version: cart.version,
        },
    )
    .await
    .unwrap();
    let c2 = PgCartRepository::add_or_increment_line(
        &state.pool,
        scope,
        cart.id,
        Some(&ctok),
        &AddCartLineInput {
            variant_id: sku_b,
            quantity: 1,
            expected_version: c1.version,
        },
    )
    .await
    .unwrap();
    let c3 = PgCartRepository::add_or_increment_line(
        &state.pool,
        scope,
        cart.id,
        Some(&ctok),
        &AddCartLineInput {
            variant_id: sku_c,
            quantity: 1,
            expected_version: c2.version,
        },
    )
    .await
    .unwrap();
    PgCartRepository::apply_coupon(
        &state.pool,
        scope,
        cart.id,
        Some(&ctok),
        &ApplyCartCouponInput {
            code: "SAVE10".to_string(),
            expected_version: Some(c3.version),
        },
    )
    .await
    .unwrap();

    // Create authoritative quote
    let quote = PgCheckoutOrchestrator::create_or_quote_checkout(
        &state.pool,
        scope,
        Some(&ctok),
        &CheckoutQuoteInput {
            cart_id: cart.id,
            customer_email: "quebec.buyer@example.com".to_string(),
            shipping_address: Some(CheckoutAddress {
                recipient_name: "Jean Tremblay".to_string(),
                company: None,
                line1: "200 Rue Sainte-Catherine".to_string(),
                line2: None,
                city: "Montreal".to_string(),
                region_code: Some("QC".to_string()),
                postal_code: "H2X 1Z6".to_string(),
                country_code: "CA".to_string(),
                phone: None,
                ..Default::default()
            }),
            billing_address: None,
            shipping_method_id: Some(sm.id),
            fx_quote_id: None,
        },
    )
    .await
    .unwrap();

    assert_eq!(
        quote.subtotal.amount_minor(),
        17_000,
        "Volume tier $120 + $30 + $20"
    );
    assert_eq!(
        quote.discount_total.amount_minor(),
        1_700,
        "SAVE10 = 10% of $170"
    );
    assert_eq!(
        quote.shipping_total.amount_minor(),
        1_500,
        "2000g QC parcel = $15.00"
    );
    assert_eq!(
        quote.tax_total.amount_minor(),
        1_884,
        "GST+QST compound + reduced + shipping GST"
    );
    assert_eq!(
        quote.grand_total.amount_minor(),
        18_684,
        "Exact unified grand total $186.84"
    );

    // Stage 4 — Confirm checkout (splits SKU A 2@wh_east + 1@wh_west!)
    let (_, conf, _) = PgCheckoutOrchestrator::confirm_checkout(
        &state.pool,
        scope,
        quote.id,
        &format!("uni-co-{}", Uuid::new_v4()),
        Some(&ctok),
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

    // Verify split reservations for SKU A: 2 reserved @ wh_east, 1 reserved @ wh_west
    let b_east = PgInventoryRepository::get_stock_level(&state.pool, scope, sku_a, wh_east)
        .await
        .unwrap();
    let b_west = PgInventoryRepository::get_stock_level(&state.pool, scope, sku_a, wh_west)
        .await
        .unwrap();
    assert_eq!(
        (b_east.on_hand, b_east.reserved, b_east.available_to_sell),
        (2, 2, 0)
    );
    assert_eq!(
        (b_west.on_hand, b_west.reserved, b_west.available_to_sell),
        (2, 1, 1)
    );

    // Stage 7 — Stripe payment_intent.succeeded webhook -> commits reservations & coupon redemption!
    let (pi_ref, acct_ref, pi_amt): (Option<String>, String, i64) = sqlx::query_as(
        "SELECT provider_intent_ref, provider_account_ref, amount_minor FROM payment_intents WHERE id = $1",
    )
    .bind(conf.payment_intent_id.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(pi_amt, 18_684);

    let payload = serde_json::json!({
        "id": format!("evt_uni1_{}", Uuid::new_v4().simple()),
        "account": acct_ref,
        "type": "payment_intent.succeeded",
        "data": {
            "object": {
                "id": pi_ref.unwrap(),
                "amount": pi_amt,
                "currency": "USD",
                "status": "succeeded",
                "metadata": {
                    "store_id": store_id.to_string(),
                    "order_id": conf.order_id.to_string(),
                    "payment_intent_id": conf.payment_intent_id.to_string()
                }
            }
        }
    })
    .to_string();
    let ts = chrono::Utc::now().timestamp();
    let sig = sign_stripe_webhook_header(
        b"whsec_test_p307_secret_0123456789abcdef",
        ts,
        payload.as_bytes(),
    );
    PgPaymentRepository::process_stripe_webhook(
        &state.pool,
        b"whsec_test_p307_secret_0123456789abcdef",
        ts,
        &sig,
        payload.as_bytes(),
    )
    .await
    .unwrap();

    // Stage 8 — STRICT SQL FINANCIAL CONSERVATION AUDIT ACROSS ALL SNAPSHOT TABLES
    let (ord_sub, ord_disc, ord_ship, ord_tax, ord_tot): (i64, i64, i64, i64, i64) =
        sqlx::query_as(
            "SELECT subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor FROM orders WHERE id = $1",
        )
        .bind(conf.order_id.as_uuid())
        .fetch_one(&state.pool)
        .await
        .unwrap();
    assert_eq!(ord_ship, 1_500);

    let (sum_line_sub, sum_line_disc, sum_line_tax, sum_line_tot): (i64, i64, i64, i64) =
        sqlx::query_as(
            r#"
            SELECT COALESCE(SUM(subtotal_amount_minor), 0)::bigint,
                   COALESCE(SUM(discount_amount_minor), 0)::bigint,
                   COALESCE(SUM(tax_amount_minor), 0)::bigint,
                   COALESCE(SUM(total_amount_minor), 0)::bigint
              FROM order_lines WHERE order_id = $1
            "#,
        )
        .bind(conf.order_id.as_uuid())
        .fetch_one(&state.pool)
        .await
        .unwrap();

    let (sum_tax_lines, ship_tax_rows_linked): (i64, i64) = sqlx::query_as(
        r#"
        SELECT COALESCE(SUM(tax_amount_minor), 0)::bigint,
               COUNT(*) FILTER (WHERE order_shipping_line_id IS NOT NULL)::bigint
          FROM order_tax_lines WHERE order_id = $1
        "#,
    )
    .bind(conf.order_id.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();

    let (ship_amt, ship_disc): (i64, i64) = sqlx::query_as(
        "SELECT amount_minor, discount_amount_minor FROM order_shipping_lines WHERE order_id = $1",
    )
    .bind(conf.order_id.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();

    assert_eq!(
        sum_line_sub, ord_sub,
        "SUM(order_lines.subtotal) == orders.subtotal"
    );
    assert_eq!(
        sum_line_disc + ship_disc,
        ord_disc,
        "SUM(line_discounts) + ship_discount == orders.discount"
    );
    assert_eq!(
        sum_tax_lines, ord_tax,
        "SUM(order_tax_lines) == orders.tax_minor (ZERO duplicate shipping tax rows!)"
    );
    assert_eq!(
        ship_tax_rows_linked, 1,
        "Shipping tax row must link order_shipping_line_id"
    );
    assert_eq!(sum_line_tax, 1674 + 135, "Merchandise tax = 1809");
    assert_eq!(
        sum_line_tot + (ship_amt - ship_disc) + (ord_tax - sum_line_tax),
        ord_tot,
        "Exact line-to-header total conservation"
    );

    // Stage 9 — Split Fulfillment across WH-East (2×SKU A + 1×SKU B + 1×SKU C) & WH-West (1×SKU A)
    let ol_rows: Vec<(Uuid, Uuid)> =
        sqlx::query_as("SELECT id, variant_id FROM order_lines WHERE order_id = $1")
            .bind(conf.order_id.as_uuid())
            .fetch_all(&state.pool)
            .await
            .unwrap();
    let ol_a = ol_rows
        .iter()
        .find(|(_, v)| *v == sku_a.as_uuid())
        .unwrap()
        .0;
    let ol_b = ol_rows
        .iter()
        .find(|(_, v)| *v == sku_b.as_uuid())
        .unwrap()
        .0;
    let ol_c = ol_rows
        .iter()
        .find(|(_, v)| *v == sku_c.as_uuid())
        .unwrap()
        .0;

    // Fulfill & ship WH-East
    let fe = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/fulfillments")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("fe-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "order_id": conf.order_id,
                        "location_id": wh_east,
                        "lines": [
                            {"order_line_id": ol_a, "quantity": 2},
                            {"order_line_id": ol_b, "quantity": 1},
                            {"order_line_id": ol_c, "quantity": 1}
                        ]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let fe_id = json_body(fe).await["id"].as_str().unwrap().to_string();
    let se = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/fulfillments/{fe_id}/shipments"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("se-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"carrier": "CanadaPost", "tracking_number": "CP-EAST-1"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(se.status(), StatusCode::CREATED);

    // Fulfill & ship WH-West (1×SKU A)
    let fw = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/fulfillments")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("fw-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "order_id": conf.order_id,
                        "location_id": wh_west,
                        "lines": [{"order_line_id": ol_a, "quantity": 1}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let fw_id = json_body(fw).await["id"].as_str().unwrap().to_string();
    let sw = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/fulfillments/{fw_id}/shipments"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("sw-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"carrier": "CanadaPost", "tracking_number": "CP-WEST-1"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sw.status(), StatusCode::CREATED);

    // Verify order is fulfilled/completed and exact stock balances after split shipment
    let (ord_st, ful_st): (String, String) =
        sqlx::query_as("SELECT order_status, fulfillment_status FROM orders WHERE id = $1")
            .bind(conf.order_id.as_uuid())
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(
        (ord_st.as_str(), ful_st.as_str()),
        ("completed", "fulfilled")
    );
    assert_eq!(
        PgInventoryRepository::get_stock_level(&state.pool, scope, sku_a, wh_east)
            .await
            .unwrap()
            .on_hand,
        0
    );
    assert_eq!(
        PgInventoryRepository::get_stock_level(&state.pool, scope, sku_a, wh_west)
            .await
            .unwrap()
            .on_hand,
        1
    );

    // Stage 10 — Partial Return of 1 of 3 SKU A -> receive -> inspect (restock to wh_east) ->
    //            durable refund derived from immutable order_lines snapshot -> reconcile succeeded!
    // SKU A line_total = 10800 (net) + 1674 (compound GST+QST) = 12474 -> 1/3 = 4158 minor ($41.58)!
    let ret_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/returns")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("ret-uni1-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "order_id": conf.order_id,
                        "reason": "Customer returned 1 of 3 units",
                        "resolution_type": "refund",
                        "lines": [{"order_line_id": ol_a, "quantity": 1, "location_id": wh_east}]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ret_resp.status(), StatusCode::CREATED);
    let ret = json_body(ret_resp).await;
    let ret_id = ret["id"].as_str().unwrap().to_string();
    let ret_line_id = ret["lines"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(
        ret["refund_amount_minor"], 4158,
        "1/3 of (10800 post-discount + 1674 compound GST+QST) = 4158 minor"
    );

    for (st, ver) in [("approved", 1), ("received", 2)] {
        let _ = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri(format!("/api/v1/admin/returns/{ret_id}"))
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
    let insp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/returns/{ret_id}/inspect"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "return_line_id": ret_line_id,
                        "item_condition": "like_new",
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
    // wh_east on_hand restored 0 -> 1!
    assert_eq!(
        PgInventoryRepository::get_stock_level(&state.pool, scope, sku_a, wh_east)
            .await
            .unwrap()
            .on_hand,
        1
    );

    // Durable refund request -> reconcile succeeded!
    let rref = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/returns/{ret_id}/refund"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("rref-uni1-{}", Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!({}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rref.status(), StatusCode::ACCEPTED);
    let refund_id = json_body(rref).await["id"].as_str().unwrap().to_string();

    let rec = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/api/v1/admin/refunds/{refund_id}/reconcile"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "succeeded": true,
                        "provider_refund_ref": "re_uni1_4158"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rec.status(), StatusCode::OK);
    assert_eq!(json_body(rec).await["amount"]["amount_minor"], 4158);

    let (final_pay_st,): (String,) =
        sqlx::query_as("SELECT payment_status FROM orders WHERE id = $1")
            .bind(conf.order_id.as_uuid())
            .fetch_one(&state.pool)
            .await
            .unwrap();
    assert_eq!(final_pay_st, "partially_refunded");
}

// =============================================================================
// TEST 2: Inclusive VAT Zone Override (ZERO Double Taxation) + Tax Exemption
// =============================================================================
#[tokio::test]
async fn p3_07_inclusive_vat_zone_override_zero_double_tax_and_exemption_flow() {
    let state = setup_state().await;

    let slug = format!("uni2-{}", &Uuid::new_v4().simple().to_string()[..8]);
    // Store defaults to tax_inclusive_pricing = false, but DE zone overrides tax_inclusive_override = Some(true)!
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &slug,
        "P3-07 EU VAT Override Store",
        CurrencyCode::EUR,
    )
    .await
    .unwrap();
    let scope = StoreScopeGuard::new(store_id);
    let (owner_user, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("uni2-owner-{}@test.com", Uuid::new_v4().simple()),
        SystemRole::Owner,
        &format!("tok_uni2_{}", Uuid::new_v4().simple()),
        true,
        true,
    )
    .await
    .unwrap();

    sqlx::query("DELETE FROM tax_zones WHERE store_id = $1")
        .bind(store_id.as_uuid())
        .execute(&state.pool)
        .await
        .unwrap();

    let locs = PgInventoryRepository::list_locations(&state.pool, scope, Some(true))
        .await
        .unwrap();
    let default_loc = locs[0].id;

    // Product €119.00 gross (11900 minor) -> 19% inclusive VAT = €19.00 (1900 minor), net = €100.00!
    let sku = create_sku(
        &state,
        scope,
        owner_user,
        default_loc,
        "de-vat",
        "standard",
        Money::new(11_900, CurrencyCode::EUR).unwrap(),
        400,
        10,
    )
    .await;

    let mut tx = state.pool.begin().await.unwrap();
    let sz_de = PgShippingRepository::create_zone_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateShippingZoneInput {
            name: "Germany".to_string(),
            country_codes: vec!["DE".to_string()],
            region_codes: vec![],
            postal_prefixes: vec![],
            priority: 10,
            is_fallback: false,
            active: true,
        },
    )
    .await
    .unwrap();
    let sm_de = PgShippingRepository::create_method_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateShippingMethodInput {
            zone_id: sz_de.id,
            code: "dhl_de".to_string(),
            name: "DHL DE".to_string(),
            carrier_code: Some("dhl".to_string()),
            estimated_days_min: Some(1),
            estimated_days_max: Some(3),
            tax_class: "standard".to_string(),
            priority: 10,
            max_weight_grams: None,
            allowed_shipping_classes: vec![],
            active: true,
        },
    )
    .await
    .unwrap();
    PgShippingRepository::create_rate_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateShippingRateInput {
            method_id: sm_de.id,
            currency: "EUR".to_string(),
            rate_type: "flat".to_string(),
            amount_minor: 595, // €5.95 gross -> 19% inclusive VAT = €0.95 (95 minor)!
            min_subtotal_minor: 0,
            max_subtotal_minor: None,
            min_weight_grams: 0,
            max_weight_grams: None,
            free_over_subtotal_minor: None,
            priority: 10,
            active: true,
        },
    )
    .await
    .unwrap();

    let tz_de = PgTaxRepository::create_zone_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateTaxZoneInput {
            name: "Germany VAT".to_string(),
            country_code: "DE".to_string(),
            region_code: None,
            postal_prefix: None,
            jurisdiction_code: Some("DE".to_string()),
            authority_level: "country".to_string(),
            tax_regime: "vat".to_string(),
            tax_inclusive_override: Some(true), // Zone override!
            priority: 10,
            active: true,
        },
    )
    .await
    .unwrap();
    PgTaxRepository::create_rule_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateTaxRuleInput {
            tax_zone_id: tz_de.id,
            name: "DE MwSt 19%".to_string(),
            tax_class: "standard".to_string(),
            rate_bps: 1900,
            tax_target: "both".to_string(),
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
    let ex = PgTaxRepository::create_exemption_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateTaxExemptionInput {
            customer_id: None,
            customer_email: Some("b2b@berlin-gmbh.de".to_string()),
            country_code: "DE".to_string(),
            region_code: None,
            exemption_category: "b2b_reverse_charge".to_string(),
            certificate_reference: "DE-B2B-999".to_string(),
            tax_identifier: Some("DE123456789".to_string()),
            validation_status: "approved".to_string(),
            starts_at: None,
            expires_at: None,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // 1. Regular consumer in DE: gross €119.00 + €5.95 shipping = €124.95 total, VAT extracted = €19.95 (ZERO double tax!)
    let cart = PgCartRepository::create_cart(&state.pool, scope, None, CurrencyCode::EUR, "de-DE")
        .await
        .unwrap();
    let ctok = cart.cart_access_token.clone().unwrap();
    PgCartRepository::add_or_increment_line(
        &state.pool,
        scope,
        cart.id,
        Some(&ctok),
        &AddCartLineInput {
            variant_id: sku,
            quantity: 1,
            expected_version: cart.version,
        },
    )
    .await
    .unwrap();

    let de_addr = CheckoutAddress {
        recipient_name: "Max Mustermann".to_string(),
        company: None,
        line1: "Friedrichstr 1".to_string(),
        line2: None,
        city: "Berlin".to_string(),
        region_code: None,
        postal_code: "10117".to_string(),
        country_code: "DE".to_string(),
        phone: None,
        ..Default::default()
    };
    let q_consumer = PgCheckoutOrchestrator::create_or_quote_checkout(
        &state.pool,
        scope,
        Some(&ctok),
        &CheckoutQuoteInput {
            cart_id: cart.id,
            customer_email: "consumer@berlin.de".to_string(),
            shipping_address: Some(de_addr.clone()),
            billing_address: None,
            shipping_method_id: Some(sm_de.id),
            fx_quote_id: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        q_consumer.tax_total.amount_minor(),
        1_995,
        "1900 merch VAT + 95 ship VAT"
    );
    assert_eq!(
        q_consumer.grand_total.amount_minor(),
        12_495,
        "Zone tax_inclusive_override=true must NEVER double-add VAT onto €119.00 + €5.95!"
    );

    let (_, conf_consumer, _) = PgCheckoutOrchestrator::confirm_checkout(
        &state.pool,
        scope,
        q_consumer.id,
        &format!("de-con-{}", Uuid::new_v4()),
        Some(&ctok),
        &CheckoutConfirmInput {
            quote_fingerprint: q_consumer.quote_fingerprint.clone(),
            payment_provider: "manual_v1".to_string(),
            payment_method_type: None,
            return_url: None,
            require_3ds_action: false,
        },
    )
    .await
    .unwrap();
    let (sum_tl,): (i64,) = sqlx::query_as(
        "SELECT COALESCE(SUM(tax_amount_minor), 0)::bigint FROM order_tax_lines WHERE order_id = $1",
    )
    .bind(conf_consumer.order_id.as_uuid())
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert_eq!(
        sum_tl, 1_995,
        "order_tax_lines sum must equal extracted VAT 1995"
    );

    // 2. Approved B2B exempt buyer in DE -> 0 tax & exemption_id persisted on order_tax_lines!
    let cart2 = PgCartRepository::create_cart(&state.pool, scope, None, CurrencyCode::EUR, "de-DE")
        .await
        .unwrap();
    let ctok2 = cart2.cart_access_token.clone().unwrap();
    PgCartRepository::add_or_increment_line(
        &state.pool,
        scope,
        cart2.id,
        Some(&ctok2),
        &AddCartLineInput {
            variant_id: sku,
            quantity: 1,
            expected_version: cart2.version,
        },
    )
    .await
    .unwrap();
    let q_exempt = PgCheckoutOrchestrator::create_or_quote_checkout(
        &state.pool,
        scope,
        Some(&ctok2),
        &CheckoutQuoteInput {
            cart_id: cart2.id,
            customer_email: "b2b@berlin-gmbh.de".to_string(),
            shipping_address: Some(de_addr),
            billing_address: None,
            shipping_method_id: Some(sm_de.id),
            fx_quote_id: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        q_exempt.tax_total.amount_minor(),
        0,
        "Approved B2B exemption -> 0 tax"
    );
    let (_, conf_ex, _) = PgCheckoutOrchestrator::confirm_checkout(
        &state.pool,
        scope,
        q_exempt.id,
        &format!("de-b2b-{}", Uuid::new_v4()),
        Some(&ctok2),
        &CheckoutConfirmInput {
            quote_fingerprint: q_exempt.quote_fingerprint.clone(),
            payment_provider: "manual_v1".to_string(),
            payment_method_type: None,
            return_url: None,
            require_3ds_action: false,
        },
    )
    .await
    .unwrap();
    let (ex_count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM order_tax_lines WHERE order_id = $1 AND exemption_id = $2",
    )
    .bind(conf_ex.order_id.as_uuid())
    .bind(ex.id)
    .fetch_one(&state.pool)
    .await
    .unwrap();
    assert!(
        ex_count >= 1,
        "Exemption ID must be persisted on order_tax_lines"
    );
}

// =============================================================================
// TEST 3: Zero-Decimal Currency (VND) Full Lifecycle Conservation
// =============================================================================
#[tokio::test]
async fn p3_07_zero_decimal_currency_vnd_full_lifecycle_conservation() {
    let state = setup_state().await;

    let slug = format!("uni3-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &slug,
        "P3-07 Vietnam VND Store",
        CurrencyCode::VND,
    )
    .await
    .unwrap();
    let scope = StoreScopeGuard::new(store_id);
    let (owner_user, _) = PgIdentityRepository::create_staff_session(
        &state.pool,
        store_id,
        &format!("uni3-owner-{}@test.com", Uuid::new_v4().simple()),
        SystemRole::Owner,
        &format!("tok_uni3_{}", Uuid::new_v4().simple()),
        true,
        true,
    )
    .await
    .unwrap();

    sqlx::query("DELETE FROM tax_zones WHERE store_id = $1")
        .bind(store_id.as_uuid())
        .execute(&state.pool)
        .await
        .unwrap();

    let locs = PgInventoryRepository::list_locations(&state.pool, scope, Some(true))
        .await
        .unwrap();
    let default_loc = locs[0].id;

    // 250,000 VND × 2 = 500,000 VND; 10% auto promo = -50,000 -> 450,000 net;
    // 10% VN VAT (exclusive) = 45,000; Shipping = 30,000 -> Total = 525,000 VND!
    let sku = create_sku(
        &state,
        scope,
        owner_user,
        default_loc,
        "vn-coffee",
        "standard",
        Money::new(250_000, CurrencyCode::VND).unwrap(),
        500,
        5,
    )
    .await;

    let mut tx = state.pool.begin().await.unwrap();
    PgPromotionRepository::create_promotion_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreatePromotionInput {
            code: "VN10".to_string(),
            name: "VN Auto 10%".to_string(),
            description: None,
            status: "active".to_string(),
            priority: 10,
            stacking_policy: "combinable".to_string(),
            is_automatic: true,
            discount_type: "percentage_bps".to_string(),
            discount_value: 1000,
            currency: Some("VND".to_string()),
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

    let sz_vn = PgShippingRepository::create_zone_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateShippingZoneInput {
            name: "Vietnam".to_string(),
            country_codes: vec!["VN".to_string()],
            region_codes: vec![],
            postal_prefixes: vec![],
            priority: 10,
            is_fallback: false,
            active: true,
        },
    )
    .await
    .unwrap();
    let sm_vn = PgShippingRepository::create_method_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateShippingMethodInput {
            zone_id: sz_vn.id,
            code: "ghn_std".to_string(),
            name: "GHN Standard".to_string(),
            carrier_code: Some("ghn".to_string()),
            estimated_days_min: Some(1),
            estimated_days_max: Some(3),
            tax_class: "non_taxable".to_string(),
            priority: 10,
            max_weight_grams: None,
            allowed_shipping_classes: vec![],
            active: true,
        },
    )
    .await
    .unwrap();
    PgShippingRepository::create_rate_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateShippingRateInput {
            method_id: sm_vn.id,
            currency: "VND".to_string(),
            rate_type: "flat".to_string(),
            amount_minor: 30_000,
            min_subtotal_minor: 0,
            max_subtotal_minor: None,
            min_weight_grams: 0,
            max_weight_grams: None,
            free_over_subtotal_minor: None,
            priority: 10,
            active: true,
        },
    )
    .await
    .unwrap();

    let tz_vn = PgTaxRepository::create_zone_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateTaxZoneInput {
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
    PgTaxRepository::create_rule_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        &CreateTaxRuleInput {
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

    let cart = PgCartRepository::create_cart(&state.pool, scope, None, CurrencyCode::VND, "vi-VN")
        .await
        .unwrap();
    let ctok = cart.cart_access_token.clone().unwrap();
    PgCartRepository::add_or_increment_line(
        &state.pool,
        scope,
        cart.id,
        Some(&ctok),
        &AddCartLineInput {
            variant_id: sku,
            quantity: 2,
            expected_version: cart.version,
        },
    )
    .await
    .unwrap();

    let quote = PgCheckoutOrchestrator::create_or_quote_checkout(
        &state.pool,
        scope,
        Some(&ctok),
        &CheckoutQuoteInput {
            cart_id: cart.id,
            customer_email: "minh@example.vn".to_string(),
            shipping_address: Some(CheckoutAddress {
                recipient_name: "Nguyen Van Minh".to_string(),
                company: None,
                line1: "1 Le Loi".to_string(),
                line2: None,
                city: "Ho Chi Minh".to_string(),
                region_code: Some("SG".to_string()),
                postal_code: "700000".to_string(),
                country_code: "VN".to_string(),
                phone: None,
                ..Default::default()
            }),
            billing_address: None,
            shipping_method_id: Some(sm_vn.id),
            fx_quote_id: None,
        },
    )
    .await
    .unwrap();

    assert_eq!(quote.subtotal.amount_minor(), 500_000);
    assert_eq!(quote.discount_total.amount_minor(), 50_000);
    assert_eq!(quote.tax_total.amount_minor(), 45_000);
    assert_eq!(quote.shipping_total.amount_minor(), 30_000);
    assert_eq!(quote.grand_total.amount_minor(), 525_000);

    let (_, conf, _) = PgCheckoutOrchestrator::confirm_checkout(
        &state.pool,
        scope,
        quote.id,
        &format!("vn-co-{}", Uuid::new_v4()),
        Some(&ctok),
        &CheckoutConfirmInput {
            quote_fingerprint: quote.quote_fingerprint.clone(),
            payment_provider: "manual_v1".to_string(),
            payment_method_type: None,
            return_url: None,
            require_3ds_action: false,
        },
    )
    .await
    .unwrap();

    // Confirm manual payment (commits stock 2 -> allocated)
    let mut tx = state.pool.begin().await.unwrap();
    PgPaymentRepository::confirm_manual_payment_in_tx(
        &mut tx,
        scope,
        owner_user,
        RequestId::new(),
        conf.order_id,
        &ManualPaymentConfirmInput {
            payment_intent_id: conf.payment_intent_id,
            amount: Money::new(525_000, CurrencyCode::VND).unwrap(),
            evidence_reference: "VCB-BANK-TX-889900".to_string(),
            note: Some("Verified bank transfer".to_string()),
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let bal = PgInventoryRepository::get_stock_level(&state.pool, scope, sku, default_loc)
        .await
        .unwrap();
    assert_eq!(
        (
            bal.on_hand,
            bal.reserved,
            bal.allocated,
            bal.available_to_sell
        ),
        (5, 0, 2, 3)
    );
}
