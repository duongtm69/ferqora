//! Phase 3-05 Integration Test Suite for `ferqora-tax` and `ferqora-api`
//! Covers: Admin Tax CRUD APIs, RBAC isolation, TaxEngine preview endpoint,
//! exclusive/inclusive VAT, multi-jurisdiction compound tax, shipping tax,
//! customer tax exemptions (approved / expired / pending), cross-store isolation.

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
    ApiAppState {
        pool,
        config: Arc::new(config),
    }
}

async fn json_body(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
    serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!({}))
}

// ---------------------------------------------------------------------------
// TEST 1: Admin Tax CRUD APIs, RBAC cross-store isolation, and TaxEngine preview
// ---------------------------------------------------------------------------
#[tokio::test]
async fn p3_05_admin_tax_crud_rbac_cross_store_isolation_and_preview() {
    let state = setup_state().await;
    let app = build_api_router(state.clone());

    let slug_a = format!("tax05a-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let slug_b = format!("tax05b-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let (store_a, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &slug_a,
        "P3-05 Tax Store A",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let (store_b, _) = PgStoreRepository::create_store_with_default_channel(
        &state.pool,
        &slug_b,
        "P3-05 Tax Store B",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    // Create staff tokens
    let owner_a = format!("tok_tax05a_{}", Uuid::new_v4().simple());
    let owner_b = format!("tok_tax05b_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        &state.pool,
        store_a,
        &format!("tax05-owner-a-{}@test.com", Uuid::new_v4().simple()),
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
        &format!("tax05-owner-b-{}@test.com", Uuid::new_v4().simple()),
        SystemRole::Owner,
        &owner_b,
        true,
        true,
    )
    .await
    .unwrap();

    // Clear the default seeded tax zone on store A for clean test
    sqlx::query("DELETE FROM tax_zones WHERE store_id = $1")
        .bind(store_a.as_uuid())
        .execute(&state.pool)
        .await
        .unwrap();

    // 1a. POST /api/v1/admin/tax/zones (Store A)
    let idem_zone = format!("zone-{}", Uuid::new_v4());
    let zone_body = serde_json::json!({
        "name": "US Standard Zone",
        "country_code": "US",
        "authority_level": "country",
        "jurisdiction_code": "US",
        "tax_regime": "sales_tax",
        "priority": 10,
        "active": true
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/tax/zones")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", &idem_zone)
                .header("content-type", "application/json")
                .body(Body::from(zone_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED, "POST tax/zones");
    let zone_json = json_body(resp).await;
    let zone_id = zone_json["id"].as_str().unwrap().to_string();

    // 1b. Idempotent replay
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/tax/zones")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", &idem_zone)
                .header("content-type", "application/json")
                .body(Body::from(zone_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp2.status(),
        StatusCode::CREATED,
        "Idempotent zone replay"
    );

    // 1c. GET /api/v1/admin/tax/zones (Store A)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/tax/zones")
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let list_a = json_body(resp).await;
    let found_in_a = list_a["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|z| z["id"].as_str() == Some(&zone_id));
    assert!(found_in_a, "Store A must see its own zone");

    // 1d. Cross-store isolation: Store B must NOT see Store A's zone
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/tax/zones")
                .header("authorization", format!("Bearer {owner_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let list_b = json_body(resp).await;
    let found_in_b = list_b["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|z| z["id"].as_str() == Some(&zone_id));
    assert!(!found_in_b, "Store B must NOT see Store A's zone");

    // 1e. PATCH /api/v1/admin/tax/zones/{zone_id}
    let patch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/admin/tax/zones/{zone_id}"))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"priority": 20, "expected_version": 1}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_resp.status(), StatusCode::OK, "PATCH tax/zones");
    let patched_zone = json_body(patch_resp).await;
    assert_eq!(patched_zone["priority"], 20);

    // 1f. POST /api/v1/admin/tax/rules
    let idem_rule = format!("rule-{}", Uuid::new_v4());
    let rule_body = serde_json::json!({
        "tax_zone_id": zone_id,
        "name": "US Standard 10%",
        "tax_class": "standard",
        "rate_bps": 1000,
        "tax_target": "merchandise",
        "priority": 10,
        "calculation_order": 0,
        "compound": false,
        "active": true
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/tax/rules")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", &idem_rule)
                .header("content-type", "application/json")
                .body(Body::from(rule_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED, "POST tax/rules");
    let rule_json = json_body(resp).await;
    let rule_id = rule_json["id"].as_str().unwrap().to_string();
    assert_eq!(rule_json["rate_bps"], 1000);

    // 1g. GET /api/v1/admin/tax/rules
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/tax/rules")
                .header("authorization", format!("Bearer {owner_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rules_list = json_body(resp).await;
    let found_rule = rules_list["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["id"].as_str() == Some(&rule_id));
    assert!(found_rule, "Store A must see its tax rule");

    // 1h. PATCH /api/v1/admin/tax/rules/{rule_id}
    let patch_rule_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/api/v1/admin/tax/rules/{rule_id}"))
                .header("authorization", format!("Bearer {owner_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"rate_bps": 1200, "expected_version": 1}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(patch_rule_resp.status(), StatusCode::OK, "PATCH tax/rules");
    let patched_rule = json_body(patch_rule_resp).await;
    assert_eq!(patched_rule["rate_bps"], 1200);

    // 1i. POST /api/v1/admin/tax/preview  (12% on $100 = $12 exclusive tax)
    let preview_body = serde_json::json!({
        "currency": "USD",
        "destination_country": "US",
        "lines": [{"line_key": "L1", "tax_class": "standard", "amount_minor": 10000}]
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/tax/preview")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("content-type", "application/json")
                .body(Body::from(preview_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "POST tax/preview");
    let preview = json_body(resp).await;
    // Rate was patched to 1200 bps (12%) → $100 × 12% = $12 = 1200 minor
    assert_eq!(
        preview["total_tax"]["amount_minor"], 1200,
        "12% tax on $100 = $12"
    );

    // 1j. POST /api/v1/admin/tax/exemptions
    let idem_ex = format!("ex-{}", Uuid::new_v4());
    let ex_body = serde_json::json!({
        "customer_email": "exempt@nonprofit.org",
        "exemption_category": "non_profit",
        "country_code": "US",
        "certificate_reference": "NPO-2024-001",
        "starts_at": "2024-01-01T00:00:00Z",
        "expires_at": "2027-01-01T00:00:00Z",
        "validation_status": "approved"
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/tax/exemptions")
                .header("authorization", format!("Bearer {owner_a}"))
                .header("idempotency-key", &idem_ex)
                .header("content-type", "application/json")
                .body(Body::from(ex_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED, "POST tax/exemptions");

    // 1k. Unauthenticated request → 401
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/admin/tax/zones")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "No token → 401");

    // 1l. SupportAgent (read-only) cannot create zones → 403
    let support_tok = format!("sup_tok_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        &state.pool,
        store_a,
        &format!("sup05-{}@test.com", Uuid::new_v4().simple()),
        SystemRole::SupportAgent,
        &support_tok,
        true,
        false,
    )
    .await
    .unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/admin/tax/zones")
                .header("authorization", format!("Bearer {support_tok}"))
                .header("idempotency-key", "supp-zone-noop")
                .header("content-type", "application/json")
                .body(Body::from(zone_body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN, "SupportAgent → 403");
}

// ---------------------------------------------------------------------------
// TEST 2: TaxEngine unit-level — exclusive, inclusive, compound, shipping, exemptions
// ---------------------------------------------------------------------------
#[tokio::test]
async fn p3_05_tax_engine_exclusive_inclusive_compound_shipping_and_exemptions_verified() {
    use chrono::Utc;
    use ferqora_api::domains::tax::{
        ExemptionCategory, ExemptionValidationStatus, TaxAuthorityLevel, TaxCalculationContext,
        TaxCatalogSnapshot, TaxClass, TaxEngine, TaxExemption, TaxRegime, TaxRule, TaxTarget,
        TaxZone, TaxableLineInput, TaxableShippingInput,
    };
    use ferqora_foundation::{CurrencyCode, Money};
    use uuid::Uuid;

    let store_id = Uuid::new_v4();
    let now = Utc::now();
    let future = now + chrono::Duration::days(365);
    let past = now - chrono::Duration::days(1);

    // Helper closure to build a minimal TaxZone
    let make_zone = |zone_id: Uuid,
                     country: &str,
                     region: Option<&str>,
                     juris: &str,
                     auth: TaxAuthorityLevel,
                     priority: i32| {
        TaxZone {
            id: zone_id,
            store_id,
            name: format!("{juris} Zone"),
            country_code: country.to_string(),
            region_code: region.map(str::to_string),
            postal_prefix: None,
            jurisdiction_code: juris.to_string(),
            authority_level: auth,
            tax_regime: TaxRegime::SalesTax,
            tax_inclusive_override: None,
            priority,
            active: true,
            version: 1,
            created_at: now,
            updated_at: now,
        }
    };

    // Helper closure to build a minimal TaxRule
    let make_rule = |rule_id: Uuid,
                     zone_id: Uuid,
                     rate_bps: u32,
                     compound: bool,
                     target: TaxTarget,
                     order: i32| {
        TaxRule {
            id: rule_id,
            store_id,
            tax_zone_id: zone_id,
            name: format!("{rate_bps}bps rule"),
            tax_class: TaxClass::Standard,
            rate_bps,
            tax_target: target,
            priority: 10,
            calculation_order: order,
            compound,
            starts_at: None,
            ends_at: None,
            active: true,
            version: 1,
            created_at: now,
            updated_at: now,
        }
    };

    let usd = CurrencyCode::USD;

    // ── A: Exclusive 10% on $50 ──
    let (z1, r1) = (Uuid::new_v4(), Uuid::new_v4());
    let cat_excl = TaxCatalogSnapshot {
        zones: vec![make_zone(
            z1,
            "US",
            None,
            "US",
            TaxAuthorityLevel::Country,
            10,
        )],
        rules: vec![make_rule(r1, z1, 1000, false, TaxTarget::Merchandise, 0)],
        registrations: vec![],
        exemptions: vec![],
    };
    let ctx_excl = TaxCalculationContext {
        store_id,
        currency: usd,
        store_tax_inclusive: false,
        destination_country: "US".to_string(),
        destination_region: None,
        destination_postal_code: None,
        customer_id: None,
        customer_email: None,
        lines: vec![TaxableLineInput {
            line_key: "L1".to_string(),
            tax_class: TaxClass::Standard,
            post_discount_amount: Money::new(5000, usd).unwrap(),
        }],
        shipping: None,
        at: now,
    };
    let r = TaxEngine::calculate(&cat_excl, &ctx_excl).unwrap();
    assert_eq!(
        r.merchandise_tax_total.amount_minor(),
        500,
        "10% excl on $50 = $5"
    );
    assert_eq!(r.line_breakdowns[0].gross_total_amount.amount_minor(), 5500);

    // ── B: Inclusive 20% VAT — extract tax from gross ──
    // $60 gross with 20% inclusive VAT → tax = 6000 * 2000/(10000+2000) = 1000 minor
    let (z2, r2) = (Uuid::new_v4(), Uuid::new_v4());
    let mut zone_vat = make_zone(z2, "DE", None, "DE", TaxAuthorityLevel::Country, 10);
    zone_vat.tax_regime = TaxRegime::Vat;
    let cat_incl = TaxCatalogSnapshot {
        zones: vec![zone_vat],
        rules: vec![make_rule(r2, z2, 2000, false, TaxTarget::Merchandise, 0)],
        registrations: vec![],
        exemptions: vec![],
    };
    let ctx_incl = TaxCalculationContext {
        store_id,
        currency: usd,
        store_tax_inclusive: true,
        destination_country: "DE".to_string(),
        destination_region: None,
        destination_postal_code: None,
        customer_id: None,
        customer_email: None,
        lines: vec![TaxableLineInput {
            line_key: "L1".to_string(),
            tax_class: TaxClass::Standard,
            post_discount_amount: Money::new(6000, usd).unwrap(),
        }],
        shipping: None,
        at: now,
    };
    let r = TaxEngine::calculate(&cat_incl, &ctx_incl).unwrap();
    assert_eq!(
        r.merchandise_tax_total.amount_minor(),
        1000,
        "20% incl VAT on $60 → $10"
    );
    assert_eq!(
        r.line_breakdowns[0].gross_total_amount.amount_minor(),
        6000,
        "Gross stays $60 for inclusive"
    );

    // ── C: Multi-jurisdiction compound (CA GST 5% + QC QST 10% compound) ──
    // $100 → GST $5; ($100+$5) × 10% = $10.50 → total $15.50 = 1550 minor
    let (zf, zp) = (Uuid::new_v4(), Uuid::new_v4());
    let (rf, rp) = (Uuid::new_v4(), Uuid::new_v4());
    let mut zone_fed = make_zone(zf, "CA", None, "CA", TaxAuthorityLevel::Country, 10);
    zone_fed.tax_regime = TaxRegime::Gst;
    let cat_compound = TaxCatalogSnapshot {
        zones: vec![
            zone_fed,
            make_zone(
                zp,
                "CA",
                Some("QC"),
                "QC",
                TaxAuthorityLevel::StateRegion,
                10,
            ),
        ],
        rules: vec![
            make_rule(rf, zf, 500, false, TaxTarget::Merchandise, 0), // GST 5%
            make_rule(rp, zp, 1000, true, TaxTarget::Merchandise, 1), // QST 10% compound
        ],
        registrations: vec![],
        exemptions: vec![],
    };
    let ctx_compound = TaxCalculationContext {
        store_id,
        currency: usd,
        store_tax_inclusive: false,
        destination_country: "CA".to_string(),
        destination_region: Some("QC".to_string()),
        destination_postal_code: None,
        customer_id: None,
        customer_email: None,
        lines: vec![TaxableLineInput {
            line_key: "L1".to_string(),
            tax_class: TaxClass::Standard,
            post_discount_amount: Money::new(10000, usd).unwrap(),
        }],
        shipping: None,
        at: now,
    };
    let r = TaxEngine::calculate(&cat_compound, &ctx_compound).unwrap();
    assert_eq!(
        r.merchandise_tax_total.amount_minor(),
        1550,
        "CA+QC compound: GST $5 + QST $10.50 = $15.50"
    );

    // ── D: Shipping tax (target=shipping, 5% on $20) ──
    let (zs, rs) = (Uuid::new_v4(), Uuid::new_v4());
    let cat_ship = TaxCatalogSnapshot {
        zones: vec![make_zone(
            zs,
            "US",
            None,
            "US",
            TaxAuthorityLevel::Country,
            10,
        )],
        rules: vec![make_rule(rs, zs, 500, false, TaxTarget::Shipping, 0)],
        registrations: vec![],
        exemptions: vec![],
    };
    let ctx_ship = TaxCalculationContext {
        store_id,
        currency: usd,
        store_tax_inclusive: false,
        destination_country: "US".to_string(),
        destination_region: None,
        destination_postal_code: None,
        customer_id: None,
        customer_email: None,
        lines: vec![TaxableLineInput {
            line_key: "L1".to_string(),
            tax_class: TaxClass::NonTaxable, // no merchandise rule in this catalog — only shipping rule
            post_discount_amount: Money::new(10000, usd).unwrap(),
        }],
        shipping: Some(TaxableShippingInput {
            shipping_method_id: Some(Uuid::new_v4()),
            tax_class: TaxClass::Standard,
            net_shipping_amount: Money::new(2000, usd).unwrap(),
        }),
        at: now,
    };
    let r = TaxEngine::calculate(&cat_ship, &ctx_ship).unwrap();
    assert_eq!(
        r.shipping_tax_total.amount_minor(),
        100,
        "5% ship tax on $20 = $1"
    );
    assert_eq!(
        r.merchandise_tax_total.amount_minor(),
        0,
        "No merchandise rule → 0"
    );

    // ── E: Approved exemption overrides all merchandise tax ──
    let (ze, re) = (Uuid::new_v4(), Uuid::new_v4());
    let ex_id = Uuid::new_v4();
    let cat_ex = TaxCatalogSnapshot {
        zones: vec![make_zone(
            ze,
            "US",
            None,
            "US",
            TaxAuthorityLevel::Country,
            10,
        )],
        rules: vec![make_rule(re, ze, 1000, false, TaxTarget::Merchandise, 0)],
        registrations: vec![],
        exemptions: vec![TaxExemption {
            id: ex_id,
            store_id,
            customer_id: None,
            customer_email: Some("exempt@nonprofit.org".to_string()),
            country_code: "US".to_string(),
            region_code: None,
            exemption_category: ExemptionCategory::NonProfit,
            certificate_reference: "NPO-001".to_string(),
            tax_identifier_sha256: None,
            validation_status: ExemptionValidationStatus::Approved,
            approved_by: None,
            approved_at: None,
            starts_at: past,
            expires_at: Some(future),
            version: 1,
        }],
    };
    let ctx_exempt = TaxCalculationContext {
        store_id,
        currency: usd,
        store_tax_inclusive: false,
        destination_country: "US".to_string(),
        destination_region: None,
        destination_postal_code: None,
        customer_id: None,
        customer_email: Some("exempt@nonprofit.org".to_string()),
        lines: vec![TaxableLineInput {
            line_key: "L1".to_string(),
            tax_class: TaxClass::Standard,
            post_discount_amount: Money::new(10000, usd).unwrap(),
        }],
        shipping: None,
        at: now,
    };
    let r = TaxEngine::calculate(&cat_ex, &ctx_exempt).unwrap();
    assert_eq!(
        r.total_tax.amount_minor(),
        0,
        "Approved exemption → zero tax"
    );
    assert_eq!(r.applied_exemption_id, Some(ex_id));

    // ── F: Expired exemption does NOT apply ──
    let cat_expired = TaxCatalogSnapshot {
        zones: cat_ex.zones.clone(),
        rules: vec![make_rule(
            Uuid::new_v4(),
            ze,
            1000,
            false,
            TaxTarget::Merchandise,
            0,
        )],
        registrations: vec![],
        exemptions: vec![TaxExemption {
            id: Uuid::new_v4(),
            store_id,
            customer_id: None,
            customer_email: Some("exempt@nonprofit.org".to_string()),
            country_code: "US".to_string(),
            region_code: None,
            exemption_category: ExemptionCategory::NonProfit,
            certificate_reference: "NPO-EXPIRED".to_string(),
            tax_identifier_sha256: None,
            validation_status: ExemptionValidationStatus::Approved,
            approved_by: None,
            approved_at: None,
            starts_at: past - chrono::Duration::days(365),
            expires_at: Some(past), // already expired
            version: 1,
        }],
    };
    let r = TaxEngine::calculate(&cat_expired, &ctx_exempt).unwrap();
    assert_eq!(
        r.total_tax.amount_minor(),
        1000,
        "Expired exemption → 10% on $100 = $10"
    );
    assert_eq!(r.applied_exemption_id, None);

    // ── G: Pending exemption does NOT apply ──
    let cat_pending = TaxCatalogSnapshot {
        zones: cat_ex.zones.clone(),
        rules: vec![make_rule(
            Uuid::new_v4(),
            ze,
            1000,
            false,
            TaxTarget::Merchandise,
            0,
        )],
        registrations: vec![],
        exemptions: vec![TaxExemption {
            id: Uuid::new_v4(),
            store_id,
            customer_id: None,
            customer_email: Some("exempt@nonprofit.org".to_string()),
            country_code: "US".to_string(),
            region_code: None,
            exemption_category: ExemptionCategory::NonProfit,
            certificate_reference: "NPO-PENDING".to_string(),
            tax_identifier_sha256: None,
            validation_status: ExemptionValidationStatus::Pending,
            approved_by: None,
            approved_at: None,
            starts_at: past,
            expires_at: Some(future),
            version: 1,
        }],
    };
    let r = TaxEngine::calculate(&cat_pending, &ctx_exempt).unwrap();
    assert_eq!(
        r.total_tax.amount_minor(),
        1000,
        "Pending exemption → full tax"
    );
    assert_eq!(r.applied_exemption_id, None);
}
