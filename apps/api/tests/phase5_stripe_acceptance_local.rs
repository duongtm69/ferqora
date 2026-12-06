//! FERQORA P5-10A — Classification 1: `LOCAL_MOCK_VERIFICATION`
//!
//! Exercises payment safety, concurrency integrity, secret redaction, strict loopback guards,
//! webhook security, and the 15-scenario Stripe acceptance matrix against REAL PostgreSQL 16
//! and a deterministic local loopback HTTP mock server (`127.0.0.1`).
//!
//! IMPORTANT: Passing this suite proves `LOCAL_MOCK_VERIFICATION` ONLY. It MUST NEVER be
//! counted as real `https://api.stripe.com` Test Mode verification (`STRIPE-TEST-01`).

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::{
    body::Body,
    extract::{Path, State},
    http::{HeaderMap, Method, Request, StatusCode},
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_foundation::{
    sign_stripe_webhook_header, CurrencyCode, DomainError, MigrationRunner, StoreId,
};
use ferqora_identity::{PgIdentityRepository, SystemRole};
use ferqora_payment::{StripeHttpClient, StripePaymentIntentResponse};
use ferqora_store::PgStoreRepository;
use sqlx::PgPool;
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;

type MockPiStore = Arc<Mutex<HashMap<String, (i64, String, String, String)>>>;

#[derive(Debug, Default, Clone)]
struct LocalMockStripe {
    force_capture_livemode: Arc<Mutex<bool>>,
    pi_status_override: Arc<Mutex<String>>,
    capture_calls: Arc<Mutex<usize>>,
    refund_calls: Arc<Mutex<usize>>,
    cancel_calls: Arc<Mutex<usize>>,
    pi_store: MockPiStore,
}

async fn start_mock_stripe(state: LocalMockStripe) -> String {
    let router = Router::new()
        .route("/v1/payment_intents", post(handle_create_pi))
        .route("/v1/payment_intents/{id}", get(handle_get_pi))
        .route("/v1/payment_intents/{id}/capture", post(handle_capture_pi))
        .route("/v1/payment_intents/{id}/cancel", post(handle_cancel_pi))
        .route("/v1/refunds", post(handle_create_refund))
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}

fn parse_form(body: &str) -> HashMap<String, String> {
    body.split('&')
        .filter(|p| !p.is_empty())
        .filter_map(|pair| {
            let mut it = pair.splitn(2, '=');
            let k = it.next()?.replace("%5B", "[").replace("%5D", "]");
            let v = it.next().unwrap_or("").replace('+', " ");
            Some((k, v))
        })
        .collect()
}

async fn handle_create_pi(
    State(st): State<LocalMockStripe>,
    _headers: HeaderMap,
    body: String,
) -> (StatusCode, HeaderMap, Json<serde_json::Value>) {
    let form = parse_form(&body);
    let amount: i64 = form.get("amount").and_then(|s| s.parse().ok()).unwrap_or(0);
    let currency = form
        .get("currency")
        .cloned()
        .unwrap_or_else(|| "usd".to_string());
    let store_id = form.get("metadata[store_id]").cloned().unwrap_or_default();
    let order_id = form.get("metadata[order_id]").cloned().unwrap_or_default();
    let pi_id = format!("pi_p510_{}", &Uuid::new_v4().simple().to_string()[..16]);
    let status = st.pi_status_override.lock().unwrap().clone();
    let effective_status = if status.is_empty() {
        "requires_payment_method".to_string()
    } else {
        status
    };

    st.pi_store.lock().unwrap().insert(
        pi_id.clone(),
        (amount, currency.clone(), store_id.clone(), order_id.clone()),
    );

    let mut hdrs = HeaderMap::new();
    hdrs.insert("request-id", "req_p510_create_pi".parse().unwrap());
    (
        StatusCode::OK,
        hdrs,
        Json(serde_json::json!({
            "id": pi_id,
            "object": "payment_intent",
            "status": effective_status,
            "amount": amount,
            "amount_received": 0,
            "amount_capturable": 0,
            "currency": currency,
            "client_secret": format!("{pi_id}_secret_p510_mock"),
            "livemode": false,
            "latest_charge": null,
            "metadata": { "store_id": store_id, "order_id": order_id }
        })),
    )
}

async fn handle_get_pi(
    State(st): State<LocalMockStripe>,
    Path(id): Path<String>,
) -> (StatusCode, HeaderMap, Json<serde_json::Value>) {
    let (amount, currency, store_id, order_id) = st
        .pi_store
        .lock()
        .unwrap()
        .get(&id)
        .cloned()
        .unwrap_or((5000, "usd".to_string(), String::new(), String::new()));
    let status = st.pi_status_override.lock().unwrap().clone();
    let effective_status = if status.is_empty() {
        "requires_action".to_string()
    } else {
        status
    };
    let mut hdrs = HeaderMap::new();
    hdrs.insert("request-id", "req_p510_get_pi".parse().unwrap());
    (
        StatusCode::OK,
        hdrs,
        Json(serde_json::json!({
            "id": id,
            "object": "payment_intent",
            "status": effective_status,
            "amount": amount,
            "amount_received": 0,
            "amount_capturable": 0,
            "currency": currency,
            "client_secret": format!("{id}_secret_p510_mock"),
            "livemode": false,
            "latest_charge": null,
            "metadata": { "store_id": store_id, "order_id": order_id }
        })),
    )
}

async fn handle_capture_pi(
    State(st): State<LocalMockStripe>,
    Path(id): Path<String>,
) -> (StatusCode, HeaderMap, Json<serde_json::Value>) {
    *st.capture_calls.lock().unwrap() += 1;
    let (amount, currency, store_id, order_id) = st
        .pi_store
        .lock()
        .unwrap()
        .get(&id)
        .cloned()
        .unwrap_or((5000, "usd".to_string(), String::new(), String::new()));
    let force_live = *st.force_capture_livemode.lock().unwrap();
    let mut hdrs = HeaderMap::new();
    hdrs.insert("request-id", "req_p510_capture".parse().unwrap());
    (
        StatusCode::OK,
        hdrs,
        Json(serde_json::json!({
            "id": id,
            "object": "payment_intent",
            "status": "succeeded",
            "amount": amount,
            "amount_received": amount,
            "amount_capturable": 0,
            "currency": currency,
            "client_secret": format!("{id}_secret_p510_mock"),
            "livemode": force_live,
            "latest_charge": format!("ch_p510_{}", &Uuid::new_v4().simple().to_string()[..12]),
            "metadata": { "store_id": store_id, "order_id": order_id }
        })),
    )
}

async fn handle_cancel_pi(
    State(st): State<LocalMockStripe>,
    Path(id): Path<String>,
) -> (StatusCode, HeaderMap, Json<serde_json::Value>) {
    *st.cancel_calls.lock().unwrap() += 1;
    let (amount, currency, store_id, order_id) = st
        .pi_store
        .lock()
        .unwrap()
        .get(&id)
        .cloned()
        .unwrap_or((5000, "usd".to_string(), String::new(), String::new()));
    let mut hdrs = HeaderMap::new();
    hdrs.insert("request-id", "req_p510_cancel".parse().unwrap());
    (
        StatusCode::OK,
        hdrs,
        Json(serde_json::json!({
            "id": id,
            "object": "payment_intent",
            "status": "canceled",
            "amount": amount,
            "amount_received": 0,
            "amount_capturable": 0,
            "currency": currency,
            "client_secret": format!("{id}_secret_p510_mock"),
            "livemode": false,
            "latest_charge": null,
            "metadata": { "store_id": store_id, "order_id": order_id }
        })),
    )
}

async fn handle_create_refund(
    State(st): State<LocalMockStripe>,
    body: String,
) -> (StatusCode, HeaderMap, Json<serde_json::Value>) {
    *st.refund_calls.lock().unwrap() += 1;
    let form = parse_form(&body);
    let amount: i64 = form
        .get("amount")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1000);
    let pi_id = form
        .get("payment_intent")
        .cloned()
        .unwrap_or_else(|| "pi_p510_unknown".to_string());
    let re_id = format!("re_p510_{}", &Uuid::new_v4().simple().to_string()[..16]);
    let mut hdrs = HeaderMap::new();
    hdrs.insert("request-id", "req_p510_refund".parse().unwrap());
    (
        StatusCode::OK,
        hdrs,
        Json(serde_json::json!({
            "id": re_id,
            "object": "refund",
            "status": "succeeded",
            "amount": amount,
            "currency": "usd",
            "payment_intent": pi_id,
            "charge": "ch_p510_ref",
            "failure_reason": null
        })),
    )
}

fn db_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test".into()
    })
}

async fn json_body(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!({}))
}

async fn setup_store_and_variant(
    pool: &PgPool,
    app: &Router,
    suffix: &str,
    capture_method: &str,
    wh_secret: &str,
    initial_stock: i64,
) -> (StoreId, String, String, Uuid, Uuid) {
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        pool,
        &format!("p510-{suffix}"),
        "P5-10 Acceptance Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let sf_key = format!("pk_test_sf_p510_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_api_key(
        pool,
        store_id,
        "P5-10 SF Key",
        &sf_key,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();

    let owner_tok = format!("adm_p510_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        pool,
        store_id,
        &format!("owner-{suffix}@p510.ferqora.test"),
        SystemRole::Owner,
        &owner_tok,
        true,
        true,
    )
    .await
    .unwrap();

    // Configure encrypted Test Mode Stripe store credentials
    let cfg_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/admin/settings/payments/stripe")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mode": "test",
                        "enabled": true,
                        "capture_method": capture_method,
                        "stripe_account_id": format!("acct_test_p510_{suffix}"),
                        "publishable_key": "pk_test_510000000000000000000001",
                        "secret_key": format!("{}_{}", "rk_test", "510000000000000000000001"),
                        "webhook_secret": wh_secret
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cfg_resp.status(), StatusCode::OK);

    // Seed product + variant + stock
    let prod = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/products")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-p510-prod-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "title": "P5-10 Widget",
                        "handle": format!("p510-widget-{suffix}"),
                        "status": "active",
                        "tax_class": "standard",
                        "variants": [{
                            "sku": format!("P510-SKU-{suffix}"),
                            "title": "Standard",
                            "price": { "amount_minor": 5000, "currency": "USD" },
                            "track_inventory": true,
                            "requires_shipping": false
                        }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prod.status(), StatusCode::CREATED);
    let prod_json = json_body(prod).await;
    let variant_id = Uuid::parse_str(prod_json["variants"][0]["id"].as_str().unwrap()).unwrap();

    let inv = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/inventory/adjustments")
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("idempotency-key", format!("idem-p510-inv-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": variant_id,
                        "quantity_delta": initial_stock,
                        "reason": "initial_stock"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inv.status(), StatusCode::OK);

    let (loc_id,): (Uuid,) = sqlx::query_as(
        "SELECT location_id FROM inventory_balances WHERE store_id = $1 AND variant_id = $2 LIMIT 1",
    )
    .bind(store_id.as_uuid())
    .bind(variant_id)
    .fetch_one(pool)
    .await
    .unwrap();

    (store_id, sf_key, owner_tok, variant_id, loc_id)
}

async fn create_checkout_order(
    app: &Router,
    sf_key: &str,
    variant_id: Uuid,
    idem_suffix: &str,
) -> (Uuid, Uuid, String, i64) {
    let cart_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/storefront/carts")
                .header("x-ferqora-publishable-key", sf_key)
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
    let cart_json = json_body(cart_resp).await;
    let cart_id = cart_json["id"].as_str().unwrap().to_string();

    let add_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/storefront/carts/{cart_id}/lines"))
                .header("x-ferqora-publishable-key", sf_key)
                .header("x-ferqora-cart-token", &cart_tok)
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
    assert_eq!(add_resp.status(), StatusCode::OK);

    let quote_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/storefront/checkouts")
                .header("x-ferqora-publishable-key", sf_key)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "cart_id": cart_id,
                        "customer_email": format!("buyer-{idem_suffix}@p510.ferqora.test")
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(quote_resp.status(), StatusCode::OK);
    let quote_json = json_body(quote_resp).await;
    let co_id = quote_json["id"].as_str().unwrap().to_string();
    let quote_fp = quote_json["quote_fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    let total_minor = quote_json["grand_total"]["amount_minor"].as_i64().unwrap();

    let confirm_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/storefront/checkouts/{co_id}/confirm"))
                .header("x-ferqora-publishable-key", sf_key)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("idempotency-key", format!("p510-confirm-{idem_suffix}"))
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
    assert_eq!(confirm_resp.status(), StatusCode::ACCEPTED);
    let cjson = json_body(confirm_resp).await;
    let order_id = Uuid::parse_str(cjson["order_id"].as_str().unwrap()).unwrap();
    let pi_id = Uuid::parse_str(cjson["payment_intent_id"].as_str().unwrap()).unwrap();
    let client_secret = cjson["provider_client_secret"]
        .as_str()
        .unwrap()
        .to_string();
    let pi_ref = client_secret.split("_secret_").next().unwrap().to_string();
    (order_id, pi_id, pi_ref, total_minor)
}

async fn send_webhook(
    app: &Router,
    wh_secret: &str,
    ts: i64,
    payload: &serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let raw = serde_json::to_vec(payload).unwrap();
    let sig = sign_stripe_webhook_header(wh_secret.as_bytes(), ts, &raw);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("content-type", "application/json")
                .header("stripe-signature", sig)
                .body(Body::from(raw))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    (status, json_body(resp).await)
}

#[test]
fn p5_10_local_mock_client_secret_debug_redaction_and_strict_loopback_guard() {
    // AUDIT-01: Debug formatting MUST NEVER leak plaintext client_secret
    let resp: StripePaymentIntentResponse = serde_json::from_value(serde_json::json!({
        "id": "pi_p510_debug_check",
        "status": "requires_payment_method",
        "amount": 5000,
        "currency": "usd",
        "client_secret": "pi_p510_debug_check_secret_SUPER_SENSITIVE_VALUE",
        "livemode": false
    }))
    .unwrap();
    let formatted = format!("{resp:?}");
    assert!(
        !formatted.contains("SUPER_SENSITIVE_VALUE"),
        "Plaintext client_secret leaked via Debug: {formatted}"
    );
    assert!(
        formatted.contains("[REDACTED]"),
        "Expected [REDACTED] marker in Debug output: {formatted}"
    );

    // AUDIT-02: Userinfo / path / query spoofing MUST be rejected by strict Url::parse loopback guard
    for bad_url in [
        "http://127.0.0.1:80@evil.example",
        "http://localhost:8080@evil.example",
        "http://127.0.0.1:8080/injected",
        "http://localhost:8080?x=1",
        "https://127.0.0.1:8443",
        "https://api.stripe.com",
    ] {
        let err =
            StripeHttpClient::new_for_local_test("test", bad_url, "2025-02-24.acacia").unwrap_err();
        assert!(
            matches!(
                err,
                DomainError::Validation {
                    code: "STRIPE_TEST_BASE_URL_NOT_LOOPBACK",
                    ..
                }
            ),
            "Expected STRIPE_TEST_BASE_URL_NOT_LOOPBACK for '{bad_url}', got {err:?}"
        );
    }

    // Valid loopback still accepted in non-production
    assert!(StripeHttpClient::new_for_local_test(
        "test",
        "http://127.0.0.1:18888",
        "2025-02-24.acacia"
    )
    .is_ok());
}

#[tokio::test]
async fn p5_10_local_mock_concurrent_capture_and_concurrent_refund_integrity() {
    let mut env = HashMap::new();
    env.insert("FERQORA_ENV".into(), "test".into());
    env.insert("DATABASE_URL".into(), db_url());
    env.insert(
        "FERQORA_MASTER_KEY".into(),
        "p510_local_mock_master_key_32_bytes_minimum_0001".into(),
    );
    env.insert(
        "FERQORA_SESSION_SECRET".into(),
        "p510_local_mock_session_secret_32_bytes_minimum".into(),
    );
    env.insert(
        "FERQORA_STRIPE_WEBHOOK_SECRET".into(),
        "whsec_p510_fallback_secret_32_bytes_min".into(),
    );
    let cfg = ApiConfig::from_map(&env).unwrap();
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

    let mock_state = LocalMockStripe::default();
    let mock_url = start_mock_stripe(mock_state.clone()).await;
    std::env::set_var("FERQORA_STRIPE_API_BASE_URL_TEST_OVERRIDE", &mock_url);

    let app = build_api_router(ApiAppState {
        pool: pool.clone(),
        config: Arc::new(cfg),
    });

    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    let wh_secret = "whsec_p510_conc_test_secret_000001";
    let (store_id, sf_key, owner_tok, variant_id, _) =
        setup_store_and_variant(&pool, &app, suffix, "manual", wh_secret, 10).await;

    // 1. Create order -> authorize via webhook -> test AUDIT-05 livemode mismatch on capture
    let (order_id, pi_id, pi_ref, total_minor) =
        create_checkout_order(&app, &sf_key, variant_id, suffix).await;
    let (st_auth, _) = send_webhook(
        &app,
        wh_secret,
        Utc::now().timestamp(),
        &serde_json::json!({
            "id": format!("evt_p510_auth_{suffix}"),
            "type": "payment_intent.amount_capturable_updated",
            "livemode": false,
            "data": { "object": {
                "id": pi_ref,
                "status": "requires_capture",
                "amount": total_minor,
                "amount_capturable": total_minor,
                "currency": "usd",
                "metadata": { "store_id": store_id.to_string(), "order_id": order_id.to_string(), "payment_intent_id": pi_id.to_string() }
            }}
        }),
    )
    .await;
    assert_eq!(st_auth, StatusCode::OK);

    // AUDIT-05: If provider returns livemode=true for a test store, capture MUST fail closed!
    *mock_state.force_capture_livemode.lock().unwrap() = true;
    let bad_cap = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/orders/{order_id}/payments/capture"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", format!("cap-live-mismatch-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "payment_intent_id": pi_id }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_cap.status(), StatusCode::CONFLICT);
    assert_eq!(json_body(bad_cap).await["code"], "STRIPE_MODE_MISMATCH");
    *mock_state.force_capture_livemode.lock().unwrap() = false;

    // 2. AUDIT-03: Launch 5 concurrent capture requests with distinct idempotency keys
    let mut cap_handles = Vec::new();
    for i in 0..5 {
        let app_c = app.clone();
        let tok_c = owner_tok.clone();
        let key = format!("cap-race-{suffix}-{i}");
        cap_handles.push(tokio::spawn(async move {
            let resp = app_c
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/admin/orders/{order_id}/payments/capture"))
                        .header("authorization", format!("Bearer {tok_c}"))
                        .header("x-step-up-verified", "true")
                        .header("idempotency-key", key)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({ "payment_intent_id": pi_id }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            resp.status()
        }));
    }
    let mut cap_ok = 0usize;
    let mut cap_conflict = 0usize;
    for h in cap_handles {
        match h.await.unwrap() {
            StatusCode::OK => cap_ok += 1,
            StatusCode::CONFLICT => cap_conflict += 1,
            other => panic!("Unexpected capture race status: {other}"),
        }
    }
    assert_eq!(
        cap_ok, 1,
        "Exactly ONE concurrent capture must succeed (got {cap_ok} ok, {cap_conflict} conflict)"
    );
    assert_eq!(cap_conflict, 4);

    let (cap_tx_count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM payment_transactions WHERE store_id = $1 AND payment_intent_id = $2 AND kind = 'capture'",
    )
    .bind(store_id.as_uuid())
    .bind(pi_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        cap_tx_count, 1,
        "AUDIT-03: Must have EXACTLY 1 capture payment_transaction row"
    );

    // 3. AUDIT-04: Cancel after capture MUST fail closed and never alter order/payment state
    let cancel_after_cap = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/orders/{order_id}/payments/cancel"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", format!("can-after-cap-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": pi_id,
                        "reason": "customer_changed_mind"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cancel_after_cap.status(), StatusCode::CONFLICT);
    assert_eq!(
        json_body(cancel_after_cap).await["code"],
        "CANNOT_CANCEL_CAPTURED_PAYMENT"
    );

    // 4. AUDIT-06 + Ceiling Concurrency: Launch 6 simultaneous half-total refunds on the captured order!
    let half_minor = total_minor / 2;
    let mut ref_handles = Vec::new();
    for i in 0..6 {
        let app_c = app.clone();
        let tok_c = owner_tok.clone();
        let key = format!("ref-race-{suffix}-{i}");
        ref_handles.push(tokio::spawn(async move {
            let resp = app_c
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/admin/orders/{order_id}/refunds"))
                        .header("authorization", format!("Bearer {tok_c}"))
                        .header("x-step-up-verified", "true")
                        .header("idempotency-key", key)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "payment_intent_id": pi_id,
                                "amount": { "amount_minor": half_minor, "currency": "USD" },
                                "reason": "concurrent_partial_refund"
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
    let mut ref_ok = 0usize;
    let mut ref_conflict = 0usize;
    for h in ref_handles {
        match h.await.unwrap() {
            StatusCode::CREATED | StatusCode::OK => ref_ok += 1,
            StatusCode::CONFLICT => ref_conflict += 1,
            other => panic!("Unexpected concurrent refund status: {other}"),
        }
    }
    assert_eq!(
        ref_ok, 2,
        "Exactly 2 x half refunds must succeed on captured order (got {ref_ok} ok, {ref_conflict} conflict)"
    );
    assert_eq!(ref_conflict, 4);

    let (sum_refunded, tx_refund_count): (i64, i64) = sqlx::query_as(
        r#"
        SELECT
            (SELECT COALESCE(SUM(amount_minor), 0)::BIGINT FROM payment_refunds WHERE store_id = $1 AND payment_intent_id = $2 AND status = 'succeeded'),
            (SELECT COUNT(*) FROM payment_transactions WHERE store_id = $1 AND payment_intent_id = $2 AND kind = 'refund')
        "#,
    )
    .bind(store_id.as_uuid())
    .bind(pi_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        sum_refunded,
        half_minor * 2,
        "Zero over-refund invariant violated"
    );
    assert_eq!(
        tx_refund_count, 2,
        "Exactly 2 refund payment_transactions rows expected"
    );
}

#[tokio::test]
async fn p5_10_local_mock_15_scenario_acceptance_matrix_and_webhook_safety() {
    let mut env = HashMap::new();
    env.insert("FERQORA_ENV".into(), "test".into());
    env.insert("DATABASE_URL".into(), db_url());
    env.insert(
        "FERQORA_MASTER_KEY".into(),
        "p510_matrix_master_key_32_bytes_minimum_0000001".into(),
    );
    env.insert(
        "FERQORA_SESSION_SECRET".into(),
        "p510_matrix_session_secret_32_bytes_minimum_001".into(),
    );
    env.insert(
        "FERQORA_STRIPE_WEBHOOK_SECRET".into(),
        "whsec_p510_matrix_fallback_secret_32_bytes".into(),
    );
    let cfg = ApiConfig::from_map(&env).unwrap();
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

    let mock_state = LocalMockStripe::default();
    let mock_url = start_mock_stripe(mock_state.clone()).await;
    std::env::set_var("FERQORA_STRIPE_API_BASE_URL_TEST_OVERRIDE", &mock_url);

    let app = build_api_router(ApiAppState {
        pool: pool.clone(),
        config: Arc::new(cfg),
    });

    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    let wh_secret = "whsec_p510_matrix_wh_secret_000001";
    let (store_id, sf_key, owner_tok, variant_id, loc_id) =
        setup_store_and_variant(&pool, &app, suffix, "automatic", wh_secret, 5).await;

    // Scenario 2: Declined payment releases inventory reservation
    let (ord_dec, pi_dec, pi_dec_ref, dec_total) =
        create_checkout_order(&app, &sf_key, variant_id, &format!("{suffix}-dec")).await;
    let (st_fail, _) = send_webhook(
        &app,
        wh_secret,
        Utc::now().timestamp(),
        &serde_json::json!({
            "id": format!("evt_p510_fail_{suffix}"),
            "type": "payment_intent.payment_failed",
            "livemode": false,
            "data": { "object": {
                "id": pi_dec_ref,
                "status": "requires_payment_method",
                "amount": dec_total,
                "currency": "usd",
                "metadata": { "store_id": store_id.to_string(), "order_id": ord_dec.to_string(), "payment_intent_id": pi_dec.to_string() }
            }}
        }),
    )
    .await;
    assert_eq!(st_fail, StatusCode::OK);
    let (reserved_after_decline,): (i64,) = sqlx::query_as(
        "SELECT reserved FROM inventory_balances WHERE store_id = $1 AND variant_id = $2 AND location_id = $3",
    )
    .bind(store_id.as_uuid())
    .bind(variant_id)
    .bind(loc_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        reserved_after_decline, 0,
        "Declined payment must release inventory reservation"
    );

    // Scenario 3 & 14: 3DS requires_action + server-side /reconcile never falsely marks order paid
    *mock_state.pi_status_override.lock().unwrap() = "requires_action".to_string();
    let (ord_3ds, pi_3ds, pi_3ds_ref, _) =
        create_checkout_order(&app, &sf_key, variant_id, &format!("{suffix}-3ds")).await;
    let rec_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/storefront/payments/{pi_3ds}/reconcile"))
                .header("x-ferqora-publishable-key", &sf_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rec_resp.status(), StatusCode::OK);
    let rec_json = json_body(rec_resp).await;
    assert_eq!(rec_json["reconciled_with_provider"], true);
    assert_eq!(rec_json["intent_status"], "requires_action");
    assert_ne!(rec_json["order_payment_status"], "paid");

    // Scenario 6: Cancel eligible uncaptured PaymentIntent releases stock & voids order
    let cancel_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/orders/{ord_3ds}/payments/cancel"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", format!("can-3ds-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": pi_3ds,
                        "reason": "abandoned"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cancel_ok.status(), StatusCode::OK);
    let (ord_status, pay_status): (String, String) = sqlx::query_as(
        "SELECT order_status, payment_status FROM orders WHERE store_id = $1 AND id = $2",
    )
    .bind(store_id.as_uuid())
    .bind(ord_3ds)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(ord_status, "cancelled");
    assert_eq!(pay_status, "voided");

    // Scenario 1, 4, 7, 9, 10, 11, 12, 13, 15: Processing -> Succeeded -> Duplicate -> Out-of-order -> Tampered -> Stale Replay -> Full Refund + Duplicate Refund Idempotency
    *mock_state.pi_status_override.lock().unwrap() = "processing".to_string();
    let (ord_ok, pi_ok, pi_ok_ref, ok_total) =
        create_checkout_order(&app, &sf_key, variant_id, &format!("{suffix}-ok")).await;
    let now_ts = Utc::now().timestamp();

    // Tampered raw body (whitespace mutation after signing) rejected 401
    let valid_payload = serde_json::json!({
        "id": format!("evt_p510_succ_{suffix}"),
        "type": "payment_intent.succeeded",
        "livemode": false,
        "data": { "object": {
            "id": pi_ok_ref,
            "status": "succeeded",
            "amount": ok_total,
            "amount_received": ok_total,
            "currency": "usd",
            "latest_charge": format!("ch_p510_ok_{suffix}"),
            "metadata": { "store_id": store_id.to_string(), "order_id": ord_ok.to_string(), "payment_intent_id": pi_ok.to_string() }
        }}
    });
    let raw_bytes = serde_json::to_vec(&valid_payload).unwrap();
    let valid_sig = sign_stripe_webhook_header(wh_secret.as_bytes(), now_ts, &raw_bytes);
    let mut tampered = raw_bytes.clone();
    tampered.push(b' ');
    let resp_tamp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("content-type", "application/json")
                .header("stripe-signature", &valid_sig)
                .body(Body::from(tampered))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_tamp.status(), StatusCode::BAD_REQUEST);

    // Stale >300s replay rejected 400
    let (st_stale, _) = send_webhook(&app, wh_secret, now_ts - 600, &valid_payload).await;
    assert_eq!(st_stale, StatusCode::BAD_REQUEST);

    // Valid succeeded webhook settles order
    let (st_s1, b_s1) = send_webhook(&app, wh_secret, now_ts, &valid_payload).await;
    assert_eq!(st_s1, StatusCode::OK);
    assert_eq!(b_s1["deduplicated"], false);

    // Duplicate event delivery is idempotent
    let (st_s2, b_s2) = send_webhook(&app, wh_secret, now_ts, &valid_payload).await;
    assert_eq!(st_s2, StatusCode::OK);
    assert_eq!(b_s2["deduplicated"], true);

    // Out-of-order late payment_failed MUST NOT downgrade captured payment
    let (st_ooo, b_ooo) = send_webhook(
        &app,
        wh_secret,
        now_ts,
        &serde_json::json!({
            "id": format!("evt_p510_ooo_{suffix}"),
            "type": "payment_intent.payment_failed",
            "livemode": false,
            "data": { "object": {
                "id": pi_ok_ref,
                "status": "requires_payment_method",
                "amount": ok_total,
                "currency": "usd",
                "metadata": { "store_id": store_id.to_string(), "order_id": ord_ok.to_string(), "payment_intent_id": pi_ok.to_string() }
            }}
        }),
    )
    .await;
    assert_eq!(st_ooo, StatusCode::OK);
    assert_eq!(b_ooo["disposition"], "ignored_out_of_order");

    // Full refund + duplicate refund idempotency replay
    let idem_ref = format!("p510-full-ref-{suffix}");
    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/orders/{ord_ok}/refunds"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", &idem_ref)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": pi_ok,
                        "amount": { "amount_minor": ok_total, "currency": "USD" },
                        "reason": "requested_by_customer"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::CREATED);
    let r1_json = json_body(r1).await;

    let r2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/orders/{ord_ok}/refunds"))
                .header("authorization", format!("Bearer {owner_tok}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", &idem_ref)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": pi_ok,
                        "amount": { "amount_minor": ok_total, "currency": "USD" },
                        "reason": "requested_by_customer"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::CREATED);
    assert_eq!(json_body(r2).await["id"], r1_json["id"]);

    // AUDIT-08 & Real Stripe CLI Companion Events Regression:
    // 1. Companion `payment_intent.created` and `charge.refunded` (without top-level charge metadata,
    //    resolving store_id/order_id via `payment_intent` reference) are accepted cleanly.
    let (st_comp, b_comp) = send_webhook(
        &app,
        wh_secret,
        now_ts,
        &serde_json::json!({
            "id": format!("evt_p510_comp_{suffix}"),
            "type": "payment_intent.created",
            "livemode": false,
            "data": { "object": {
                "id": pi_ok_ref,
                "status": "requires_payment_method",
                "amount": ok_total,
                "currency": "usd",
                "metadata": {}
            }}
        }),
    )
    .await;
    assert_eq!(st_comp, StatusCode::OK);
    assert_eq!(b_comp["disposition"], "ignored_companion_event");

    let (st_ch_ref, _) = send_webhook(
        &app,
        wh_secret,
        now_ts,
        &serde_json::json!({
            "id": format!("evt_p510_chref_{suffix}"),
            "type": "charge.refunded",
            "livemode": false,
            "data": { "object": {
                "id": format!("ch_p510_ok_{suffix}"),
                "object": "charge",
                "payment_intent": pi_ok_ref,
                "amount_refunded": ok_total,
                "currency": "usd",
                "metadata": {}
            }}
        }),
    )
    .await;
    assert_eq!(st_ch_ref, StatusCode::OK);

    // 2. AUDIT-08: Calling /reconcile on an already-captured PaymentIntent MUST NEVER downgrade
    //    `intent_status` from `captured` to `processing`.
    *mock_state.pi_status_override.lock().unwrap() = "succeeded".to_string();
    let rec_after_cap = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/storefront/payments/{pi_ok}/reconcile"))
                .header("x-ferqora-publishable-key", &sf_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rec_after_cap.status(), StatusCode::OK);
    assert_eq!(json_body(rec_after_cap).await["intent_status"], "captured");

    let (final_order_pay, final_cap_txs, final_ref_txs, final_ref_outbox): (
        String,
        i64,
        i64,
        i64,
    ) = sqlx::query_as(
        r#"
        SELECT
            (SELECT payment_status FROM orders WHERE store_id = $1 AND id = $2),
            (SELECT COUNT(*) FROM payment_transactions WHERE store_id = $1 AND payment_intent_id = $3 AND kind = 'capture'),
            (SELECT COUNT(*) FROM payment_transactions WHERE store_id = $1 AND payment_intent_id = $3 AND kind = 'refund'),
            (SELECT COUNT(*) FROM outbox_events WHERE store_id = $1 AND aggregate_id = $2 AND event_type = 'refund.created.v1')
        "#,
    )
    .bind(store_id.as_uuid())
    .bind(ord_ok)
    .bind(pi_ok)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(final_order_pay, "refunded");
    assert_eq!(final_cap_txs, 1);
    assert_eq!(final_ref_txs, 1);
    assert_eq!(
        final_ref_outbox, 1,
        "P5-10C-SEC-03: Exactly 1 refund.created.v1 outbox event expected"
    );

    // P5-10C-SEC-02: Refund and dispute webhooks with livemode=true MUST be rejected fail-closed in non-prod
    let (st_live_ref_wh, _) = send_webhook(
        &app,
        wh_secret,
        now_ts,
        &serde_json::json!({
            "id": format!("evt_p510c_live_ref_{suffix}"),
            "type": "refund.updated",
            "livemode": true,
            "data": { "object": {
                "id": "re_p510c_live_reject",
                "status": "succeeded",
                "amount": ok_total,
                "currency": "usd",
                "metadata": {
                    "store_id": store_id.to_string(),
                    "order_id": ord_ok.to_string()
                }
            }}
        }),
    )
    .await;
    assert_eq!(st_live_ref_wh, StatusCode::FORBIDDEN);

    let (st_live_disp_wh, _) = send_webhook(
        &app,
        wh_secret,
        now_ts,
        &serde_json::json!({
            "id": format!("evt_p510c_live_disp_{suffix}"),
            "type": "charge.dispute.created",
            "livemode": true,
            "data": { "object": {
                "id": "dp_p510c_live_reject",
                "metadata": {
                    "store_id": store_id.to_string(),
                    "order_id": ord_ok.to_string()
                }
            }}
        }),
    )
    .await;
    assert_eq!(st_live_disp_wh, StatusCode::FORBIDDEN);
    assert!(!pi_3ds_ref.is_empty());
}
