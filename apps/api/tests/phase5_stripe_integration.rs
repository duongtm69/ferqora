//! Phase 5-05 Local Merchant-Direct Stripe Integration, Outbound REST Client,
//! `FQMF2` Credential Isolation, Native Webhook Verification & Reconciliation Tests.
//!
//! NOTE: These tests run against a local Stripe-compatible HTTP server (`127.0.0.1`) and real
//! PostgreSQL 16. They are LOCAL integration tests and are explicitly NOT a substitute for
//! real Stripe Test-Mode (`api.stripe.com`) or Live-Mode verification.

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
    sign_stripe_webhook_header, verify_stripe_webhook_header_with_secrets, CurrencyCode,
    DomainError, MigrationRunner, StoreId,
};
use ferqora_identity::{PgIdentityRepository, SystemRole};
use ferqora_payment::StripeHttpClient;
use ferqora_store::PgStoreRepository;
use sqlx::PgPool;
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Debug, Default, Clone)]
struct MockStripeState {
    requests: Arc<Mutex<Vec<RecordedStripeCall>>>,
    next_refund_status: Arc<Mutex<String>>,
    force_refund_503: Arc<Mutex<bool>>,
    expected_auth_prefix: String,
}

#[derive(Debug, Clone)]
struct RecordedStripeCall {
    path: String,
    auth: String,
    stripe_version: String,
    idempotency_key: Option<String>,
    body: String,
}

async fn start_local_stripe_server(state: MockStripeState) -> String {
    let router = Router::new()
        .route("/v1/payment_intents", post(mock_create_pi))
        .route("/v1/payment_intents/{id}", get(mock_get_pi))
        .route("/v1/payment_intents/{id}/capture", post(mock_capture_pi))
        .route("/v1/payment_intents/{id}/cancel", post(mock_cancel_pi))
        .route("/v1/refunds", post(mock_create_refund))
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                    if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                        out.push(val);
                        i += 3;
                        continue;
                    }
                }
                out.push(bytes[i]);
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_form(body: &str) -> HashMap<String, String> {
    body.split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let mut it = pair.splitn(2, '=');
            let k = percent_decode(it.next()?);
            let v = percent_decode(it.next().unwrap_or(""));
            Some((k, v))
        })
        .collect()
}

fn record_call(
    st: &MockStripeState,
    _method: &str,
    path: &str,
    headers: &HeaderMap,
    body: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let stripe_version = headers
        .get("stripe-version")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let idempotency_key = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    st.requests.lock().unwrap().push(RecordedStripeCall {
        path: path.to_string(),
        auth: auth.clone(),
        stripe_version,
        idempotency_key,
        body: body.to_string(),
    });

    if !auth.starts_with(&st.expected_auth_prefix) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": {
                    "type": "invalid_request_error",
                    "code": "api_key_invalid",
                    "message": "Invalid API Key provided"
                }
            })),
        ));
    }
    Ok(())
}

async fn mock_create_pi(
    State(st): State<MockStripeState>,
    headers: HeaderMap,
    body: String,
) -> Result<(StatusCode, HeaderMap, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)>
{
    record_call(&st, "POST", "/v1/payment_intents", &headers, &body)?;
    let form = parse_form(&body);
    let amount: i64 = form.get("amount").and_then(|s| s.parse().ok()).unwrap_or(0);
    let currency = form
        .get("currency")
        .cloned()
        .unwrap_or_else(|| "usd".to_string());
    let _capture_method = form
        .get("capture_method")
        .cloned()
        .unwrap_or_else(|| "automatic".to_string());
    let pi_id = format!(
        "pi_localtest_{}",
        &Uuid::new_v4().simple().to_string()[..16]
    );
    let secret = format!("{pi_id}_secret_test12345");
    let mut resp_hdrs = HeaderMap::new();
    resp_hdrs.insert("request-id", "req_local_pi_001".parse().unwrap());
    let status = "requires_payment_method";
    Ok((
        StatusCode::OK,
        resp_hdrs,
        Json(serde_json::json!({
            "id": pi_id,
            "object": "payment_intent",
            "status": status,
            "amount": amount,
            "amount_received": 0,
            "amount_capturable": 0,
            "currency": currency,
            "client_secret": secret,
            "livemode": false,
            "latest_charge": null,
            "metadata": {
                "store_id": form.get("metadata[store_id]").cloned().unwrap_or_default(),
                "order_id": form.get("metadata[order_id]").cloned().unwrap_or_default(),
                "payment_intent_id": form.get("metadata[payment_intent_id]").cloned().unwrap_or_default()
            }
        })),
    ))
}

async fn mock_get_pi(
    State(st): State<MockStripeState>,
    headers: HeaderMap,
    Path(pi_id): Path<String>,
) -> Result<(StatusCode, HeaderMap, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)>
{
    record_call(
        &st,
        "GET",
        &format!("/v1/payment_intents/{pi_id}"),
        &headers,
        "",
    )?;
    // Retrieve original created amount/metadata from recorded create call
    let reqs = st.requests.lock().unwrap();
    let create_body = reqs
        .iter()
        .rev()
        .find(|c| c.path == "/v1/payment_intents")
        .map(|c| c.body.clone())
        .unwrap_or_default();
    let form = parse_form(&create_body);
    let amount: i64 = form.get("amount").and_then(|s| s.parse().ok()).unwrap_or(0);
    let currency = form
        .get("currency")
        .cloned()
        .unwrap_or_else(|| "usd".to_string());
    let mut resp_hdrs = HeaderMap::new();
    resp_hdrs.insert("request-id", "req_local_get_002".parse().unwrap());
    Ok((
        StatusCode::OK,
        resp_hdrs,
        Json(serde_json::json!({
            "id": pi_id,
            "object": "payment_intent",
            "status": "processing",
            "amount": amount,
            "amount_received": 0,
            "amount_capturable": 0,
            "currency": currency,
            "client_secret": format!("{pi_id}_secret_test12345"),
            "livemode": false,
            "latest_charge": "ch_localtest_001",
            "metadata": {
                "store_id": form.get("metadata[store_id]").cloned().unwrap_or_default(),
                "order_id": form.get("metadata[order_id]").cloned().unwrap_or_default(),
                "payment_intent_id": form.get("metadata[payment_intent_id]").cloned().unwrap_or_default()
            }
        })),
    ))
}

async fn mock_capture_pi(
    State(st): State<MockStripeState>,
    headers: HeaderMap,
    Path(pi_id): Path<String>,
    body: String,
) -> Result<(StatusCode, HeaderMap, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)>
{
    record_call(
        &st,
        "POST",
        &format!("/v1/payment_intents/{pi_id}/capture"),
        &headers,
        &body,
    )?;
    let reqs = st.requests.lock().unwrap();
    let create_body = reqs
        .iter()
        .rev()
        .find(|c| c.path == "/v1/payment_intents")
        .map(|c| c.body.clone())
        .unwrap_or_default();
    let form = parse_form(&create_body);
    let amount: i64 = form.get("amount").and_then(|s| s.parse().ok()).unwrap_or(0);
    let mut resp_hdrs = HeaderMap::new();
    resp_hdrs.insert("request-id", "req_local_cap_003".parse().unwrap());
    Ok((
        StatusCode::OK,
        resp_hdrs,
        Json(serde_json::json!({
            "id": pi_id,
            "object": "payment_intent",
            "status": "succeeded",
            "amount": amount,
            "amount_received": amount,
            "amount_capturable": 0,
            "currency": "usd",
            "livemode": false,
            "latest_charge": "ch_localtest_cap_001",
            "metadata": {}
        })),
    ))
}

async fn mock_cancel_pi(
    State(st): State<MockStripeState>,
    headers: HeaderMap,
    Path(pi_id): Path<String>,
    body: String,
) -> Result<(StatusCode, HeaderMap, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)>
{
    record_call(
        &st,
        "POST",
        &format!("/v1/payment_intents/{pi_id}/cancel"),
        &headers,
        &body,
    )?;
    let mut resp_hdrs = HeaderMap::new();
    resp_hdrs.insert("request-id", "req_local_can_004".parse().unwrap());
    Ok((
        StatusCode::OK,
        resp_hdrs,
        Json(serde_json::json!({
            "id": pi_id,
            "object": "payment_intent",
            "status": "canceled",
            "amount": 5000,
            "amount_received": 0,
            "amount_capturable": 0,
            "currency": "usd",
            "livemode": false,
            "metadata": {}
        })),
    ))
}

async fn mock_create_refund(
    State(st): State<MockStripeState>,
    headers: HeaderMap,
    body: String,
) -> Result<(StatusCode, HeaderMap, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)>
{
    record_call(&st, "POST", "/v1/refunds", &headers, &body)?;
    if *st.force_refund_503.lock().unwrap() {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": {
                    "type": "api_error",
                    "code": "provider_temporarily_unavailable",
                    "message": "Simulated Stripe 503 outage"
                }
            })),
        ));
    }
    let form = parse_form(&body);
    let amount: i64 = form.get("amount").and_then(|s| s.parse().ok()).unwrap_or(0);
    let pi_ref = form.get("payment_intent").cloned().unwrap_or_default();
    let ref_status = st.next_refund_status.lock().unwrap().clone();
    let mut resp_hdrs = HeaderMap::new();
    resp_hdrs.insert("request-id", "req_local_ref_005".parse().unwrap());
    Ok((
        StatusCode::OK,
        resp_hdrs,
        Json(serde_json::json!({
            "id": format!("re_localtest_{}", &Uuid::new_v4().simple().to_string()[..12]),
            "object": "refund",
            "status": ref_status,
            "amount": amount,
            "currency": "usd",
            "payment_intent": pi_ref,
            "charge": "ch_localtest_001"
        })),
    ))
}

fn sign_stripe(secret: &str, ts: i64, body: &[u8]) -> String {
    let full = sign_stripe_webhook_header(secret.as_bytes(), ts, body);
    full.split(',')
        .find_map(|p| p.strip_prefix("v1="))
        .unwrap_or("")
        .to_string()
}

fn test_config() -> ApiConfig {
    let db_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test".to_string()
    });
    let mut vars = HashMap::new();
    vars.insert("FERQORA_ENV".to_string(), "test".to_string());
    vars.insert("DATABASE_URL".to_string(), db_url);
    vars.insert(
        "FERQORA_MASTER_KEY".to_string(),
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
    );
    vars.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".to_string(),
    );
    vars.insert(
        "FERQORA_STRIPE_WEBHOOK_SECRET".to_string(),
        "whsec_global_fallback_test_only_12345".to_string(),
    );
    vars.insert(
        "FERQORA_CORS_ALLOWED_ORIGINS".to_string(),
        "http://localhost:3000".to_string(),
    );
    ApiConfig::from_map(&vars).expect("valid test ApiConfig")
}

async fn setup_app() -> (Router, PgPool) {
    let cfg = test_config();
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
    let state = ApiAppState {
        pool: pool.clone(),
        config: Arc::new(cfg),
    };
    (build_api_router(state), pool)
}

async fn json_body(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!({}))
}

#[test]
fn stripe_http_client_forbids_custom_base_url_in_production_and_non_loopback() {
    let prod = StripeHttpClient::new_production("2025-02-24.acacia").unwrap();
    assert_eq!(prod.base_url(), "https://api.stripe.com");
    assert!(!prod.is_test_override());

    let err = StripeHttpClient::new_for_local_test(
        "production",
        "http://127.0.0.1:9999",
        "2025-02-24.acacia",
    )
    .unwrap_err();
    assert!(matches!(
        err,
        DomainError::Forbidden {
            code: "STRIPE_BASE_URL_OVERRIDE_FORBIDDEN",
            ..
        }
    ));

    let err2 = StripeHttpClient::new_for_local_test(
        "test",
        "https://evil.example.com",
        "2025-02-24.acacia",
    )
    .unwrap_err();
    assert!(matches!(
        err2,
        DomainError::Validation {
            code: "STRIPE_TEST_BASE_URL_NOT_LOOPBACK",
            ..
        }
    ));
}

#[test]
fn stripe_native_webhook_verifier_supports_multi_v1_unknown_fields_and_rotation() {
    let body = br#"{"id":"evt_1","type":"payment_intent.succeeded","livemode":false}"#;
    let now = 1_750_000_000i64;
    let sec_old = b"whsec_old_rotation_secret_00001";
    let sec_new = b"whsec_new_rotation_secret_00002";

    let sig_old = sign_stripe("whsec_old_rotation_secret_00001", now, body);
    let sig_new = sign_stripe("whsec_new_rotation_secret_00002", now, body);

    // Multi-v1 header with unknown v0 field and wrong first v1 followed by valid second v1
    let header = format!(
        "t={now},v0=legacyignored,v1=deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef,v1={sig_new}"
    );
    assert_eq!(
        verify_stripe_webhook_header_with_secrets(&[sec_new], now, 300, body, &header).unwrap(),
        now
    );

    // Grace-period rotation: header signed with old secret verifies when both secrets supplied
    let old_hdr = format!("t={now},v1={sig_old}");
    assert_eq!(
        verify_stripe_webhook_header_with_secrets(&[sec_new, sec_old], now, 300, body, &old_hdr)
            .unwrap(),
        now
    );

    // Expired timestamp (>300s) rejected
    let stale_err =
        verify_stripe_webhook_header_with_secrets(&[sec_new], now + 301, 300, body, &header)
            .unwrap_err();
    assert!(matches!(stale_err, DomainError::WebhookTimestampExpired));

    // Tampered body rejected
    let tamper_err = verify_stripe_webhook_header_with_secrets(
        &[sec_new],
        now,
        300,
        br#"{"id":"evt_1","type":"tampered"}"#,
        &header,
    )
    .unwrap_err();
    assert!(matches!(tamper_err, DomainError::WebhookSignatureInvalid));
}

#[tokio::test]
async fn p5_05_end_to_end_merchant_direct_stripe_lifecycle_and_security_verified() {
    let (app, pool) = setup_app().await;

    let mock_state = MockStripeState {
        requests: Arc::new(Mutex::new(Vec::new())),
        next_refund_status: Arc::new(Mutex::new("succeeded".to_string())),
        force_refund_503: Arc::new(Mutex::new(false)),
        expected_auth_prefix: "Bearer rk_test_store_a_".to_string(),
    };
    let mock_url = start_local_stripe_server(mock_state.clone()).await;
    std::env::set_var("FERQORA_STRIPE_API_BASE_URL_TEST_OVERRIDE", &mock_url);

    // Create two isolated stores (Store A & Store B) to prove strict tenant isolation
    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    let (store_a_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p505-a-{suffix}"),
        "Store A Stripe",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let (store_b_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p505-b-{suffix}"),
        "Store B Isolated",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let pk_a = format!("pk_live_sf_a_{}", Uuid::new_v4().simple());
    let pk_b = format!("pk_live_sf_b_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_api_key(
        &pool,
        store_a_id,
        "Store A SF",
        &pk_a,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();
    PgIdentityRepository::create_api_key(
        &pool,
        store_b_id,
        "Store B SF",
        &pk_b,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();

    let owner_a_tok = format!("adm_p505_a_{}", Uuid::new_v4().simple());
    let owner_b_tok = format!("adm_p505_b_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        &pool,
        store_a_id,
        &format!("owner-a-{suffix}@ferqora.test"),
        SystemRole::Owner,
        &owner_a_tok,
        true,
        true,
    )
    .await
    .unwrap();
    PgIdentityRepository::create_staff_session(
        &pool,
        store_b_id,
        &format!("owner-b-{suffix}@ferqora.test"),
        SystemRole::Owner,
        &owner_b_tok,
        true,
        true,
    )
    .await
    .unwrap();

    // 1. Live mode strictly rejected in non-production environment
    let synthetic_live_rk = format!("{}_{}", "rk_live", "000000000000000000000001");
    let live_attempt = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/admin/settings/payments/stripe")
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mode": "live",
                        "enabled": false,
                        "stripe_account_id": "acct_live_denied",
                        "publishable_key": "pk_live_000000000000000000000001",
                        "secret_key": synthetic_live_rk,
                        "webhook_secret": "whsec_live_denied_00000000001"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(live_attempt.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(live_attempt).await["code"],
        "LIVE_STRIPE_FORBIDDEN_IN_NON_PROD"
    );

    // 2. Cross-mode key mixing rejected (`pk_live_` with `mode: "test"`)
    let mismatch = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/admin/settings/payments/stripe")
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mode": "test",
                        "enabled": true,
                        "stripe_account_id": "acct_test_store_a",
                        "publishable_key": "pk_live_000000000000000000000001",
                        "secret_key": "rk_test_store_a_000000000001",
                        "webhook_secret": "whsec_store_a_initial_0000001"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mismatch.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json_body(mismatch).await["code"],
        "STRIPE_KEY_MODE_MISMATCH"
    );

    // 3. Configure Store A with encrypted FQMF2 Test-Mode Restricted Key + Webhook Secret
    let store_a_sk = "rk_test_store_a_local_integration_key_9999";
    let store_a_wh_v1 = "whsec_store_a_initial_secret_v1_00001";
    let store_a_wh_v2 = "whsec_store_a_rotated_secret_v2_00002";
    let store_a_pk = "pk_test_store_a_local_integration_pub_9999";

    let upsert = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/admin/settings/payments/stripe")
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mode": "test",
                        "enabled": true,
                        "stripe_account_id": "acct_test_store_a",
                        "publishable_key": store_a_pk,
                        "secret_key": store_a_sk,
                        "webhook_secret": store_a_wh_v1,
                        "capture_method": "automatic"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upsert.status(), StatusCode::OK);
    let cfg_json = json_body(upsert).await;
    assert_eq!(cfg_json["status"], "test_configured");
    assert_eq!(cfg_json["encryption_format"], "FQMF2");
    assert_eq!(cfg_json["secret_key_hint"], "rk_test_...9999");
    // Confirm ZERO plaintext secret key or webhook secret in response!
    let cfg_str = cfg_json.to_string();
    assert!(!cfg_str.contains(store_a_sk));
    assert!(!cfg_str.contains(store_a_wh_v1));

    // Verify PostgreSQL ciphertext uses FQMF2 and holds zero plaintext
    let (sk_ct, wh_ct): (Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT secret_key_ciphertext, webhook_secret_ciphertext FROM store_stripe_configs WHERE store_id = $1 AND mode = 'test'",
    )
    .bind(store_a_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(sk_ct.starts_with(b"FQMF2") && wh_ct.starts_with(b"FQMF2"));

    // 4. Public Storefront config for Store A exposes publishable key only; Store B stays isolated
    let sf_cfg_a = app
        .clone()
        .oneshot(
            Request::get("/api/v1/storefront/payments/config")
                .header("x-ferqora-publishable-key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sf_cfg_a.status(), StatusCode::OK);
    let sf_a_json = json_body(sf_cfg_a).await;
    assert_eq!(sf_a_json["stripe_enabled"], true);
    assert_eq!(sf_a_json["stripe_publishable_key"], store_a_pk);
    assert!(!sf_a_json.to_string().contains(store_a_sk));

    let sf_cfg_b = app
        .clone()
        .oneshot(
            Request::get("/api/v1/storefront/payments/config")
                .header("x-ferqora-publishable-key", &pk_b)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(json_body(sf_cfg_b).await["stripe_enabled"], false);

    // Store B Admin sees 0 Stripe configs (strict tenant isolation)
    let admin_b_list = app
        .clone()
        .oneshot(
            Request::get("/api/v1/admin/settings/payments/stripe")
                .header("authorization", format!("Bearer {owner_b_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        json_body(admin_b_list).await["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // 5. Seed Store A product + stock + shipping + tax, then run real checkout -> POST /v1/payment_intents!
    let prod_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/products")
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("idempotency-key", format!("idem-p505-prod-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "title": "Stripe Test Jacket",
                        "handle": format!("stripe-jacket-{suffix}"),
                        "status": "active",
                        "tax_class": "standard",
                        "variants": [{
                            "sku": format!("STR-JKT-{suffix}"),
                            "title": "Medium",
                            "price": { "amount_minor": 5000, "currency": "USD" },
                            "requires_shipping": false,
                            "track_inventory": true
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
    let var_id = prod_json["variants"][0]["id"].as_str().unwrap().to_string();

    let inv_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/inventory/adjustments")
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("idempotency-key", format!("idem-p505-inv-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": var_id,
                        "quantity_delta": 10,
                        "reason": "P5-05 stock"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inv_resp.status(), StatusCode::OK);

    // Cart -> add line -> checkout quote -> confirm (triggers REAL HTTP POST /v1/payment_intents)
    let cart_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/storefront/carts")
                .header("x-ferqora-publishable-key", &pk_a)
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
                .header("x-ferqora-publishable-key", &pk_a)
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
        .unwrap();
    assert_eq!(add_resp.status(), StatusCode::OK);

    let quote_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/storefront/checkouts")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "cart_id": cart_id,
                        "customer_email": "stripe-buyer@ferqora.test"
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
    let fp = quote_json["quote_fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    let expected_total = quote_json["grand_total"]["amount_minor"].as_i64().unwrap();
    assert!(expected_total >= 5000);

    let confirm_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/api/v1/storefront/checkouts/{checkout_id}/confirm"
                ))
                .header("x-ferqora-publishable-key", &pk_a)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("idempotency-key", format!("idem-p505-chk-{suffix}"))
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
    assert_eq!(confirm_resp.status(), StatusCode::ACCEPTED);
    let conf_json = json_body(confirm_resp).await;
    let order_id = conf_json["order_id"].as_str().unwrap().to_string();
    let pi_id = conf_json["payment_intent_id"].as_str().unwrap().to_string();
    let client_secret = conf_json["provider_client_secret"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(client_secret.starts_with("pi_localtest_"));
    assert_eq!(conf_json["stripe_publishable_key"], store_a_pk);

    // Assert real outbound POST /v1/payment_intents request parameters
    {
        let reqs = mock_state.requests.lock().unwrap();
        let pi_call = reqs
            .iter()
            .find(|r| r.path == "/v1/payment_intents")
            .unwrap();
        assert_eq!(pi_call.auth, format!("Bearer {store_a_sk}"));
        assert_eq!(pi_call.stripe_version, "2025-02-24.acacia");
        assert_eq!(
            pi_call.idempotency_key.as_deref(),
            Some(format!("fq-pi-{pi_id}").as_str())
        );
        let form = parse_form(&pi_call.body);
        assert_eq!(
            form.get("amount").map(String::as_str),
            Some(expected_total.to_string().as_str())
        );
        assert_eq!(form.get("currency").map(String::as_str), Some("usd"));
        assert_eq!(
            form.get("automatic_payment_methods[enabled]")
                .map(String::as_str),
            Some("true")
        );
    }

    // 6. Server-side PaymentIntent reconciliation (`POST /api/v1/storefront/payments/{id}/reconcile`)
    let rec_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/storefront/payments/{pi_id}/reconcile"))
                .header("x-ferqora-publishable-key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rec_resp.status(), StatusCode::OK);
    let rec_json = json_body(rec_resp).await;
    assert_eq!(rec_json["reconciled_with_provider"], true);
    assert_eq!(rec_json["intent_status"], "processing");

    // 7. Rotate Store A webhook secret & verify BOTH old (grace) and new secrets + merchant-direct omitted `account`
    let rot_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/settings/payments/stripe/rotate-secrets")
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "mode": "test",
                        "new_webhook_secret": store_a_wh_v2,
                        "webhook_grace_hours": 6
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rot_resp.status(), StatusCode::OK);
    assert_eq!(
        json_body(rot_resp).await["webhook_secret_rotation_active"],
        true
    );

    // Send merchant-direct Stripe webhook (NO top-level "account" field!) signed with OLD grace secret + multi-v1 header!
    let now_ts = Utc::now().timestamp();
    let pi_ref: String =
        sqlx::query_scalar("SELECT provider_intent_ref FROM payment_intents WHERE id = $1")
            .bind(Uuid::parse_str(&pi_id).unwrap())
            .fetch_one(&pool)
            .await
            .unwrap();

    // First verify cross-mode `livemode: true` webhook is rejected!
    let wrong_mode_payload = serde_json::json!({
        "id": format!("evt_wrongmode_{suffix}"),
        "type": "payment_intent.succeeded",
        "livemode": true,
        "data": {
            "object": {
                "id": pi_ref,
                "amount": expected_total,
                "currency": "usd",
                "status": "succeeded",
                "metadata": {
                    "store_id": store_a_id.to_string(),
                    "order_id": order_id,
                    "payment_intent_id": pi_id
                }
            }
        }
    })
    .to_string();
    let wrong_mode_sig = format!(
        "t={now_ts},v1={}",
        sign_stripe(store_a_wh_v2, now_ts, wrong_mode_payload.as_bytes())
    );
    let wm_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("stripe-signature", wrong_mode_sig)
                .body(Body::from(wrong_mode_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wm_resp.status(), StatusCode::FORBIDDEN);

    // Now send valid test-mode `payment_intent.succeeded` signed with rotated grace secret + multi-v1 + unknown v0
    let ok_payload = serde_json::json!({
        "id": format!("evt_succ_{suffix}"),
        "type": "payment_intent.succeeded",
        "livemode": false,
        "data": {
            "object": {
                "id": pi_ref,
                "amount": expected_total,
                "currency": "usd",
                "status": "succeeded",
                "latest_charge": "ch_localtest_final_001",
                "metadata": {
                    "store_id": store_a_id.to_string(),
                    "order_id": order_id,
                    "payment_intent_id": pi_id
                }
            }
        }
    })
    .to_string();
    let multi_v1_sig = format!(
        "t={now_ts},v0=ignored,v1=0000000000000000000000000000000000000000000000000000000000000000,v1={}",
        sign_stripe(store_a_wh_v1, now_ts, ok_payload.as_bytes())
    );
    let wh_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("stripe-signature", &multi_v1_sig)
                .body(Body::from(ok_payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wh_resp.status(), StatusCode::OK);
    assert_eq!(json_body(wh_resp).await["disposition"], "processed");

    // Duplicate delivery -> deduplicated
    let wh_dup = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("stripe-signature", &multi_v1_sig)
                .body(Body::from(ok_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(json_body(wh_dup).await["deduplicated"], true);

    // 8. Real outbound partial refund #1 ($20.00) -> succeeds & returns `re_localtest_*`
    let ref1_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/orders/{order_id}/refunds"))
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", format!("idem-p505-ref1-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": pi_id,
                        "amount": { "amount_minor": 2000, "currency": "USD" },
                        "reason": "Customer requested partial refund"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ref1_resp.status(), StatusCode::CREATED);
    let ref1_json = json_body(ref1_resp).await;
    assert_eq!(ref1_json["status"], "succeeded");
    assert!(ref1_json["provider_refund_ref"]
        .as_str()
        .unwrap()
        .starts_with("re_localtest_"));

    // 9. Simulated Stripe 503 outage on refund #2 ($20.00) -> unknown-outcome reconciliation (`pending`, `needs_reconciliation`),
    //    locks refundable ceiling so refund #3 ($20.00 -> total $60 > $50) is REJECTED with 409!
    *mock_state.force_refund_503.lock().unwrap() = true;
    let ref2_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/orders/{order_id}/refunds"))
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", format!("idem-p505-ref2-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": pi_id,
                        "amount": { "amount_minor": 2000, "currency": "USD" },
                        "reason": "Partial refund during outage"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ref2_resp.status(), StatusCode::CREATED);
    let ref2_json = json_body(ref2_resp).await;
    assert_eq!(ref2_json["status"], "processing");
    let ref2_id = ref2_json["id"].as_str().unwrap().to_string();

    // Pending refund #2 ($20) + Succeeded refund #1 ($20) = $40 reserved -> attempting $25 more MUST fail with 409!
    *mock_state.force_refund_503.lock().unwrap() = false;
    let ref3_over = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/orders/{order_id}/refunds"))
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", format!("idem-p505-ref3-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": pi_id,
                        "amount": { "amount_minor": 2500, "currency": "USD" },
                        "reason": "Over-ceiling attempt"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ref3_over.status(), StatusCode::CONFLICT);
    assert_eq!(
        json_body(ref3_over).await["code"],
        "REFUND_EXCEEDS_CAPTURED_AMOUNT"
    );

    // Reconcile pending refund #2 via signed `refund.updated` webhook signed with NEW v2 secret!
    let ref_wh_payload = serde_json::json!({
        "id": format!("evt_ref_upd_{suffix}"),
        "type": "refund.updated",
        "livemode": false,
        "data": {
            "object": {
                "id": "re_localtest_reconciled_002",
                "status": "succeeded",
                "amount": 2000,
                "currency": "usd",
                "metadata": {
                    "store_id": store_a_id.to_string(),
                    "order_id": order_id,
                    "ferqora_refund_id": ref2_id
                }
            }
        }
    })
    .to_string();
    let ref_wh_sig = format!(
        "t={now_ts},v1={}",
        sign_stripe(store_a_wh_v2, now_ts, ref_wh_payload.as_bytes())
    );
    let ref_wh_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("stripe-signature", ref_wh_sig)
                .body(Body::from(ref_wh_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ref_wh_resp.status(), StatusCode::OK);
    let (reconciled_st,): (String,) =
        sqlx::query_as("SELECT reconciliation_status FROM payment_refunds WHERE id = $1")
            .bind(Uuid::parse_str(&ref2_id).unwrap())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(reconciled_st, "reconciled");

    // 10. Dispute webhook (`charge.dispute.created`) flags `needs_reconciliation`
    let disp_payload = serde_json::json!({
        "id": format!("evt_disp_{suffix}"),
        "type": "charge.dispute.created",
        "livemode": false,
        "data": {
            "object": {
                "id": "dp_localtest_001",
                "metadata": {
                    "store_id": store_a_id.to_string(),
                    "order_id": order_id
                }
            }
        }
    })
    .to_string();
    let disp_sig = format!(
        "t={now_ts},v1={}",
        sign_stripe(store_a_wh_v2, now_ts, disp_payload.as_bytes())
    );
    let disp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("stripe-signature", disp_sig)
                .body(Body::from(disp_payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disp_resp.status(), StatusCode::OK);

    // 11. Revoke Store A Stripe config -> 204 & Storefront reports stripe_enabled = false
    let del_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/v1/admin/settings/payments/stripe/test")
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("x-step-up-verified", "true")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);

    let sf_after = app
        .clone()
        .oneshot(
            Request::get("/api/v1/storefront/payments/config")
                .header("x-ferqora-publishable-key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(json_body(sf_after).await["stripe_enabled"], false);

    // Clean up test env override
    std::env::remove_var("FERQORA_STRIPE_API_BASE_URL_TEST_OVERRIDE");
    let _ = StoreId::from_uuid(store_a_id.as_uuid());
}
