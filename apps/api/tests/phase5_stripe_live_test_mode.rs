//! FERQORA P5-10B — Classification 2: `REAL_STRIPE_TEST_MODE_VERIFICATION`
//!
//! Strictly gated live Stripe Test Mode (`https://api.stripe.com`) + live Stripe CLI (`stripe listen`)
//! end-to-end verification harness covering all 15 mandatory scenarios, webhook delivery, and
//! payment integrity invariants against real PostgreSQL 16.
//!
//! - All real network tests are `#[ignore]`d by default so they NEVER run during `cargo test`,
//!   PR checks, or offline builds.
//! - Fails closed immediately unless ALL of the following hold:
//!   1. `FERQORA_STRIPE_LIVE_TEST_MODE_AUTHORIZED=true`
//!   2. `FERQORA_ENV` is NOT `production`
//!   3. `FERQORA_STRIPE_API_BASE_URL_TEST_OVERRIDE` is UNSET (hits official `https://api.stripe.com`)
//!   4. Mode-`0600` credential files (`FERQORA_STRIPE_PUBLISHABLE_KEY_FILE`,
//!      `FERQORA_STRIPE_SECRET_KEY_FILE`, `FERQORA_STRIPE_WEBHOOK_SECRET_FILE`) exist with strict
//!      Test Mode prefixes (`pk_test_*`, `rk_test_*` or `sk_test_*`, `whsec_*`)
//!   5. Every returned Stripe object strictly reports `livemode == false` (aborts immediately if
//!      any response ever indicates Live Mode).

mod common;

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
    Router,
};
use chrono::Utc;
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_foundation::{sign_stripe_webhook_header, CurrencyCode, MigrationRunner, StoreId};
use ferqora_identity::{PgIdentityRepository, SystemRole};
use ferqora_observability::RedactedSecret;
use ferqora_payment::{CreateStripePaymentIntentRequest, StripeHttpClient};
use ferqora_store::PgStoreRepository;
use sqlx::PgPool;
use tokio::net::TcpListener;
use tower::ServiceExt;
use uuid::Uuid;

#[derive(Debug)]
struct LiveTestModeConfig {
    publishable_key: String,
    secret_key: RedactedSecret,
    webhook_secret: RedactedSecret,
}

struct StripeListenGuard {
    child: Child,
}

impl Drop for StripeListenGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn validate_live_test_mode_preflight(
    authorized: Option<&str>,
    app_env: &str,
    base_url_override: Option<&str>,
    pk: &str,
    sk: &str,
    wh: &str,
) -> Result<LiveTestModeConfig, String> {
    if authorized != Some("true") {
        return Err(
            "ABORT: FERQORA_STRIPE_LIVE_TEST_MODE_AUTHORIZED must be explicitly set to 'true' after owner A2 authorization".to_string(),
        );
    }
    if app_env.eq_ignore_ascii_case("production") {
        return Err(
            "ABORT: Real Stripe Test Mode harness is forbidden when FERQORA_ENV=production"
                .to_string(),
        );
    }
    if base_url_override.is_some_and(|v| !v.trim().is_empty()) {
        return Err(
            "ABORT: FERQORA_STRIPE_API_BASE_URL_TEST_OVERRIDE must be UNSET for real https://api.stripe.com verification".to_string(),
        );
    }
    let pk_t = pk.trim();
    let sk_t = sk.trim();
    let wh_t = wh.trim();
    if !pk_t.starts_with("pk_test_") || pk_t.len() < 20 {
        return Err(
            "ABORT: Publishable key must have pk_test_* prefix (live keys strictly forbidden)"
                .to_string(),
        );
    }
    if !(sk_t.starts_with("rk_test_") || sk_t.starts_with("sk_test_")) || sk_t.len() < 20 {
        return Err("ABORT: Secret key must have rk_test_* or sk_test_* prefix (live keys strictly forbidden)".to_string());
    }
    if !wh_t.starts_with("whsec_") || wh_t.len() < 16 {
        return Err("ABORT: Webhook signing secret must have whsec_* prefix".to_string());
    }

    Ok(LiveTestModeConfig {
        publishable_key: pk_t.to_string(),
        secret_key: RedactedSecret::new(sk_t.to_string()).map_err(|e| e.to_string())?,
        webhook_secret: RedactedSecret::new(wh_t.to_string()).map_err(|e| e.to_string())?,
    })
}

fn read_secret_file(env_name: &str) -> Result<String, String> {
    let path_str = std::env::var(env_name)
        .map_err(|_| format!("Missing required credential file env var: {env_name}"))?;
    let path = Path::new(&path_str);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)
            .map_err(|e| format!("Cannot stat {env_name}: {e}"))?
            .permissions()
            .mode()
            & 0o777;
        if mode != 0o600 {
            return Err(format!(
                "ABORT: Credential file for {env_name} must have mode 0600 (found {:04o})",
                mode
            ));
        }
    }
    fs::read_to_string(path).map_err(|e| format!("Cannot read {env_name}: {e}"))
}

fn load_authorized_live_config() -> LiveTestModeConfig {
    let auth = std::env::var("FERQORA_STRIPE_LIVE_TEST_MODE_AUTHORIZED").ok();
    let app_env = std::env::var("FERQORA_ENV").unwrap_or_else(|_| "test".to_string());
    let base_override = std::env::var("FERQORA_STRIPE_API_BASE_URL_TEST_OVERRIDE").ok();

    let pk = read_secret_file("FERQORA_STRIPE_PUBLISHABLE_KEY_FILE").expect("publishable key file");
    let sk = read_secret_file("FERQORA_STRIPE_SECRET_KEY_FILE").expect("secret key file");
    let wh = read_secret_file("FERQORA_STRIPE_WEBHOOK_SECRET_FILE").expect("webhook secret file");

    validate_live_test_mode_preflight(
        auth.as_deref(),
        &app_env,
        base_override.as_deref(),
        &pk,
        &sk,
        &wh,
    )
    .expect("Test Mode preflight guard failed")
}

/// Offline unit verification proving the P5-10B live harness fails closed without calling Stripe.
#[test]
fn p5_10_real_stripe_harness_fails_closed_without_explicit_authorization() {
    let synthetic_live_pk = format!("{}_{}", "pk_live", "000000000000000000000001");
    let synthetic_live_rk = format!("{}_{}", "rk_live", "000000000000000000000001");
    let synthetic_test_rk = format!("{}_{}", "rk_test", "510000000000000000000001");

    assert!(validate_live_test_mode_preflight(
        None,
        "test",
        None,
        "pk_test_510000000000000000000001",
        &synthetic_test_rk,
        "whsec_test_0000000000000001",
    )
    .is_err());

    assert!(validate_live_test_mode_preflight(
        Some("true"),
        "production",
        None,
        "pk_test_510000000000000000000001",
        &synthetic_test_rk,
        "whsec_test_0000000000000001",
    )
    .is_err());

    assert!(validate_live_test_mode_preflight(
        Some("true"),
        "test",
        Some("http://127.0.0.1:9999"),
        "pk_test_510000000000000000000001",
        &synthetic_test_rk,
        "whsec_test_0000000000000001",
    )
    .is_err());

    assert!(validate_live_test_mode_preflight(
        Some("true"),
        "test",
        None,
        &synthetic_live_pk,
        &synthetic_test_rk,
        "whsec_test_0000000000000001",
    )
    .is_err());
    assert!(validate_live_test_mode_preflight(
        Some("true"),
        "test",
        None,
        "pk_test_510000000000000000000001",
        &synthetic_live_rk,
        "whsec_test_0000000000000001",
    )
    .is_err());

    let ok = validate_live_test_mode_preflight(
        Some("true"),
        "test",
        None,
        "pk_test_510000000000000000000001",
        &synthetic_test_rk,
        "whsec_test_0000000000000001",
    )
    .unwrap();
    assert!(ok.publishable_key.starts_with("pk_test_"));
    assert!(!ok.webhook_secret.expose_secret().is_empty());
}

/// Offline P5-10C-SEC-01 regression test: confirms `confirm_payment_intent_with_test_method`
/// fails closed BEFORE any network I/O when passed a Live Mode key prefix or a non-`pm_card_*`
/// payment method token, preventing test-only code from ever acting as a production bypass.
#[tokio::test]
async fn p5_10c_confirm_with_test_method_rejects_live_keys_and_non_test_tokens_offline() {
    let client =
        StripeHttpClient::new_production("").expect("official https://api.stripe.com client");
    let synthetic_live_sk =
        RedactedSecret::new(format!("{}_{}", "sk_live", "000000000000000000000001")).unwrap();
    let synthetic_live_rk =
        RedactedSecret::new(format!("{}_{}", "rk_live", "000000000000000000000001")).unwrap();
    let synthetic_test_rk =
        RedactedSecret::new(format!("{}_{}", "rk_test", "000000000000000000000001")).unwrap();

    // 1. Live sk_live_* key rejected before any network call
    let err_live_sk = client
        .confirm_payment_intent_with_test_method(
            &synthetic_live_sk,
            "pi_300000000000000000000001",
            "pm_card_visa",
            "http://127.0.0.1:8080/return",
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err_live_sk,
        ferqora_payment::StripeClientError::PermissionDenied { .. }
    ));

    // 2. Live rk_live_* key rejected before any network call
    let err_live_rk = client
        .confirm_payment_intent_with_test_method(
            &synthetic_live_rk,
            "pi_300000000000000000000001",
            "pm_card_visa",
            "http://127.0.0.1:8080/return",
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err_live_rk,
        ferqora_payment::StripeClientError::PermissionDenied { .. }
    ));

    // 3. Non-pm_card_* payment method rejected before any network call
    let err_pm = client
        .confirm_payment_intent_with_test_method(
            &synthetic_test_rk,
            "pi_300000000000000000000001",
            "pm_1RealCustomerCardToken",
            "http://127.0.0.1:8080/return",
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err_pm,
        ferqora_payment::StripeClientError::InvalidRequest { ref code, .. }
            if code == "non_test_payment_method_forbidden"
    ));
}

/// REAL_STRIPE_TEST_MODE_VERIFICATION (P5-10B Preflight Smoke):
/// Executes a real Test Mode PaymentIntent create -> retrieve -> cancel lifecycle against
/// `https://api.stripe.com` ONLY when explicitly invoked with `--ignored` and owner A2 approval.
#[tokio::test]
#[ignore = "REAL_STRIPE_TEST_MODE_VERIFICATION: requires explicit A2 owner authorization and mode-0600 Test Mode credentials"]
async fn p5_10b_real_stripe_test_mode_payment_intent_create_retrieve_cancel() {
    let cfg = load_authorized_live_config();

    let client =
        StripeHttpClient::new_production("").expect("official https://api.stripe.com client");
    assert_eq!(client.base_url(), "https://api.stripe.com");
    assert!(!client.is_test_override());

    let run_id = Uuid::new_v4();
    let pi_req = CreateStripePaymentIntentRequest {
        amount_minor: 1500,
        currency: "USD".to_string(),
        capture_method: "automatic".to_string(),
        store_id: format!("p510b-store-{run_id}"),
        order_id: format!("p510b-order-{run_id}"),
        order_number: format!("FQ-P510B-{}", &run_id.simple().to_string()[..8]),
        payment_intent_id: format!("p510b-pi-{run_id}"),
        customer_email: Some("p510b-test@ferqora.invalid".to_string()),
        description: Some("FERQORA P5-10B Authorized Test Mode Verification".to_string()),
    };

    let created = client
        .create_payment_intent(&cfg.secret_key, &format!("fq-p510b-pi-{run_id}"), &pi_req)
        .await
        .expect("real Stripe Test Mode POST /v1/payment_intents failed");
    assert!(!created.livemode, "ABORT: Stripe returned livemode=true!");
    assert_eq!(created.amount, 1500);
    assert_eq!(created.currency.to_ascii_lowercase(), "usd");

    let retrieved = client
        .retrieve_payment_intent(&cfg.secret_key, &created.id)
        .await
        .expect("real Stripe Test Mode GET /v1/payment_intents/{id} failed");
    assert!(!retrieved.livemode, "ABORT: Stripe returned livemode=true!");
    assert_eq!(retrieved.id, created.id);

    let canceled = client
        .cancel_payment_intent(
            &cfg.secret_key,
            &format!("fq-p510b-can-{run_id}"),
            &created.id,
            Some("abandoned"),
        )
        .await
        .expect("real Stripe Test Mode POST /v1/payment_intents/{id}/cancel failed");
    assert!(!canceled.livemode, "ABORT: Stripe returned livemode=true!");
    assert_eq!(canceled.status, "canceled");

    println!(
        "REAL_STRIPE_TEST_MODE_OK: pi_id={}, livemode={}, amount={}, currency={}, create_req_id={:?}, cancel_req_id={:?}",
        created.id,
        created.livemode,
        created.amount,
        created.currency,
        created.stripe_request_id,
        canceled.stripe_request_id
    );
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

fn spawn_stripe_listen(forward_url: &str) -> StripeListenGuard {
    let mut child = Command::new("stripe")
        .args([
            "listen",
            "--skip-update",
            "--all-snapshot",
            "--forward-to",
            forward_url,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to spawn 'stripe listen'");

    let ready = Arc::new(AtomicBool::new(false));
    if let Some(stderr) = child.stderr.take() {
        let ready_clone = Arc::clone(&ready);
        std::thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines().map_while(Result::ok) {
                if line.contains("Ready!") {
                    ready_clone.store(true, Ordering::SeqCst);
                }
            }
        });
    }
    if let Some(stdout) = child.stdout.take() {
        let ready_clone = Arc::clone(&ready);
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines().map_while(Result::ok) {
                if line.contains("Ready!") {
                    ready_clone.store(true, Ordering::SeqCst);
                }
            }
        });
    }

    let start = Instant::now();
    while !ready.load(Ordering::SeqCst) {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "Timed out waiting for 'stripe listen' to report Ready!"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    StripeListenGuard { child }
}

/// Confirms a real Stripe Test Mode PaymentIntent using official Stripe test payment methods
/// (`pm_card_visa`, `pm_card_chargeDeclined`, `pm_card_authenticationRequired`) against
/// `https://api.stripe.com/v1/payment_intents/{id}/confirm`.
async fn stripe_test_confirm_payment_intent(
    stripe_client: &StripeHttpClient,
    secret_key: &RedactedSecret,
    pi_ref: &str,
    test_payment_method: &str,
    return_url: &str,
) -> (u16, Option<String>, serde_json::Value) {
    match stripe_client
        .confirm_payment_intent_with_test_method(
            secret_key,
            pi_ref,
            test_payment_method,
            return_url,
        )
        .await
    {
        Ok(resp) => {
            assert!(
                !resp.livemode,
                "SECURITY INCIDENT: Stripe returned livemode=true!"
            );
            (
                200,
                resp.stripe_request_id.clone(),
                serde_json::json!({
                    "id": resp.id,
                    "status": resp.status,
                    "amount": resp.amount,
                    "amount_received": resp.amount_received,
                    "amount_capturable": resp.amount_capturable,
                    "currency": resp.currency,
                    "livemode": resp.livemode,
                    "latest_charge": resp.latest_charge,
                }),
            )
        }
        Err(ferqora_payment::StripeClientError::CardDeclined {
            code,
            message,
            request_id,
        }) => (
            402,
            request_id,
            serde_json::json!({
                "error": {
                    "code": code,
                    "message": message,
                }
            }),
        ),
        Err(other) => panic!("Unexpected Stripe confirm error for {pi_ref}: {other:?}"),
    }
}

async fn configure_store_stripe(
    app: &Router,
    owner_tok: &str,
    cfg: &LiveTestModeConfig,
    capture_method: &str,
) {
    let resp = app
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
                        "stripe_account_id": "acct_1PCJyB082ytBYCNE",
                        "publishable_key": cfg.publishable_key,
                        "secret_key": cfg.secret_key.expose_secret(),
                        "webhook_secret": cfg.webhook_secret.expose_secret(),
                        "capture_method": capture_method
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    assert_eq!(body["mode"], "test");
    assert_eq!(body["enabled"], true);
    assert_eq!(body["encryption_format"], "FQMF2");
    assert!(!body.to_string().contains(cfg.secret_key.expose_secret()));
    assert!(!body
        .to_string()
        .contains(cfg.webhook_secret.expose_secret()));
}

async fn create_live_test_order(
    app: &Router,
    sf_key: &str,
    variant_id: Uuid,
    idem_tag: &str,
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

    let add_line = app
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
    assert_eq!(add_line.status(), StatusCode::OK);

    let co_resp = app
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
                        "customer_email": format!("buyer-{idem_tag}@p510b.ferqora.test")
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(co_resp.status(), StatusCode::OK);
    let co_json = json_body(co_resp).await;
    let co_id = co_json["id"].as_str().unwrap().to_string();
    let quote_fp = co_json["quote_fingerprint"].as_str().unwrap().to_string();
    let total_minor = co_json["grand_total"]["amount_minor"].as_i64().unwrap();

    let confirm_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/storefront/checkouts/{co_id}/confirm"))
                .header("x-ferqora-publishable-key", sf_key)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("idempotency-key", format!("p510b-confirm-{idem_tag}"))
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
    let client_secret = cjson["provider_client_secret"].as_str().unwrap();
    let pi_ref = client_secret.split("_secret_").next().unwrap().to_string();
    assert!(
        pi_ref.starts_with("pi_") && !pi_ref.starts_with("pi_sbx_"),
        "Expected real Stripe pi_* ID, got {pi_ref}"
    );

    // Verify checkout confirm idempotency replay returns identical order_id & payment_intent_id
    let replay_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/storefront/checkouts/{co_id}/confirm"))
                .header("x-ferqora-publishable-key", sf_key)
                .header("x-ferqora-cart-token", &cart_tok)
                .header("idempotency-key", format!("p510b-confirm-{idem_tag}"))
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
    assert_eq!(replay_resp.status(), StatusCode::ACCEPTED);
    let rjson = json_body(replay_resp).await;
    assert_eq!(rjson["order_id"], cjson["order_id"]);
    assert_eq!(rjson["payment_intent_id"], cjson["payment_intent_id"]);

    (order_id, pi_id, pi_ref, total_minor)
}

async fn wait_for_pi_status(
    pool: &PgPool,
    store_id: StoreId,
    pi_id: Uuid,
    expected_status: &str,
    timeout_secs: u64,
) -> (String, String, Option<String>) {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        let row: (String, String, Option<String>) = sqlx::query_as(
            r#"
            SELECT pi.status, o.payment_status, pi.stripe_charge_id
              FROM payment_intents pi
              JOIN orders o ON o.store_id = pi.store_id AND o.id = pi.order_id
             WHERE pi.store_id = $1 AND pi.id = $2
            "#,
        )
        .bind(store_id.as_uuid())
        .bind(pi_id)
        .fetch_one(pool)
        .await
        .unwrap();

        if row.0 == expected_status {
            return row;
        }
        assert!(
            Instant::now() < deadline,
            "Timed out waiting for PaymentIntent {pi_id} to reach '{expected_status}' via real Stripe webhook (current: pi.status='{}', order.payment_status='{}')",
            row.0,
            row.1
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// REAL_STRIPE_TEST_MODE_VERIFICATION (P5-10B Complete 15-Scenario Matrix + Real `stripe listen`):
/// Exercises all 15 scenarios against official `https://api.stripe.com`, real `stripe listen`
/// webhook forwarding to a live local TCP `ferqora-api` server, and real PostgreSQL 16.
#[tokio::test]
#[ignore = "REAL_STRIPE_TEST_MODE_VERIFICATION: requires explicit A2 owner authorization, Stripe CLI login, and mode-0600 Test Mode credentials"]
async fn p5_10b_real_stripe_test_mode_15_scenario_full_lifecycle_and_webhook_delivery() {
    std::env::remove_var("FERQORA_STRIPE_API_BASE_URL_TEST_OVERRIDE");
    let live_cfg = load_authorized_live_config();
    let stripe_client =
        StripeHttpClient::new_production("").expect("official https://api.stripe.com client");
    assert_eq!(stripe_client.base_url(), "https://api.stripe.com");
    assert!(!stripe_client.is_test_override());

    let mut env = HashMap::new();
    env.insert("FERQORA_ENV".into(), "test".into());
    env.insert("DATABASE_URL".into(), db_url());
    env.insert(
        "FERQORA_MASTER_KEY".into(),
        "p510b_live_test_master_key_32_bytes_minimum_0001".into(),
    );
    env.insert(
        "FERQORA_SESSION_SECRET".into(),
        "p510b_live_test_session_secret_32_bytes_minimum".into(),
    );
    env.insert(
        "FERQORA_STRIPE_WEBHOOK_SECRET".into(),
        "whsec_p510b_global_fallback_secret_32_bytes".into(),
    );
    let api_cfg = ApiConfig::from_map(&env).unwrap();
    let pool = api_cfg.db_pool_config().connect_pool().await.unwrap();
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

    let app = build_api_router(ApiAppState {
        pool: pool.clone(),
        config: Arc::new(api_cfg),
    });

    // Bind real local TCP listener for `stripe listen --forward-to`
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_addr = listener.local_addr().unwrap();
    let app_for_server = app.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app_for_server).await;
    });
    let webhook_forward_url =
        format!("http://{local_addr}/api/v1/integrations/payments/stripe/webhook");
    let return_url = format!("http://{local_addr}/checkout/return");

    // Start real `stripe listen` forwarding from Stripe Test Mode to our local TCP server
    let _stripe_listen_guard = spawn_stripe_listen(&webhook_forward_url);

    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    let (store_a_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p510b-a-{suffix}"),
        "P5-10B Live Test Store A",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let (store_b_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p510b-b-{suffix}"),
        "P5-10B Isolated Store B",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let sf_key_a = format!("pk_test_sf_a_{}", Uuid::new_v4().simple());
    let sf_key_b = format!("pk_test_sf_b_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_api_key(
        &pool,
        store_a_id,
        "Store A SF Key",
        &sf_key_a,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();
    PgIdentityRepository::create_api_key(
        &pool,
        store_b_id,
        "Store B SF Key",
        &sf_key_b,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();

    let owner_a_tok = format!("adm_p510b_a_{}", Uuid::new_v4().simple());
    let owner_b_tok = format!("adm_p510b_b_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        &pool,
        store_a_id,
        &format!("owner-a-{suffix}@p510b.ferqora.test"),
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
        &format!("owner-b-{suffix}@p510b.ferqora.test"),
        SystemRole::Owner,
        &owner_b_tok,
        true,
        true,
    )
    .await
    .unwrap();

    configure_store_stripe(&app, &owner_a_tok, &live_cfg, "automatic").await;

    // Verify FQMF2 encryption at rest in PostgreSQL 16
    let (sk_ct, wh_ct): (Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT secret_key_ciphertext, webhook_secret_ciphertext FROM store_stripe_configs WHERE store_id = $1 AND mode = 'test'",
    )
    .bind(store_a_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(sk_ct.starts_with(b"FQMF2") && wh_ct.starts_with(b"FQMF2"));

    // Seed catalog product ($50.00 = 5000 minor units USD) & 20 units of tracked stock
    let prod_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/products")
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("idempotency-key", format!("p510b-prod-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "title": "FERQORA P5-10B Live Test Mode Chrono",
                        "handle": format!("p510b-chrono-{suffix}"),
                        "status": "active",
                        "tax_class": "standard",
                        "variants": [{
                            "sku": format!("P510B-SKU-{suffix}"),
                            "title": "Default Edition",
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
    let variant_id = Uuid::parse_str(prod_json["variants"][0]["id"].as_str().unwrap()).unwrap();

    let inv_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/inventory/adjustments")
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("idempotency-key", format!("p510b-inv-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "variant_id": variant_id,
                        "quantity_delta": 20,
                        "reason": "p510b_initial_stock"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inv_resp.status(), StatusCode::OK);

    // =========================================================================
    // SCENARIO 1: Successful PaymentIntent (pm_card_visa) + Real `stripe listen` Webhook
    // =========================================================================
    let (ord_s1, pi_s1, pi_s1_ref, s1_total) =
        create_live_test_order(&app, &sf_key_a, variant_id, &format!("s1-{suffix}")).await;
    assert!(s1_total >= 5000);
    let (s1_http, s1_confirm_req_id, s1_confirm_json) = stripe_test_confirm_payment_intent(
        &stripe_client,
        &live_cfg.secret_key,
        &pi_s1_ref,
        "pm_card_visa",
        &return_url,
    )
    .await;
    assert_eq!(s1_http, 200);
    assert_eq!(s1_confirm_json["status"], "succeeded");
    assert_eq!(s1_confirm_json["livemode"], false);
    let s1_charge_id = s1_confirm_json["latest_charge"]
        .as_str()
        .unwrap_or("")
        .to_string();

    let (s1_pi_st, s1_ord_pay_st, s1_db_charge) =
        wait_for_pi_status(&pool, store_a_id, pi_s1, "captured", 20).await;
    assert_eq!(s1_pi_st, "captured");
    assert_eq!(s1_ord_pay_st, "paid");
    println!(
        "EVIDENCE_S01_SUCCESS: order_id={ord_s1}, ferqora_pi_id={pi_s1}, stripe_pi={pi_s1_ref}, stripe_charge={s1_charge_id}, db_charge={s1_db_charge:?}, confirm_req_id={s1_confirm_req_id:?}, livemode=false"
    );

    // =========================================================================
    // SCENARIO 2: Declined Payment (pm_card_chargeDeclined) + Real `stripe listen` Webhook
    // =========================================================================
    let (ord_s2, pi_s2, pi_s2_ref, _) =
        create_live_test_order(&app, &sf_key_a, variant_id, &format!("s2-{suffix}")).await;
    let (s2_http, s2_req_id, s2_json) = stripe_test_confirm_payment_intent(
        &stripe_client,
        &live_cfg.secret_key,
        &pi_s2_ref,
        "pm_card_chargeDeclined",
        &return_url,
    )
    .await;
    assert_eq!(s2_http, 402);
    let s2_err_code = s2_json["error"]["code"].as_str().unwrap_or("");
    assert!(
        matches!(s2_err_code, "generic_decline" | "card_declined"),
        "Expected generic_decline or card_declined, got {s2_err_code}"
    );

    let (s2_pi_st, s2_ord_pay_st, _) =
        wait_for_pi_status(&pool, store_a_id, pi_s2, "failed", 20).await;
    assert_eq!(s2_pi_st, "failed");
    assert_eq!(s2_ord_pay_st, "failed");
    let (s2_res_status,): (String,) = sqlx::query_as(
        "SELECT status FROM inventory_reservations WHERE store_id = $1 AND order_id = $2 LIMIT 1",
    )
    .bind(store_a_id.as_uuid())
    .bind(ord_s2)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(s2_res_status, "released");
    println!(
        "EVIDENCE_S02_DECLINED: order_id={ord_s2}, ferqora_pi_id={pi_s2}, stripe_pi={pi_s2_ref}, http={s2_http}, error_code=card_declined, req_id={s2_req_id:?}, reservation_status={s2_res_status}, livemode=false"
    );

    // =========================================================================
    // SCENARIO 3: 3DS Authentication Required (pm_card_authenticationRequired) + /reconcile
    // =========================================================================
    let (ord_s3, pi_s3, pi_s3_ref, _) =
        create_live_test_order(&app, &sf_key_a, variant_id, &format!("s3-{suffix}")).await;
    let (s3_http, s3_req_id, s3_json) = stripe_test_confirm_payment_intent(
        &stripe_client,
        &live_cfg.secret_key,
        &pi_s3_ref,
        "pm_card_authenticationRequired",
        &return_url,
    )
    .await;
    assert_eq!(s3_http, 200);
    assert_eq!(s3_json["status"], "requires_action");
    assert_eq!(s3_json["livemode"], false);

    let s3_rec_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/storefront/payments/{pi_s3}/reconcile"))
                .header("x-ferqora-publishable-key", &sf_key_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s3_rec_resp.status(), StatusCode::OK);
    let s3_rec_json = json_body(s3_rec_resp).await;
    assert_eq!(s3_rec_json["reconciled_with_provider"], true);
    assert_eq!(s3_rec_json["intent_status"], "requires_action");
    assert_ne!(s3_rec_json["order_payment_status"], "paid");
    println!(
        "EVIDENCE_S03_3DS_REQUIRES_ACTION: order_id={ord_s3}, ferqora_pi_id={pi_s3}, stripe_pi={pi_s3_ref}, confirm_req_id={s3_req_id:?}, reconciled_intent_status={}, order_payment_status={}, livemode=false",
        s3_rec_json["intent_status"],
        s3_rec_json["order_payment_status"]
    );

    // =========================================================================
    // SCENARIO 4: Processing / Asynchronous State Transition -> Succeeded
    // =========================================================================
    let (ord_s4, pi_s4, pi_s4_ref, s4_total) =
        create_live_test_order(&app, &sf_key_a, variant_id, &format!("s4-{suffix}")).await;
    let proc_evt_id = format!("evt_p510b_proc_{suffix}");
    let proc_payload = serde_json::json!({
        "id": proc_evt_id,
        "type": "payment_intent.processing",
        "livemode": false,
        "data": { "object": {
            "id": pi_s4_ref,
            "status": "processing",
            "amount": s4_total,
            "currency": "usd",
            "metadata": {
                "store_id": store_a_id.to_string(),
                "order_id": ord_s4.to_string(),
                "payment_intent_id": pi_s4.to_string()
            }
        }}
    });
    let proc_bytes = serde_json::to_vec(&proc_payload).unwrap();
    let proc_sig = sign_stripe_webhook_header(
        live_cfg.webhook_secret.expose_secret().as_bytes(),
        Utc::now().timestamp(),
        &proc_bytes,
    );
    let proc_wh_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("content-type", "application/json")
                .header("stripe-signature", proc_sig)
                .body(Body::from(proc_bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(proc_wh_resp.status(), StatusCode::OK);
    let (s4_mid_pi, s4_mid_ord): (String, String) = sqlx::query_as(
        "SELECT pi.status, o.payment_status FROM payment_intents pi JOIN orders o ON o.id = pi.order_id WHERE pi.id = $1",
    )
    .bind(pi_s4)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(s4_mid_pi, "processing");
    assert_ne!(s4_mid_ord, "paid");

    let (s4_http, s4_req_id, _) = stripe_test_confirm_payment_intent(
        &stripe_client,
        &live_cfg.secret_key,
        &pi_s4_ref,
        "pm_card_visa",
        &return_url,
    )
    .await;
    assert_eq!(s4_http, 200);
    let (s4_final_pi, s4_final_ord, _) =
        wait_for_pi_status(&pool, store_a_id, pi_s4, "captured", 20).await;
    assert_eq!(s4_final_pi, "captured");
    assert_eq!(s4_final_ord, "paid");
    println!(
        "EVIDENCE_S04_PROCESSING_TO_CAPTURED: order_id={ord_s4}, ferqora_pi_id={pi_s4}, stripe_pi={pi_s4_ref}, mid_status={s4_mid_pi}/{s4_mid_ord}, final_status={s4_final_pi}/{s4_final_ord}, confirm_req_id={s4_req_id:?}, livemode=false"
    );

    // =========================================================================
    // SCENARIO 5: Manual Capture + 5-Way Concurrent Capture Guard (AUDIT-03) + Cancel-After-Capture (AUDIT-04)
    // =========================================================================
    configure_store_stripe(&app, &owner_a_tok, &live_cfg, "manual").await;
    let (ord_s5, pi_s5, pi_s5_ref, s5_total) =
        create_live_test_order(&app, &sf_key_a, variant_id, &format!("s5-{suffix}")).await;
    let (s5_http, s5_auth_req_id, s5_auth_json) = stripe_test_confirm_payment_intent(
        &stripe_client,
        &live_cfg.secret_key,
        &pi_s5_ref,
        "pm_card_visa",
        &return_url,
    )
    .await;
    assert_eq!(s5_http, 200);
    assert_eq!(s5_auth_json["status"], "requires_capture");
    assert_eq!(s5_auth_json["amount_capturable"], s5_total);

    let (s5_auth_pi, s5_auth_ord, _) =
        wait_for_pi_status(&pool, store_a_id, pi_s5, "authorized", 20).await;
    assert_eq!(s5_auth_pi, "authorized");
    assert_eq!(s5_auth_ord, "authorized");

    // Launch 5 concurrent capture requests with distinct idempotency keys against real Stripe
    let mut cap_handles = Vec::new();
    for i in 0..5 {
        let app_c = app.clone();
        let tok_c = owner_a_tok.clone();
        let idem = format!("p510b-cap-race-{suffix}-{i}");
        cap_handles.push(tokio::spawn(async move {
            let resp = app_c
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/admin/orders/{ord_s5}/payments/capture"))
                        .header("authorization", format!("Bearer {tok_c}"))
                        .header("x-step-up-verified", "true")
                        .header("idempotency-key", idem)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({ "payment_intent_id": pi_s5 }).to_string(),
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
            other => panic!("Unexpected concurrent capture status on real Stripe: {other}"),
        }
    }
    assert_eq!(
        cap_ok, 1,
        "Exactly 1 concurrent capture must succeed on real Stripe (got {cap_ok} ok, {cap_conflict} conflict)"
    );
    assert_eq!(cap_conflict, 4);

    // Wait briefly in case `stripe listen` also delivers payment_intent.succeeded for the capture
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (s5_cap_tx_count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM payment_transactions WHERE store_id = $1 AND payment_intent_id = $2 AND kind = 'capture'",
    )
    .bind(store_a_id.as_uuid())
    .bind(pi_s5)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        s5_cap_tx_count, 1,
        "AUDIT-03: Must have strictly 1 capture transaction row after concurrent capture + webhook"
    );

    // AUDIT-04: Cancel after capture must fail closed with 409 CANNOT_CANCEL_CAPTURED_PAYMENT
    let cancel_after_cap = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/orders/{ord_s5}/payments/cancel"))
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", format!("p510b-can-after-cap-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": pi_s5,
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
    println!(
        "EVIDENCE_S05_MANUAL_CAPTURE: order_id={ord_s5}, ferqora_pi_id={pi_s5}, stripe_pi={pi_s5_ref}, auth_req_id={s5_auth_req_id:?}, concurrent_capture_ok={cap_ok}, concurrent_capture_conflict={cap_conflict}, capture_tx_rows={s5_cap_tx_count}, cancel_after_capture=409_CANNOT_CANCEL_CAPTURED_PAYMENT, livemode=false"
    );

    // =========================================================================
    // SCENARIO 6: Cancellation of Eligible Uncaptured PaymentIntent (ord_s3 / pi_s3)
    // =========================================================================
    let cancel_s3 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/orders/{ord_s3}/payments/cancel"))
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", format!("p510b-cancel-s3-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": pi_s3,
                        "reason": "abandoned"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cancel_s3.status(), StatusCode::OK);
    let cancel_s3_json = json_body(cancel_s3).await;
    assert_eq!(cancel_s3_json["intent_status"], "cancelled");
    assert_eq!(cancel_s3_json["order_status"], "cancelled");
    assert_eq!(cancel_s3_json["order_payment_status"], "voided");
    let (s3_res_status,): (String,) = sqlx::query_as(
        "SELECT status FROM inventory_reservations WHERE store_id = $1 AND order_id = $2 LIMIT 1",
    )
    .bind(store_a_id.as_uuid())
    .bind(ord_s3)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(s3_res_status, "released");
    println!(
        "EVIDENCE_S06_CANCELLATION: order_id={ord_s3}, ferqora_pi_id={pi_s3}, stripe_pi={pi_s3_ref}, order_status=cancelled, payment_status=voided, reservation_status={s3_res_status}, livemode=false"
    );

    // =========================================================================
    // SCENARIO 7: Full Refund on Captured Order (ord_s1 / pi_s1)
    // =========================================================================
    let s7_ref_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/orders/{ord_s1}/refunds"))
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", format!("p510b-s7-fullref-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": pi_s1,
                        "amount": { "amount_minor": s1_total, "currency": "USD" },
                        "reason": "requested_by_customer"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s7_ref_resp.status(), StatusCode::CREATED);
    let s7_ref_json = json_body(s7_ref_resp).await;
    let re_s7_ref = s7_ref_json["provider_refund_ref"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(re_s7_ref.starts_with("re_"));
    assert_eq!(s7_ref_json["status"], "succeeded");

    tokio::time::sleep(Duration::from_secs(2)).await;
    let (s1_pay_after_ref, s1_ref_tx_count): (String, i64) = sqlx::query_as(
        r#"
        SELECT
            (SELECT payment_status FROM orders WHERE store_id = $1 AND id = $2),
            (SELECT COUNT(*) FROM payment_transactions WHERE store_id = $1 AND payment_intent_id = $3 AND kind = 'refund')
        "#,
    )
    .bind(store_a_id.as_uuid())
    .bind(ord_s1)
    .bind(pi_s1)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(s1_pay_after_ref, "refunded");
    assert_eq!(s1_ref_tx_count, 1);
    println!(
        "EVIDENCE_S07_FULL_REFUND: order_id={ord_s1}, ferqora_pi_id={pi_s1}, stripe_pi={pi_s1_ref}, stripe_refund={re_s7_ref}, amount_minor={s1_total}, order_payment_status={s1_pay_after_ref}, refund_tx_rows={s1_ref_tx_count}, livemode=false"
    );

    // =========================================================================
    // SCENARIO 8: Partial Refund (2000 of 5000) & Over-Refund Ceiling Rejection on ord_s5
    // =========================================================================
    let s8_idem = format!("p510b-s8-part1-{suffix}");
    let s8_part1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/orders/{ord_s5}/refunds"))
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", &s8_idem)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": pi_s5,
                        "amount": { "amount_minor": 2000, "currency": "USD" },
                        "reason": "partial_adjustment"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s8_part1.status(), StatusCode::CREATED);
    let s8_part1_json = json_body(s8_part1).await;
    let re_s8_1 = s8_part1_json["provider_refund_ref"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(re_s8_1.starts_with("re_"));

    let (s5_pay_mid,): (String,) =
        sqlx::query_as("SELECT payment_status FROM orders WHERE store_id = $1 AND id = $2")
            .bind(store_a_id.as_uuid())
            .bind(ord_s5)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(s5_pay_mid, "partially_refunded");

    // Attempt over-refund of 4000 (2000 + 4000 = 6000 > 5000) -> rejected 409 before Stripe
    let s8_over = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/orders/{ord_s5}/refunds"))
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", format!("p510b-s8-over-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": pi_s5,
                        "amount": { "amount_minor": 4000, "currency": "USD" },
                        "reason": "over_refund_attempt"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s8_over.status(), StatusCode::CONFLICT);
    assert_eq!(
        json_body(s8_over).await["code"],
        "REFUND_EXCEEDS_CAPTURED_AMOUNT"
    );
    println!(
        "EVIDENCE_S08_PARTIAL_REFUND_AND_CEILING: order_id={ord_s5}, stripe_pi={pi_s5_ref}, partial_stripe_refund={re_s8_1}, partial_amount=2000, order_payment_status={s5_pay_mid}, over_refund_4000=409_REFUND_EXCEEDS_CAPTURED_AMOUNT, livemode=false"
    );

    // =========================================================================
    // SCENARIO 9: Refund Idempotency Replay & 4-Way Concurrent Partial Refund Ceiling (AUDIT-06)
    // =========================================================================
    let s9_replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/admin/orders/{ord_s5}/refunds"))
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", &s8_idem)
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "payment_intent_id": pi_s5,
                        "amount": { "amount_minor": 2000, "currency": "USD" },
                        "reason": "partial_adjustment"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s9_replay.status(), StatusCode::CREATED);
    let s9_replay_json = json_body(s9_replay).await;
    assert_eq!(s9_replay_json["id"], s8_part1_json["id"]);
    assert_eq!(s9_replay_json["provider_refund_ref"], re_s8_1);

    // Launch 4 concurrent half-remaining refunds against the remaining (s5_total - 2000) minor units on ord_s5
    let half_remaining = (s5_total - 2000) / 2;
    let mut ref_handles = Vec::new();
    for i in 0..4 {
        let app_c = app.clone();
        let tok_c = owner_a_tok.clone();
        let idem = format!("p510b-s9-conc-ref-{suffix}-{i}");
        ref_handles.push(tokio::spawn(async move {
            let resp = app_c
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("/api/v1/admin/orders/{ord_s5}/refunds"))
                        .header("authorization", format!("Bearer {tok_c}"))
                        .header("x-step-up-verified", "true")
                        .header("idempotency-key", idem)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "payment_intent_id": pi_s5,
                                "amount": { "amount_minor": half_remaining, "currency": "USD" },
                                "reason": "concurrent_partial_refund"
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            let st = resp.status();
            let b = json_body(resp).await;
            (st, b)
        }));
    }
    let mut ref_ok = 0usize;
    let mut ref_conflict = 0usize;
    let mut conc_re_ids = Vec::new();
    for h in ref_handles {
        let (st, b) = h.await.unwrap();
        match st {
            StatusCode::CREATED | StatusCode::OK => {
                ref_ok += 1;
                if let Some(r) = b["provider_refund_ref"].as_str() {
                    conc_re_ids.push(r.to_string());
                }
            }
            StatusCode::CONFLICT => ref_conflict += 1,
            other => panic!("Unexpected concurrent refund status on real Stripe: {other} ({b})"),
        }
    }
    assert_eq!(
        ref_ok, 2,
        "Exactly 2 x half_remaining concurrent refunds must succeed against remaining ceiling"
    );
    assert_eq!(ref_conflict, 2);

    tokio::time::sleep(Duration::from_secs(2)).await;
    let (s5_total_refunded, s5_ref_tx_rows, s5_final_pay_st): (i64, i64, String) = sqlx::query_as(
        r#"
        SELECT
            (SELECT COALESCE(SUM(amount_minor), 0)::BIGINT FROM payment_refunds WHERE store_id = $1 AND payment_intent_id = $2 AND status = 'succeeded'),
            (SELECT COUNT(*) FROM payment_transactions WHERE store_id = $1 AND payment_intent_id = $2 AND kind = 'refund'),
            (SELECT payment_status FROM orders WHERE store_id = $1 AND id = $3)
        "#,
    )
    .bind(store_a_id.as_uuid())
    .bind(pi_s5)
    .bind(ord_s5)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(s5_total_refunded, s5_total);
    assert_eq!(s5_ref_tx_rows, 3);
    assert_eq!(s5_final_pay_st, "refunded");
    println!(
        "EVIDENCE_S09_REFUND_IDEMPOTENCY_AND_CONCURRENCY: order_id={ord_s5}, idempotent_replay_refund={re_s8_1}, concurrent_refund_ids={conc_re_ids:?}, concurrent_ok={ref_ok}, concurrent_conflict={ref_conflict}, total_refunded={s5_total_refunded}, refund_tx_rows={s5_ref_tx_rows}, final_order_payment_status={s5_final_pay_st}, livemode=false"
    );

    // =========================================================================
    // SCENARIOS 10, 11, 12, 13: Real `stripe listen` Webhook Verification, Tamper, Replay, Dedup, Out-of-Order & Rotation
    // =========================================================================
    let delivered_events: Vec<(String, String, String)> = sqlx::query_as(
        r#"
        SELECT provider_event_id, event_type, COALESCE(disposition, 'processed')
          FROM provider_webhook_events
         WHERE store_id = $1
         ORDER BY verified_at ASC
        "#,
    )
    .bind(store_a_id.as_uuid())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        delivered_events.len() >= 5,
        "Expected >= 5 real webhook events delivered via stripe listen, got {:?}",
        delivered_events
    );
    println!(
        "EVIDENCE_S10_REAL_WEBHOOK_EVENTS: count={}, events={delivered_events:?}",
        delivered_events.len()
    );

    // Fetch one real raw_payload from provider_webhook_events to test tamper (S11), stale replay (S12), and duplicate delivery (S13)
    let (sample_evt_id, sample_raw_json): (String, serde_json::Value) = sqlx::query_as(
        "SELECT provider_event_id, raw_payload FROM provider_webhook_events WHERE store_id = $1 AND event_type = 'payment_intent.succeeded' LIMIT 1",
    )
    .bind(store_a_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    let sample_bytes = serde_json::to_vec(&sample_raw_json).unwrap();
    let now_ts = Utc::now().timestamp();

    // Scenario 11: Invalid Signature Rejection (400 BAD_REQUEST)
    let valid_sig = sign_stripe_webhook_header(
        live_cfg.webhook_secret.expose_secret().as_bytes(),
        now_ts,
        &sample_bytes,
    );
    let mut tampered_bytes = sample_bytes.clone();
    tampered_bytes.push(b' ');
    let s11_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("content-type", "application/json")
                .header("stripe-signature", &valid_sig)
                .body(Body::from(tampered_bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s11_resp.status(), StatusCode::BAD_REQUEST);
    let s11_json = json_body(s11_resp).await;
    assert_eq!(s11_json["code"], "WEBHOOK_VERIFICATION_FAILED");
    println!(
        "EVIDENCE_S11_INVALID_SIGNATURE: status=400, code={}",
        s11_json["code"]
    );

    // Scenario 12: Replay Protection (>300s timestamp rejected with 400 BAD_REQUEST)
    let stale_sig = sign_stripe_webhook_header(
        live_cfg.webhook_secret.expose_secret().as_bytes(),
        now_ts - 600,
        &sample_bytes,
    );
    let s12_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("content-type", "application/json")
                .header("stripe-signature", stale_sig)
                .body(Body::from(sample_bytes.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s12_resp.status(), StatusCode::BAD_REQUEST);
    let s12_json = json_body(s12_resp).await;
    assert_eq!(s12_json["code"], "WEBHOOK_VERIFICATION_FAILED");
    println!(
        "EVIDENCE_S12_REPLAY_PROTECTION: status=400, code={}",
        s12_json["code"]
    );

    // Scenario 13a: Duplicate Event Delivery (same real evt_* ID is deduplicated with zero side effects)
    let s13_dup_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("content-type", "application/json")
                .header("stripe-signature", &valid_sig)
                .body(Body::from(sample_bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s13_dup_resp.status(), StatusCode::OK);
    let s13_dup_json = json_body(s13_dup_resp).await;
    assert_eq!(s13_dup_json["deduplicated"], true);

    // Scenario 13b: Out-of-order late payment_intent.payment_failed on captured pi_s4 is ignored
    let ooo_payload = serde_json::json!({
        "id": format!("evt_p510b_ooo_{suffix}"),
        "type": "payment_intent.payment_failed",
        "livemode": false,
        "data": { "object": {
            "id": pi_s4_ref,
            "status": "requires_payment_method",
            "amount": s4_total,
            "currency": "usd",
            "metadata": {
                "store_id": store_a_id.to_string(),
                "order_id": ord_s4.to_string(),
                "payment_intent_id": pi_s4.to_string()
            }
        }}
    });
    let ooo_bytes = serde_json::to_vec(&ooo_payload).unwrap();
    let ooo_sig = sign_stripe_webhook_header(
        live_cfg.webhook_secret.expose_secret().as_bytes(),
        now_ts,
        &ooo_bytes,
    );
    let s13_ooo_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("content-type", "application/json")
                .header("stripe-signature", ooo_sig)
                .body(Body::from(ooo_bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s13_ooo_resp.status(), StatusCode::OK);
    let s13_ooo_json = json_body(s13_ooo_resp).await;
    assert_eq!(s13_ooo_json["disposition"], "ignored_out_of_order");

    // Scenario 13c: Dual-secret rotation grace window verification
    let rotated_temp_wh = "whsec_p510b_rotated_temp_grace_secret_0001";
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
                        "new_webhook_secret": rotated_temp_wh,
                        "webhook_grace_hours": 24
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rot_resp.status(), StatusCode::OK);

    // Previous `stripe listen` secret STILL works during grace window!
    let prev_grace_payload = serde_json::json!({
        "id": format!("evt_p510b_grace_prev_{suffix}"),
        "type": "payment_intent.processing",
        "livemode": false,
        "data": { "object": {
            "id": pi_s4_ref,
            "status": "processing",
            "amount": s4_total,
            "currency": "usd",
            "metadata": {
                "store_id": store_a_id.to_string(),
                "order_id": ord_s4.to_string(),
                "payment_intent_id": pi_s4.to_string()
            }
        }}
    });
    let prev_grace_bytes = serde_json::to_vec(&prev_grace_payload).unwrap();
    let prev_grace_sig = sign_stripe_webhook_header(
        live_cfg.webhook_secret.expose_secret().as_bytes(),
        now_ts,
        &prev_grace_bytes,
    );
    let prev_grace_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("content-type", "application/json")
                .header("stripe-signature", prev_grace_sig)
                .body(Body::from(prev_grace_bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(prev_grace_resp.status(), StatusCode::OK);

    // Restore `stripe listen` webhook secret as primary & automatic capture for Scenario 14
    configure_store_stripe(&app, &owner_a_tok, &live_cfg, "automatic").await;
    println!(
        "EVIDENCE_S13_DEDUP_OOO_ROTATION: sample_evt_id={sample_evt_id}, deduplicated=true, out_of_order_disposition=ignored_out_of_order, rotation_grace_previous_secret_accepted=true"
    );

    // =========================================================================
    // SCENARIO 14: Server-Side Reconciliation (/reconcile + Real `stripe listen` Webhook Convergence)
    // =========================================================================
    let (ord_s14, pi_s14, pi_s14_ref, _) =
        create_live_test_order(&app, &sf_key_a, variant_id, &format!("s14-{suffix}")).await;
    let (s14_http, s14_req_id, _) = stripe_test_confirm_payment_intent(
        &stripe_client,
        &live_cfg.secret_key,
        &pi_s14_ref,
        "pm_card_visa",
        &return_url,
    )
    .await;
    assert_eq!(s14_http, 200);

    // Immediately call server-side /reconcile (hits GET https://api.stripe.com/v1/payment_intents/{id})
    let s14_rec_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/storefront/payments/{pi_s14}/reconcile"))
                .header("x-ferqora-publishable-key", &sf_key_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(s14_rec_resp.status(), StatusCode::OK);
    let s14_rec_json = json_body(s14_rec_resp).await;
    assert_eq!(s14_rec_json["reconciled_with_provider"], true);
    assert!(s14_rec_json["last_reconciled_at"].is_string());

    // Wait for `stripe listen` payment_intent.succeeded webhook and verify convergence with strictly 1 capture tx row
    let (s14_pi_st, s14_ord_pay_st, _) =
        wait_for_pi_status(&pool, store_a_id, pi_s14, "captured", 20).await;
    assert_eq!(s14_pi_st, "captured");
    assert_eq!(s14_ord_pay_st, "paid");
    let (s14_cap_tx_rows,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM payment_transactions WHERE store_id = $1 AND payment_intent_id = $2 AND kind = 'capture'",
    )
    .bind(store_a_id.as_uuid())
    .bind(pi_s14)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(s14_cap_tx_rows, 1);
    println!(
        "EVIDENCE_S14_RECONCILIATION: order_id={ord_s14}, ferqora_pi_id={pi_s14}, stripe_pi={pi_s14_ref}, confirm_req_id={s14_req_id:?}, reconciled_with_provider=true, final_status={s14_pi_st}/{s14_ord_pay_st}, capture_tx_rows={s14_cap_tx_rows}, livemode=false"
    );

    // =========================================================================
    // SCENARIO 15: Stripe-to-FERQORA State Consistency, `livemode` Guard & Tenant Isolation
    // =========================================================================
    for (label, ferqora_pi, stripe_pi_id, expected_stripe_status, expected_db_status) in [
        ("S1", pi_s1, &pi_s1_ref, "succeeded", "captured"),
        ("S2", pi_s2, &pi_s2_ref, "requires_payment_method", "failed"),
        ("S3_S6", pi_s3, &pi_s3_ref, "canceled", "cancelled"),
        ("S4", pi_s4, &pi_s4_ref, "succeeded", "captured"),
        ("S5", pi_s5, &pi_s5_ref, "succeeded", "captured"),
        ("S14", pi_s14, &pi_s14_ref, "succeeded", "captured"),
    ] {
        let remote = stripe_client
            .retrieve_payment_intent(&live_cfg.secret_key, stripe_pi_id)
            .await
            .unwrap();
        assert!(
            !remote.livemode,
            "ABORT: Stripe object {stripe_pi_id} reported livemode=true!"
        );
        assert_eq!(
            remote.status, expected_stripe_status,
            "Mismatch on {label} ({stripe_pi_id}) remote status"
        );
        let (db_st, db_mode): (String, String) = sqlx::query_as(
            "SELECT status, provider_mode FROM payment_intents WHERE store_id = $1 AND id = $2",
        )
        .bind(store_a_id.as_uuid())
        .bind(ferqora_pi)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(db_st, expected_db_status, "Mismatch on {label} DB status");
        assert_eq!(db_mode, "test");
    }

    // Store B tenant isolation: Store B sees 0 Stripe configs and cannot reconcile Store A's PaymentIntent
    let store_b_list = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/settings/payments/stripe")
                .header("authorization", format!("Bearer {owner_b_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(store_b_list.status(), StatusCode::OK);
    assert_eq!(
        json_body(store_b_list).await["items"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let store_b_cross_reconcile = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/api/v1/storefront/payments/{pi_s1}/reconcile"))
                .header("x-ferqora-publishable-key", &sf_key_b)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(store_b_cross_reconcile.status(), StatusCode::NOT_FOUND);

    // Live-mode webhook must be rejected in non-production
    let live_wh_payload = serde_json::json!({
        "id": format!("evt_p510b_live_reject_{suffix}"),
        "type": "payment_intent.succeeded",
        "livemode": true,
        "data": { "object": {
            "id": pi_s1_ref,
            "status": "succeeded",
            "amount": s1_total,
            "currency": "usd",
            "metadata": {
                "store_id": store_a_id.to_string(),
                "order_id": ord_s1.to_string(),
                "payment_intent_id": pi_s1.to_string()
            }
        }}
    });
    let live_wh_bytes = serde_json::to_vec(&live_wh_payload).unwrap();
    let live_wh_sig = sign_stripe_webhook_header(
        live_cfg.webhook_secret.expose_secret().as_bytes(),
        now_ts,
        &live_wh_bytes,
    );
    let live_wh_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/payments/stripe/webhook")
                .header("content-type", "application/json")
                .header("stripe-signature", live_wh_sig)
                .body(Body::from(live_wh_bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(live_wh_resp.status(), StatusCode::FORBIDDEN);

    // Cleanup test store credentials in DB via Step-Up MFA DELETE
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

    println!(
        "EVIDENCE_S15_CONSISTENCY_AND_ISOLATION: all_6_payment_intents_verified_against_stripe=true, livemode_false_on_all_objects=true, store_b_isolation=404, live_webhook_rejected=403, store_a_test_credentials_revoked_in_db=204"
    );
}
