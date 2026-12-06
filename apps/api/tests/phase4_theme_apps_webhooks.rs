//! P4-02 — Storefront Theme Engine, Extension Apps, Outbound Webhook Delivery,
//! SSRF/DNS-Rebinding Protection & P4-01 Cryptographic/Auth Hardening Suite.
//!
//! Covers all 75 required P4-02-12 verification scenarios + P4-02-13 performance baseline
//! against real PostgreSQL 16, the production `ferqora-api` Axum router, and a live
//! `tokio::net::TcpListener` HTTP/1.1 webhook receiver harness.

use std::{
    collections::HashMap,
    env,
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
    Router,
};
use chrono::Utc;
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_content::{
    validate_theme_configuration, PgThemeRepository, ThemeAsset, ThemeConfiguration,
    ThemeDefinition, UpsertThemeDraftInput,
};
use ferqora_extension::{
    resolve_and_validate_pinned_endpoint, validate_webhook_target_url,
    verify_ferqora_webhook_signature, AppInstallationStatus, DnsResolver, NewOutboxEvent,
    PgExtensionAppRepository, PgOutboxRepository, PgWebhookDeliveryRepository, PgWebhookRepository,
    PinnedHttp1Transport, WebhookDeliveryEngine, WebhookRetryPolicy,
};
use ferqora_foundation::{
    CurrencyCode, DomainError, MigrationRunner, RequestId, UserId, LATEST_SCHEMA_VERSION,
};
use ferqora_identity::{
    base32_decode, compute_progressive_lockout_duration, compute_totp_for_step,
    decrypt_secret_aead_fqmf2, decrypt_totp_secret_for_factor, decrypt_webhook_signing_secret,
    encrypt_totp_secret_fqmf1_legacy, hash_password_with_params, is_fqmf1_legacy_ciphertext,
    PermissionScope, PgIdentityRepository, ProvisionStaffUserInput, SecretAeadContext, SystemRole,
    PASSWORD_HASH_VERSION_V2, PBKDF2_ITERATIONS_V2,
};
use ferqora_store::{PgStoreRepository, StoreScopeGuard};
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tower::ServiceExt;
use uuid::Uuid;

const TEST_MASTER_KEY: &str = "master_key_with_at_least_32_characters_entropy_ok!";

fn test_database_url() -> String {
    env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test".to_string()
    })
}

fn test_api_config(db_url: &str) -> ApiConfig {
    let mut m = HashMap::new();
    m.insert("FERQORA_ENV".to_string(), "test".to_string());
    m.insert("DATABASE_URL".to_string(), db_url.to_string());
    m.insert(
        "FERQORA_MASTER_KEY".to_string(),
        TEST_MASTER_KEY.to_string(),
    );
    m.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "session_secret_with_at_least_32_characters_ok!".to_string(),
    );
    ApiConfig::from_map(&m).expect("valid test ApiConfig")
}

async fn setup_app() -> (PgPool, Router) {
    let db_url = test_database_url();
    let cfg = test_api_config(&db_url);
    let pool = cfg
        .db_pool_config()
        .connect_pool()
        .await
        .expect("PostgreSQL 16 connection required");
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("Forward migrations through 0010 must apply cleanly");

    let state = ApiAppState {
        pool: pool.clone(),
        config: Arc::new(cfg),
    };
    let router = build_api_router(state);
    (pool, router)
}

async fn json_body(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 262_144)
        .await
        .unwrap();
    if bytes.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(&bytes).unwrap_or_else(|_| {
        panic!(
            "Expected JSON response, got: {}",
            String::from_utf8_lossy(&bytes)
        )
    })
}

fn totp_for_base32_at_offset(secret_b32: &str, step_offset: i64) -> String {
    let secret = base32_decode(secret_b32).expect("valid Base32 secret");
    let step = Utc::now().timestamp().div_euclid(30) + step_offset;
    compute_totp_for_step(&secret, step).expect("valid TOTP generation")
}

struct FixedPublicDnsResolver {
    ips: Vec<IpAddr>,
}

impl DnsResolver for FixedPublicDnsResolver {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, DomainError>> + Send + 'a>> {
        let ips = self.ips.clone();
        Box::pin(async move { Ok(ips) })
    }
}

struct SequenceDnsResolver {
    seq: Mutex<Vec<Vec<IpAddr>>>,
}

impl DnsResolver for SequenceDnsResolver {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, DomainError>> + Send + 'a>> {
        let next = self.seq.lock().unwrap().remove(0);
        Box::pin(async move { Ok(next) })
    }
}

#[derive(Debug, Clone)]
struct CapturedWebhookRequest {
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Clone)]
struct ScriptedHttpResponse {
    status_line: String,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
    delay_ms: u64,
}

/// Starts a real local TCP HTTP/1.1 receiver that records headers + raw body bytes and replays
/// scripted responses (`200`, `302`, `400`, `408`, `429 Retry-After`, `503`, slow timeout, oversized body).
async fn spawn_scripted_http_receiver(
    script: Vec<ScriptedHttpResponse>,
) -> (SocketAddr, Arc<Mutex<Vec<CapturedWebhookRequest>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_cl = captured.clone();
    let script_arc = Arc::new(Mutex::new(script));
    let idx = Arc::new(AtomicUsize::new(0));

    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let cap = captured_cl.clone();
            let scr = script_arc.clone();
            let counter = idx.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;

                while let Ok(n) = socket.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let head_str = String::from_utf8_lossy(&buf[..pos]);
                            for line in head_str.lines().skip(1) {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(he) = header_end {
                        if buf.len() >= he + content_len {
                            break;
                        }
                    }
                }

                if let Some(he) = header_end {
                    let head_str = String::from_utf8_lossy(&buf[..he - 4]);
                    let mut headers = HashMap::new();
                    for line in head_str.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':') {
                            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }
                    let body = buf[he..(he + content_len).min(buf.len())].to_vec();
                    cap.lock()
                        .unwrap()
                        .push(CapturedWebhookRequest { headers, body });
                }

                let call_idx = counter.fetch_add(1, Ordering::SeqCst);
                let resp_spec = {
                    let guard = scr.lock().unwrap();
                    guard
                        .get(call_idx)
                        .or_else(|| guard.last())
                        .cloned()
                        .unwrap_or(ScriptedHttpResponse {
                            status_line: "200 OK".to_string(),
                            extra_headers: vec![],
                            body: b"ok".to_vec(),
                            delay_ms: 0,
                        })
                };

                if resp_spec.delay_ms > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(resp_spec.delay_ms)).await;
                }

                let mut raw = format!(
                    "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    resp_spec.status_line,
                    resp_spec.body.len()
                );
                for (k, v) in resp_spec.extra_headers {
                    raw.push_str(&format!("{k}: {v}\r\n"));
                }
                raw.push_str("\r\n");
                let _ = socket.write_all(raw.as_bytes()).await;
                let _ = socket.write_all(&resp_spec.body).await;
                let _ = socket.flush().await;
            });
        }
    });

    (addr, captured)
}

// =============================================================================
// TEST 1: Storefront Theme Engine & Resolution (Scenarios 1–8)
// =============================================================================
#[tokio::test]
async fn p4_02_storefront_theme_resolution_isolation_etag_and_validation() {
    let (pool, app) = setup_app().await;
    let suffix = &Uuid::new_v4().simple().to_string()[..8];

    let (store_a, ch_a) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p402-theme-a-{suffix}"),
        "Theme Store A",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let (store_b, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p402-theme-b-{suffix}"),
        "Theme Store B",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let pk_a = format!("pk_theme_a_{suffix}");
    let pk_b = format!("pk_theme_b_{suffix}");
    PgIdentityRepository::create_api_key(&pool, store_a, "SF A", &pk_a, "storefront_public", &[])
        .await
        .unwrap();
    PgIdentityRepository::create_api_key(&pool, store_b, "SF B", &pk_b, "storefront_public", &[])
        .await
        .unwrap();

    // Scenario 7: Safe fallback to genuine system default theme when no published theme exists
    let r_default = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/storefront/theme?locale=en-US")
                .header("x-ferqora-publishable-key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_default.status(), StatusCode::OK);
    assert!(r_default.headers().contains_key("etag"));
    assert_eq!(
        r_default.headers().get("cache-control").unwrap(),
        "public, max-age=60, must-revalidate"
    );
    let b_default = json_body(r_default).await;
    assert_eq!(b_default["is_system_default"], json!(true));
    assert_eq!(b_default["theme_id"], json!("ferqora-editorial-default"));

    // Scenario 5: Invalid theme configuration (XSS, unknown token key, incompatible major version) rejected
    let bad_def = ThemeDefinition {
        theme_id: "store-a-brand".to_string(),
        name: "Store A Brand".to_string(),
        theme_version: "1.0.0".to_string(),
        compatibility_version: "^2.0.0".to_string(),
    };
    let safe_cfg = ThemeConfiguration {
        tokens: json!({ "colors": { "brand_primary": "#0F766E" } }),
        sections: json!({ "hero": { "type": "hero", "heading": "Autumn Collection" } }),
        layout: json!({ "header_sticky": true }),
        navigation: json!({ "header_menu": "main-header" }),
        components: json!({ "product_card": { "show_sku": true } }),
        assets: vec![ThemeAsset {
            asset_key: "brand-logo".to_string(),
            url: "https://cdn.ferqora.app/store-a/logo.webp".to_string(),
            mime_type: "image/webp".to_string(),
            alt_text: Some("Store A Logo".to_string()),
        }],
        responsive: json!({ "mobile_grid_columns": 2 }),
    };
    assert!(validate_theme_configuration(&bad_def, &safe_cfg).is_err());

    // Scenario 3 & 6: Save draft theme WITH private admin metadata -> MUST NOT be exposed before publish!
    let draft = PgThemeRepository::upsert_store_theme_draft(
        &pool,
        StoreScopeGuard::new(store_a),
        None,
        RequestId::new(),
        &UpsertThemeDraftInput {
            channel_id: Some(ch_a),
            theme_id: "store-a-brand".to_string(),
            name: "Store A Brand".to_string(),
            theme_version: "1.0.0".to_string(),
            compatibility_version: "^1.0.0".to_string(),
            locale: "en-US".to_string(),
            config: safe_cfg.clone(),
            private_metadata: Some(json!({
                "internal_admin_note": "TOP_SECRET_MERCHANT_MARGIN_TARGET",
                "staging_api_secret": "do_not_expose_ever"
            })),
        },
    )
    .await
    .unwrap();

    let r_still_default = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/storefront/theme")
                .header("x-ferqora-publishable-key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let b_still_default = json_body(r_still_default).await;
    assert_eq!(
        b_still_default["is_system_default"],
        json!(true),
        "Draft theme must never be exposed on public storefront endpoint"
    );

    // Scenario 1 & 6: Publish theme -> Store A receives published theme with ZERO private metadata
    PgThemeRepository::publish_theme(
        &pool,
        StoreScopeGuard::new(store_a),
        draft.id,
        None,
        RequestId::new(),
    )
    .await
    .unwrap();

    let r_live = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/storefront/theme?locale=en-US")
                .header("x-ferqora-publishable-key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_live.status(), StatusCode::OK);
    let etag_v1 = r_live
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let b_live = json_body(r_live).await;
    assert_eq!(b_live["is_system_default"], json!(false));
    assert_eq!(b_live["theme_id"], json!("store-a-brand"));
    assert_eq!(b_live["revision"], json!(1));
    let raw_live_str = b_live.to_string();
    assert!(!raw_live_str.contains("TOP_SECRET_MERCHANT_MARGIN_TARGET"));
    assert!(!raw_live_str.contains("do_not_expose_ever"));
    assert!(!raw_live_str.contains("private_metadata"));

    // ETag conditional cache validation -> 304 Not Modified
    let r_304 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/storefront/theme?locale=en-US")
                .header("x-ferqora-publishable-key", &pk_a)
                .header("if-none-match", &etag_v1)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_304.status(), StatusCode::NOT_MODIFIED);

    // Scenario 2: Cross-store isolation — Store B must NOT receive Store A's theme
    let r_store_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/storefront/theme?locale=en-US")
                .header("x-ferqora-publishable-key", &pk_b)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let b_store_b = json_body(r_store_b).await;
    assert_eq!(b_store_b["is_system_default"], json!(true));
    assert_ne!(b_store_b["theme_id"], json!("store-a-brand"));

    // Scenario 4 & 8: Update published theme configuration -> revision & ETag change immediately
    let mut updated_cfg = safe_cfg;
    updated_cfg.sections = json!({ "hero": { "type": "hero", "heading": "Winter Collection" } });
    PgThemeRepository::upsert_store_theme_draft(
        &pool,
        StoreScopeGuard::new(store_a),
        None,
        RequestId::new(),
        &UpsertThemeDraftInput {
            channel_id: Some(ch_a),
            theme_id: "store-a-brand".to_string(),
            name: "Store A Brand".to_string(),
            theme_version: "1.0.0".to_string(),
            compatibility_version: "^1.0.0".to_string(),
            locale: "en-US".to_string(),
            config: updated_cfg,
            private_metadata: None,
        },
    )
    .await
    .unwrap();

    let r_live_v2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/storefront/theme?locale=en-US")
                .header("x-ferqora-publishable-key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let etag_v2 = r_live_v2
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let b_live_v2 = json_body(r_live_v2).await;
    assert_eq!(b_live_v2["revision"], json!(2));
    assert_eq!(
        b_live_v2["sections"]["hero"]["heading"],
        json!("Winter Collection")
    );
    assert_ne!(etag_v1, etag_v2);

    // Unpublish theme -> cleanly reverts to system default fallback
    PgThemeRepository::unpublish_theme(
        &pool,
        StoreScopeGuard::new(store_a),
        draft.id,
        None,
        RequestId::new(),
    )
    .await
    .unwrap();

    let r_after_unpub = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/storefront/theme")
                .header("x-ferqora-publishable-key", &pk_a)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        json_body(r_after_unpub).await["is_system_default"],
        json!(true)
    );
}

// =============================================================================
// TEST 2: Extension App Registry, Least Privilege, Idempotency & Lifecycle (Scenarios 9–20)
// =============================================================================
#[tokio::test]
async fn p4_02_extension_app_registry_permissions_isolation_idempotency_and_revocation() {
    let (pool, app) = setup_app().await;
    let suffix = &Uuid::new_v4().simple().to_string()[..8];

    let (store_a, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p402-apps-a-{suffix}"),
        "Apps Store A",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let (store_b, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p402-apps-b-{suffix}"),
        "Apps Store B",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let owner_a_tok = format!("sess_owner_a_{suffix}");
    let (owner_a_uid, _) = PgIdentityRepository::create_staff_session(
        &pool,
        store_a,
        &format!("owner-a-{suffix}@ferqora.app"),
        SystemRole::Owner,
        &owner_a_tok,
        true,
        true,
    )
    .await
    .unwrap();

    let cat_a_tok = format!("sess_cat_a_{suffix}");
    PgIdentityRepository::create_staff_session(
        &pool,
        store_a,
        &format!("cat-a-{suffix}@ferqora.app"),
        SystemRole::CatalogManager,
        &cat_a_tok,
        true,
        true,
    )
    .await
    .unwrap();

    let owner_b_tok = format!("sess_owner_b_{suffix}");
    PgIdentityRepository::create_staff_session(
        &pool,
        store_b,
        &format!("owner-b-{suffix}@ferqora.app"),
        SystemRole::Owner,
        &owner_b_tok,
        true,
        true,
    )
    .await
    .unwrap();

    // Scenario 15: Unauthorized staff role (CatalogManager) denied GET & POST /admin/apps (403)
    let r_cat_list = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/apps")
                .header("authorization", format!("Bearer {cat_a_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_cat_list.status(), StatusCode::FORBIDDEN);

    // Scenarios 10, 11, 12: Reject malformed manifest, unsupported SDK version, undeclared/privileged scopes
    for (bad_payload, expected_status) in [
        (
            json!({
                "app_identifier": "INVALID!!",
                "name": "Bad App",
                "version": "1.0.0",
                "sdk_constraint": "^1.0.0",
                "permissions": ["orders.read"]
            }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({
                "app_identifier": "acme.future-sdk",
                "name": "Future SDK App",
                "version": "1.0.0",
                "sdk_constraint": "^2.0.0",
                "permissions": ["orders.read"]
            }),
            StatusCode::BAD_REQUEST,
        ),
        (
            json!({
                "app_identifier": "acme.priv-esc",
                "name": "Priv Esc App",
                "version": "1.0.0",
                "sdk_constraint": "^1.0.0",
                "permissions": ["orders.read", "store.manage"]
            }),
            StatusCode::FORBIDDEN,
        ),
        (
            json!({
                "app_identifier": "acme.unknown-perm",
                "name": "Unknown Perm App",
                "version": "1.0.0",
                "sdk_constraint": "^1.0.0",
                "permissions": ["nuclear.launch"]
            }),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/apps")
                    .header("authorization", format!("Bearer {owner_a_tok}"))
                    .header("x-step-up-verified", "true")
                    .header("idempotency-key", format!("idem-bad-{}", Uuid::new_v4()))
                    .header("content-type", "application/json")
                    .body(Body::from(bad_payload.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), expected_status);
    }

    // Scenarios 9, 13: Register & install valid app manifest with explicit least-privilege scopes
    let valid_manifest = json!({
        "app_identifier": format!("acme.erp-sync-{suffix}"),
        "name": "Acme ERP Sync",
        "description": "Synchronizes orders and webhooks with ERP",
        "version": "1.2.0",
        "publisher": "Acme Logistics",
        "sdk_constraint": "^1.0.0",
        "permissions": ["orders.read", "webhooks.read", "webhooks.write"],
        "supported_events": ["order.placed.v1", "payment.captured.v1"]
    });
    let idem_install = format!("idem-install-app-{suffix}");
    let r_install = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/apps")
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", &idem_install)
                .header("content-type", "application/json")
                .body(Body::from(valid_manifest.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_install.status(), StatusCode::CREATED);
    let installed = json_body(r_install).await;
    let app_id = Uuid::parse_str(installed["id"].as_str().unwrap()).unwrap();
    let app_api_key = installed["api_key"].as_str().unwrap().to_string();
    let app_wh_secret = installed["webhook_signing_secret"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(app_api_key.starts_with("int_app_"));
    assert!(app_wh_secret.starts_with("whsec_"));

    // Verify webhook_secret_ciphertext is FQMF2-encrypted in PostgreSQL (no plaintext secret in DB!)
    let (ct, fmt): (Vec<u8>, String) = sqlx::query_as(
        "SELECT webhook_secret_ciphertext, secret_encryption_format FROM installed_apps WHERE id = $1",
    )
    .bind(app_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(ct.starts_with(b"FQMF2"));
    assert_eq!(fmt, "FQMF2");
    let dec_secret =
        decrypt_webhook_signing_secret(TEST_MASTER_KEY.as_bytes(), 1, store_a, app_id, &ct)
            .unwrap();
    assert_eq!(dec_secret, app_wh_secret.as_bytes());

    // Scenario 18: Idempotency replay returns 201 with same app ID and OMITS one-time secrets!
    let r_replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/apps")
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", &idem_install)
                .header("content-type", "application/json")
                .body(Body::from(valid_manifest.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_replay.status(), StatusCode::CREATED);
    let replay_body = json_body(r_replay).await;
    assert_eq!(replay_body["id"], installed["id"]);
    assert!(replay_body.get("api_key").is_none());
    assert!(replay_body.get("webhook_signing_secret").is_none());

    // Scenario 17: Duplicate installation with a fresh Idempotency-Key -> 409 APP_ALREADY_INSTALLED
    let r_dup = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/apps")
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .header("x-step-up-verified", "true")
                .header("idempotency-key", format!("idem-dup-app-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(valid_manifest.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_dup.status(), StatusCode::CONFLICT);
    assert_eq!(
        json_body(r_dup).await["code"],
        json!("APP_ALREADY_INSTALLED")
    );

    // Scenario 14: Store isolation — Store B owner sees 0 apps, Store A sees 1 app with zero secrets exposed
    let r_list_a = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/apps")
                .header("authorization", format!("Bearer {owner_a_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let list_a = json_body(r_list_a).await;
    assert_eq!(list_a["items"].as_array().unwrap().len(), 1);
    assert!(list_a["items"][0].get("api_key").is_none());
    assert!(list_a["items"][0].get("webhook_signing_secret").is_none());

    let r_list_b = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/apps")
                .header("authorization", format!("Bearer {owner_b_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        json_body(r_list_b).await["items"].as_array().unwrap().len(),
        0
    );

    // Scenarios 16 & 20: Disable -> re-enable -> revoke/uninstall invalidates bound integration API key!
    let r_int_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/integrations/webhooks/subscriptions")
                .header("authorization", format!("Bearer {app_api_key}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_int_ok.status(), StatusCode::OK);

    // Disable app -> integration key is immediately rejected (401)
    PgExtensionAppRepository::set_app_status(
        &pool,
        StoreScopeGuard::new(store_a),
        app_id,
        AppInstallationStatus::Disabled,
        owner_a_uid,
        RequestId::new(),
    )
    .await
    .unwrap();

    let r_int_disabled = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/integrations/webhooks/subscriptions")
                .header("authorization", format!("Bearer {app_api_key}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_int_disabled.status(), StatusCode::UNAUTHORIZED);

    // Re-enable app -> integration key works again
    PgExtensionAppRepository::set_app_status(
        &pool,
        StoreScopeGuard::new(store_a),
        app_id,
        AppInstallationStatus::Active,
        owner_a_uid,
        RequestId::new(),
    )
    .await
    .unwrap();
    let r_int_reenabled = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/integrations/webhooks/subscriptions")
                .header("authorization", format!("Bearer {app_api_key}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_int_reenabled.status(), StatusCode::OK);

    // Revoke/uninstall app -> permanently revokes api_key
    PgExtensionAppRepository::set_app_status(
        &pool,
        StoreScopeGuard::new(store_a),
        app_id,
        AppInstallationStatus::Revoked,
        owner_a_uid,
        RequestId::new(),
    )
    .await
    .unwrap();
    let r_int_revoked = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/integrations/webhooks/subscriptions")
                .header("authorization", format!("Bearer {app_api_key}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_int_revoked.status(), StatusCode::UNAUTHORIZED);

    // Scenario 19: Audit logging verified for all app lifecycle transitions
    let app_actions: Vec<(String,)> = sqlx::query_as(
        "SELECT DISTINCT action FROM audit_events WHERE target_id = $1 AND action LIKE 'app.%'",
    )
    .bind(app_id.to_string())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(app_actions.len(), 4);
}

// =============================================================================
// TEST 3: Webhook Subscriptions, SSRF Adversarial Matrix, Secret Rotation (Scenarios 21–38)
// =============================================================================
#[tokio::test]
async fn p4_02_webhook_subscriptions_ssrf_matrix_isolation_and_secret_rotation() {
    let (pool, app) = setup_app().await;
    let suffix = &Uuid::new_v4().simple().to_string()[..8];

    let (store_a, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p402-wh-a-{suffix}"),
        "Webhook Store A",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let (store_b, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p402-wh-b-{suffix}"),
        "Webhook Store B",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let key_a_rw = format!("int_wh_a_rw_{suffix}");
    let key_a_ro = format!("int_wh_a_ro_{suffix}");
    let key_a_other = format!("int_wh_a_other_{suffix}");
    let key_b_rw = format!("int_wh_b_rw_{suffix}");

    PgIdentityRepository::create_api_key(
        &pool,
        store_a,
        "App A RW",
        &key_a_rw,
        "integration_scoped",
        &[
            PermissionScope::WebhooksRead,
            PermissionScope::WebhooksWrite,
        ],
    )
    .await
    .unwrap();
    PgIdentityRepository::create_api_key(
        &pool,
        store_a,
        "App A RO",
        &key_a_ro,
        "integration_scoped",
        &[PermissionScope::WebhooksRead],
    )
    .await
    .unwrap();
    PgIdentityRepository::create_api_key(
        &pool,
        store_a,
        "Unrelated App A2",
        &key_a_other,
        "integration_scoped",
        &[
            PermissionScope::WebhooksRead,
            PermissionScope::WebhooksWrite,
        ],
    )
    .await
    .unwrap();
    PgIdentityRepository::create_api_key(
        &pool,
        store_b,
        "App B RW",
        &key_b_rw,
        "integration_scoped",
        &[
            PermissionScope::WebhooksRead,
            PermissionScope::WebhooksWrite,
        ],
    )
    .await
    .unwrap();

    // Scenario 34: Read-only key cannot POST webhook subscription (403 INSUFFICIENT_APP_GRANT)
    let r_ro_denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/webhooks/subscriptions")
                .header("authorization", format!("Bearer {key_a_ro}"))
                .header("idempotency-key", format!("idem-ro-{suffix}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "event_type": "order.placed.v1",
                        "target_url": "https://hooks.partner-erp.example/orders"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ro_denied.status(), StatusCode::FORBIDDEN);

    // Scenarios 22–28 & 32: Reject ALL SSRF adversarial destinations via API endpoint
    for bad_url in [
        "http://hooks.partner.example/orders",
        "ftp://hooks.partner.example/orders",
        "https://user:pass@hooks.partner.example/orders",
        "https://localhost/orders",
        "https://127.0.0.1/orders",
        "https://10.0.0.42/orders",
        "https://172.16.0.1/orders",
        "https://192.168.1.5/orders",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/orders",
        "https://[::1]/orders",
        "https://[fc00::1]/orders",
        "https://[fe80::1]/orders",
        "https://[::ffff:127.0.0.1]/orders",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://hooks.partner.example:8443/orders",
        "https://hooks.partner.example:22/orders",
    ] {
        assert!(validate_webhook_target_url(bad_url).is_err());
        let r_bad = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/integrations/webhooks/subscriptions")
                    .header("authorization", format!("Bearer {key_a_rw}"))
                    .header("idempotency-key", format!("idem-ssrf-{}", Uuid::new_v4()))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "event_type": "order.placed.v1",
                            "target_url": bad_url
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r_bad.status(),
            StatusCode::BAD_REQUEST,
            "Expected 400 SSRF rejection for {bad_url}"
        );
    }

    // Scenarios 29 & 30: Reject mixed public/private DNS and DNS rebinding at delivery time
    let dns_rebind = SequenceDnsResolver {
        seq: Mutex::new(vec![
            vec![
                "93.184.216.34".parse().unwrap(),
                "10.0.0.5".parse().unwrap(),
            ],
            vec!["169.254.169.254".parse().unwrap()],
        ]),
    };
    assert!(matches!(
        resolve_and_validate_pinned_endpoint("https://mixed-dns.partner.example/hook", &dns_rebind)
            .await,
        Err(DomainError::SsrfBlockedIp(_))
    ));
    assert!(matches!(
        resolve_and_validate_pinned_endpoint(
            "https://rebind-dns.partner.example/hook",
            &dns_rebind
        )
        .await,
        Err(DomainError::SsrfBlockedIp(_))
    ));

    // Scenarios 21, 35, 36, 38: Create valid HTTPS subscription -> one-time secret + FQMF2 at rest + idempotency
    let idem_sub = format!("idem-sub-create-{suffix}");
    let sub_payload = json!({
        "event_type": "order.placed.v1",
        "target_url": format!("https://hooks.partner-erp.example/v1/{suffix}"),
        "description": "Primary order webhook"
    });
    let r_create = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/webhooks/subscriptions")
                .header("authorization", format!("Bearer {key_a_rw}"))
                .header("idempotency-key", &idem_sub)
                .header("content-type", "application/json")
                .body(Body::from(sub_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_create.status(), StatusCode::CREATED);
    let created = json_body(r_create).await;
    let sub_id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();
    let signing_secret = created["signing_secret"].as_str().unwrap().to_string();
    assert!(signing_secret.starts_with("whsec_sub_"));

    // Scenario 36: Secret encrypted at rest with FQMF2 in PostgreSQL
    let (ct, fmt): (Vec<u8>, String) = sqlx::query_as(
        "SELECT signing_secret_ciphertext, secret_encryption_format FROM webhook_subscriptions WHERE id = $1",
    )
    .bind(sub_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(ct.starts_with(b"FQMF2"));
    assert_eq!(fmt, "FQMF2");
    assert_eq!(
        decrypt_webhook_signing_secret(TEST_MASTER_KEY.as_bytes(), 1, store_a, sub_id, &ct)
            .unwrap(),
        signing_secret.as_bytes()
    );

    // Scenario 35 & 38: Idempotency replay returns 201 with same id and OMITS signing_secret!
    let r_sub_replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/webhooks/subscriptions")
                .header("authorization", format!("Bearer {key_a_rw}"))
                .header("idempotency-key", &idem_sub)
                .header("content-type", "application/json")
                .body(Body::from(sub_payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_sub_replay.status(), StatusCode::CREATED);
    let replay_sub = json_body(r_sub_replay).await;
    assert_eq!(replay_sub["id"], created["id"]);
    assert!(replay_sub.get("signing_secret").is_none());

    // Scenario 33: Store & unrelated-app isolation
    for isolated_key in [&key_a_other, &key_b_rw] {
        let r_iso = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/integrations/webhooks/subscriptions")
                    .header("authorization", format!("Bearer {isolated_key}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_iso.status(), StatusCode::OK);
        assert_eq!(json_body(r_iso).await["items"].as_array().unwrap().len(), 0);
    }

    // Owning app lists 1 subscription with signing_secret omitted
    let r_own = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/integrations/webhooks/subscriptions")
                .header("authorization", format!("Bearer {key_a_rw}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let own_body = json_body(r_own).await;
    assert_eq!(own_body["items"].as_array().unwrap().len(), 1);
    assert!(own_body["items"][0].get("signing_secret").is_none());

    // Scenario 37: Rotate signing secret -> new FQMF2 ciphertext + previous secret preserved for grace window
    let rotated_secret = PgWebhookRepository::rotate_subscription_secret(
        &pool,
        StoreScopeGuard::new(store_a),
        sub_id,
        TEST_MASTER_KEY.as_bytes(),
        1,
        24,
        "test_admin",
        RequestId::new(),
    )
    .await
    .unwrap();
    assert_ne!(rotated_secret, signing_secret);
    let (new_ct, prev_ct): (Vec<u8>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT signing_secret_ciphertext, previous_signing_secret_ciphertext FROM webhook_subscriptions WHERE id = $1",
    )
    .bind(sub_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        decrypt_webhook_signing_secret(TEST_MASTER_KEY.as_bytes(), 1, store_a, sub_id, &new_ct)
            .unwrap(),
        rotated_secret.as_bytes()
    );
    assert_eq!(
        decrypt_webhook_signing_secret(
            TEST_MASTER_KEY.as_bytes(),
            1,
            store_a,
            sub_id,
            prev_ct.as_ref().unwrap()
        )
        .unwrap(),
        signing_secret.as_bytes()
    );
}

// =============================================================================
// TEST 4: Durable Outbound Webhook Delivery, Retries, DLQ, Redrive, Crash Recovery,
//         Secret Rotation & Performance Baseline (Scenarios 31, 39–57, P4-02-13)
// =============================================================================
#[tokio::test]
async fn p4_02_outbound_webhook_delivery_retries_dlq_redrive_rotation_and_benchmarks() {
    let (pool, app) = setup_app().await;
    // Isolate from unprocessed outbox events or pending deliveries left by earlier tests in ferqora_test
    sqlx::query("UPDATE outbox_events SET processed_at = now() WHERE processed_at IS NULL")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE webhook_deliveries SET status = 'succeeded' WHERE status IN ('pending', 'retrying', 'processing')",
    )
    .execute(&pool)
    .await
    .unwrap();
    let suffix = &Uuid::new_v4().simple().to_string()[..8];

    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p402-deliv-{suffix}"),
        "Webhook Delivery Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let key_rw = format!("int_deliv_{suffix}");
    PgIdentityRepository::create_api_key(
        &pool,
        store_id,
        "Delivery ERP",
        &key_rw,
        "integration_scoped",
        &[
            PermissionScope::WebhooksRead,
            PermissionScope::WebhooksWrite,
        ],
    )
    .await
    .unwrap();

    // Helper to register a subscription and return (sub_id, signing_secret)
    let create_sub = |path_suffix: &str| {
        let app_cl = app.clone();
        let key_cl = key_rw.clone();
        let target = format!("https://hooks.partner-erp.example/v1/{suffix}/{path_suffix}");
        async move {
            let r = app_cl
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/integrations/webhooks/subscriptions")
                        .header("authorization", format!("Bearer {key_cl}"))
                        .header("idempotency-key", format!("idem-d-{}", Uuid::new_v4()))
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({
                                "event_type": "order.placed.v1",
                                "target_url": target
                            })
                            .to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::CREATED);
            let b = json_body(r).await;
            (
                Uuid::parse_str(b["id"].as_str().unwrap()).unwrap(),
                b["signing_secret"].as_str().unwrap().to_string(),
            )
        }
    };

    // -------------------------------------------------------------------------
    // Scenarios 39–43, 53–57: 2xx delivery + HMAC signature + dual-secret rotation +
    // stable event_id + oversized/secret-redacted response body + duplicate outbox fanout
    // -------------------------------------------------------------------------
    let (sub_ok, secret_v1) = create_sub("ok").await;
    let secret_v2 = PgWebhookRepository::rotate_subscription_secret(
        &pool,
        StoreScopeGuard::new(store_id),
        sub_ok,
        TEST_MASTER_KEY.as_bytes(),
        1,
        24,
        "test_admin",
        RequestId::new(),
    )
    .await
    .unwrap();

    // Scripted receiver returns 200 OK with an oversized 90 KiB response containing a secret string
    let mut huge_sensitive_body = b"Echoed whsec_leak_should_be_redacted ".to_vec();
    huge_sensitive_body.resize(90_000, b'A');
    let (addr_ok, captured_ok) = spawn_scripted_http_receiver(vec![ScriptedHttpResponse {
        status_line: "200 OK".to_string(),
        extra_headers: vec![],
        body: huge_sensitive_body,
        delay_ms: 0,
    }])
    .await;

    // Enqueue outbox event containing a sensitive field that MUST be scrubbed from webhook payload
    let mut tx = pool.begin().await.unwrap();
    let order_uuid = Uuid::new_v4();
    let outbox_id = PgOutboxRepository::enqueue_in_tx(
        &mut tx,
        &NewOutboxEvent {
            store_id,
            event_type: "order.placed.v1".to_string(),
            aggregate_type: "order".to_string(),
            aggregate_id: order_uuid,
            correlation_id: None,
            payload: json!({
                "order_number": "FQ-90001",
                "total_minor": 4999,
                "currency": "USD",
                "guest_lookup_token": "glt_MUST_NEVER_APPEAR_IN_WEBHOOK",
                "password_hash": "$pbkdf2-sha256$must_be_scrubbed"
            }),
            max_attempts: 5,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let dns_public = Arc::new(FixedPublicDnsResolver {
        ips: vec!["93.184.216.34".parse().unwrap()],
    });
    let wh_engine_ok = WebhookDeliveryEngine::new(
        pool.clone(),
        TEST_MASTER_KEY.as_bytes().to_vec(),
        1,
        WebhookRetryPolicy {
            max_attempts: 3,
            request_timeout_ms: 500,
            ..WebhookRetryPolicy::default()
        },
        dns_public.clone(),
        Arc::new(PinnedHttp1Transport),
    )
    .with_test_socket_override(addr_ok);

    let mut fan_tx = pool.begin().await.unwrap();
    let claimed_ok = PgOutboxRepository::claim_batch_in_tx(&mut fan_tx, 25)
        .await
        .unwrap();
    let rec_ok = claimed_ok
        .into_iter()
        .find(|e| e.id == outbox_id)
        .expect("seeded outbox event must be claimable");
    let fanout_inserted =
        PgWebhookDeliveryRepository::fanout_outbox_event_in_tx(&mut fan_tx, &rec_ok, 3)
            .await
            .unwrap();
    PgOutboxRepository::mark_processed_in_tx(&mut fan_tx, outbox_id)
        .await
        .unwrap();
    fan_tx.commit().await.unwrap();
    assert!(fanout_inserted >= 1);

    let dispatch_ok = wh_engine_ok.process_due_deliveries(25).await.unwrap();
    assert_eq!(dispatch_ok.deliveries_succeeded, 1);

    // Scenario 53 & 54: Re-running fanout for the exact same outbox event is idempotent (0 new rows!)
    let mut dup_tx = pool.begin().await.unwrap();
    let outbox_rec = ferqora_extension::OutboxEventRecord {
        id: outbox_id,
        store_id,
        event_type: "order.placed.v1".to_string(),
        aggregate_type: "order".to_string(),
        aggregate_id: order_uuid,
        schema_version: 1,
        payload: json!({ "order_number": "FQ-90001" }),
        attempts: 1,
        max_attempts: 5,
        occurred_at: Utc::now(),
    };
    let dup_inserted =
        PgWebhookDeliveryRepository::fanout_outbox_event_in_tx(&mut dup_tx, &outbox_rec, 3)
            .await
            .unwrap();
    dup_tx.commit().await.unwrap();
    assert_eq!(dup_inserted, 0);

    // Inspect captured live HTTP request: verify HMAC signature (old AND new secret), stable event_id, and scrubbed payload
    let reqs = captured_ok.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1);
    let sig_hdr = reqs[0].headers.get("x-ferqora-signature").unwrap();
    let now_s = Utc::now().timestamp();
    // Scenario 39 & 55: Both new secret AND old grace-window secret verify!
    assert!(verify_ferqora_webhook_signature(
        &[secret_v2.as_bytes()],
        sig_hdr,
        &reqs[0].body,
        now_s,
        300
    )
    .is_ok());
    assert!(verify_ferqora_webhook_signature(
        &[secret_v1.as_bytes()],
        sig_hdr,
        &reqs[0].body,
        now_s,
        300
    )
    .is_ok());
    // Scenario 40 & 41: Wrong secret and expired timestamp rejected
    assert!(verify_ferqora_webhook_signature(
        &[b"whsec_wrong"],
        sig_hdr,
        &reqs[0].body,
        now_s,
        300
    )
    .is_err());
    assert!(verify_ferqora_webhook_signature(
        &[secret_v2.as_bytes()],
        sig_hdr,
        &reqs[0].body,
        now_s + 999,
        300
    )
    .is_err());

    // Scenario 42: Stable event_id matches outbox_event_id and sensitive fields are scrubbed
    let parsed_body: Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(parsed_body["event_id"], json!(outbox_id.as_uuid()));
    assert!(!String::from_utf8_lossy(&reqs[0].body).contains("MUST_NEVER_APPEAR_IN_WEBHOOK"));
    assert!(!String::from_utf8_lossy(&reqs[0].body).contains("password_hash"));

    // Scenarios 56 & 57: Oversized sensitive response excerpt is capped & redacted in DB
    let (delivery_ok_id,): (Uuid,) = sqlx::query_as(
        "SELECT id FROM webhook_deliveries WHERE subscription_id = $1 AND outbox_event_id = $2",
    )
    .bind(sub_ok)
    .bind(outbox_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    let attempts_ok = PgWebhookDeliveryRepository::list_attempts_for_delivery(
        &pool,
        StoreScopeGuard::new(store_id),
        delivery_ok_id,
    )
    .await
    .unwrap();
    assert_eq!(attempts_ok.len(), 1);
    assert_eq!(
        attempts_ok[0].response_body_excerpt.as_deref(),
        Some("[REDACTED_SENSITIVE_RESPONSE]")
    );

    // Deactivate sub_ok so subsequent failure-mode tests target only the new test subscription
    sqlx::query("UPDATE webhook_subscriptions SET active = false WHERE id = $1")
        .bind(sub_ok)
        .execute(&pool)
        .await
        .unwrap();

    // -------------------------------------------------------------------------
    // Scenarios 31, 44–52: Redirect rejection (302), 400 permanent failure,
    // 408 retry, 429 Retry-After, 503 retry, Network timeout, Max attempts -> DLQ,
    // Manual Redrive, and Worker Crash Recovery!
    // -------------------------------------------------------------------------
    let (sub_retry, _) = create_sub("retry-suite").await;
    let (addr_retry, _) = spawn_scripted_http_receiver(vec![
        // Call 1: 408 Request Timeout -> retry
        ScriptedHttpResponse {
            status_line: "408 Request Timeout".to_string(),
            extra_headers: vec![],
            body: b"timeout".to_vec(),
            delay_ms: 0,
        },
        // Call 2: 429 Too Many Requests with Retry-After: 45 -> retry honoring Retry-After
        ScriptedHttpResponse {
            status_line: "429 Too Many Requests".to_string(),
            extra_headers: vec![("Retry-After".to_string(), "45".to_string())],
            body: b"slow down".to_vec(),
            delay_ms: 0,
        },
        // Call 3: 503 Service Unavailable -> max_attempts=3 exhausted -> dead_lettered!
        ScriptedHttpResponse {
            status_line: "503 Service Unavailable".to_string(),
            extra_headers: vec![],
            body: b"down".to_vec(),
            delay_ms: 0,
        },
        // Call 4 (after manual redrive): 200 OK -> succeeded!
        ScriptedHttpResponse {
            status_line: "200 OK".to_string(),
            extra_headers: vec![],
            body: b"recovered".to_vec(),
            delay_ms: 0,
        },
    ])
    .await;

    let mut tx2 = pool.begin().await.unwrap();
    let ob_retry_id = PgOutboxRepository::enqueue_in_tx(
        &mut tx2,
        &NewOutboxEvent {
            store_id,
            event_type: "order.placed.v1".to_string(),
            aggregate_type: "order".to_string(),
            aggregate_id: Uuid::new_v4(),
            correlation_id: None,
            payload: json!({ "order_number": "FQ-90002" }),
            max_attempts: 3,
        },
    )
    .await
    .unwrap();
    tx2.commit().await.unwrap();

    // Enqueue via fanout with max_attempts = 3
    let mut tx_fan = pool.begin().await.unwrap();
    let rec_retry = PgOutboxRepository::claim_batch_in_tx(&mut tx_fan, 10)
        .await
        .unwrap()
        .into_iter()
        .find(|e| e.id == ob_retry_id)
        .unwrap();
    PgWebhookDeliveryRepository::fanout_outbox_event_in_tx(&mut tx_fan, &rec_retry, 3)
        .await
        .unwrap();
    PgOutboxRepository::mark_processed_in_tx(&mut tx_fan, ob_retry_id)
        .await
        .unwrap();
    tx_fan.commit().await.unwrap();

    let (deliv_retry_id,): (Uuid,) = sqlx::query_as(
        "SELECT id FROM webhook_deliveries WHERE subscription_id = $1 AND outbox_event_id = $2",
    )
    .bind(sub_retry)
    .bind(ob_retry_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();

    let retry_engine = WebhookDeliveryEngine::new(
        pool.clone(),
        TEST_MASTER_KEY.as_bytes().to_vec(),
        1,
        WebhookRetryPolicy {
            max_attempts: 3,
            request_timeout_ms: 500,
            ..WebhookRetryPolicy::default()
        },
        dns_public.clone(),
        Arc::new(PinnedHttp1Transport),
    )
    .with_test_socket_override(addr_retry);

    // Attempt 1 (408 -> retrying)
    let m1 = retry_engine.process_due_deliveries(10).await.unwrap();
    assert_eq!(m1.deliveries_retried, 1);

    // Advance next_retry_at to now() and run Attempt 2 (429 Retry-After: 45 -> retrying with >= 40s delay)
    sqlx::query("UPDATE webhook_deliveries SET next_retry_at = now() WHERE id = $1")
        .bind(deliv_retry_id)
        .execute(&pool)
        .await
        .unwrap();
    let m2 = retry_engine.process_due_deliveries(10).await.unwrap();
    assert_eq!(m2.deliveries_retried, 1);
    let (next_retry,): (chrono::DateTime<Utc>,) =
        sqlx::query_as("SELECT next_retry_at FROM webhook_deliveries WHERE id = $1")
            .bind(deliv_retry_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        (next_retry - Utc::now()).num_seconds() >= 35,
        "429 Retry-After: 45 must schedule retry >= 35s in future"
    );

    // Simulate worker crash leaving delivery stuck in `processing` for > 5 minutes -> auto-recovered! (Scenario 52)
    sqlx::query(
        "UPDATE webhook_deliveries SET status = 'processing', updated_at = now() - interval '10 minutes' WHERE id = $1",
    )
    .bind(deliv_retry_id)
    .execute(&pool)
    .await
    .unwrap();

    // Attempt 3 (503 -> max_attempts=3 exhausted -> dead_lettered!) (Scenarios 47, 49, 50)
    let m3 = retry_engine.process_due_deliveries(10).await.unwrap();
    assert_eq!(m3.deliveries_dead_lettered, 1);
    let (dl_status,): (String,) =
        sqlx::query_as("SELECT status FROM webhook_deliveries WHERE id = $1")
            .bind(deliv_retry_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(dl_status, "dead_lettered");

    // Scenario 51: Manual operator redrive -> succeeds on Call 4 (200 OK)!
    let redriven = PgWebhookDeliveryRepository::redrive_dead_letter_delivery(
        &pool,
        StoreScopeGuard::new(store_id),
        deliv_retry_id,
        "operator-1",
        RequestId::new(),
    )
    .await
    .unwrap();
    assert!(redriven);
    let m4 = retry_engine.process_due_deliveries(10).await.unwrap();
    assert_eq!(m4.deliveries_succeeded, 1);

    // Scenarios 31, 44, 48: Verify 302 redirect rejection, 400 permanent failure, and network timeout
    let (addr_edge, _) = spawn_scripted_http_receiver(vec![
        // 302 Redirect -> permanent failure (never followed!)
        ScriptedHttpResponse {
            status_line: "302 Found".to_string(),
            extra_headers: vec![(
                "Location".to_string(),
                "http://169.254.169.254/".to_string(),
            )],
            body: vec![],
            delay_ms: 0,
        },
        // 400 Bad Request -> non-retryable permanent failure
        ScriptedHttpResponse {
            status_line: "400 Bad Request".to_string(),
            extra_headers: vec![],
            body: b"bad payload".to_vec(),
            delay_ms: 0,
        },
        // Slow endpoint (900ms > 500ms timeout) -> NetworkTimeout retryable
        ScriptedHttpResponse {
            status_line: "200 OK".to_string(),
            extra_headers: vec![],
            body: b"too late".to_vec(),
            delay_ms: 900,
        },
    ])
    .await;

    let edge_engine = WebhookDeliveryEngine::new(
        pool.clone(),
        TEST_MASTER_KEY.as_bytes().to_vec(),
        1,
        WebhookRetryPolicy {
            max_attempts: 3,
            request_timeout_ms: 500,
            ..WebhookRetryPolicy::default()
        },
        dns_public,
        Arc::new(PinnedHttp1Transport),
    )
    .with_test_socket_override(addr_edge);

    for expected_status in ["failed", "failed", "retrying"] {
        let mut txe = pool.begin().await.unwrap();
        let ob_id = PgOutboxRepository::enqueue_in_tx(
            &mut txe,
            &NewOutboxEvent {
                store_id,
                event_type: "order.placed.v1".to_string(),
                aggregate_type: "order".to_string(),
                aggregate_id: Uuid::new_v4(),
                correlation_id: None,
                payload: json!({ "edge": expected_status }),
                max_attempts: 3,
            },
        )
        .await
        .unwrap();
        let rec = ferqora_extension::OutboxEventRecord {
            id: ob_id,
            store_id,
            event_type: "order.placed.v1".to_string(),
            aggregate_type: "order".to_string(),
            aggregate_id: Uuid::new_v4(),
            schema_version: 1,
            payload: json!({ "edge": expected_status }),
            attempts: 0,
            max_attempts: 3,
            occurred_at: Utc::now(),
        };
        PgWebhookDeliveryRepository::fanout_outbox_event_in_tx(&mut txe, &rec, 3)
            .await
            .unwrap();
        PgOutboxRepository::mark_processed_in_tx(&mut txe, ob_id)
            .await
            .unwrap();
        txe.commit().await.unwrap();

        let _ = edge_engine.process_due_deliveries(10).await.unwrap();
        let (st,): (String,) = sqlx::query_as(
            "SELECT status FROM webhook_deliveries WHERE subscription_id = $1 AND outbox_event_id = $2",
        )
        .bind(sub_retry)
        .bind(ob_id.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(st, expected_status);
    }

    // -------------------------------------------------------------------------
    // P4-02-13 Performance Baseline Measurement (Theme GET + App GET)
    // -------------------------------------------------------------------------
    let pk_bench = format!("pk_bench_{suffix}");
    PgIdentityRepository::create_api_key(
        &pool,
        store_id,
        "Bench SF",
        &pk_bench,
        "storefront_public",
        &[],
    )
    .await
    .unwrap();
    let mut theme_latencies_us = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/storefront/theme")
                    .header("x-ferqora-publishable-key", &pk_bench)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        theme_latencies_us.push(t0.elapsed().as_micros());
    }
    theme_latencies_us.sort_unstable();
    let p50_us = theme_latencies_us[10];
    let p95_us = theme_latencies_us[18];
    assert!(
        p95_us < 250_000,
        "Theme p95 latency unexpectedly high: {p95_us}us"
    );
    eprintln!("P4-02-13 BENCHMARK storefront_theme: p50={p50_us}us p95={p95_us}us");
}

// =============================================================================
// TEST 5: P4-02-00 Cryptographic & Auth Hardening Regression + v9 -> v10 Migration
// Covers Scenarios 58–75
// =============================================================================
#[tokio::test]
async fn p4_02_crypto_fqmf1_to_fqmf2_pbkdf2_v3_mfa_enrollment_and_v10_migration() {
    let (pool, app) = setup_app().await;
    let suffix = &Uuid::new_v4().simple().to_string()[..8];

    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p402-sec-{suffix}"),
        "P4-02 Security Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    // -------------------------------------------------------------------------
    // Scenarios 58–66: FQMF1 backward compat + transparent FQMF1 -> FQMF2 upgrade on login
    //                  + batch migration + tamper/AAD/user/key_version rejection
    // -------------------------------------------------------------------------
    let email = format!("sec-owner-{suffix}@ferqora.app");
    let password = "HardenedPassword!2026";
    let prov = PgIdentityRepository::provision_staff_user(
        &pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        RequestId::new(),
        &ProvisionStaffUserInput {
            store_id,
            email: email.clone(),
            full_name: "Security Owner".to_string(),
            password: password.to_string(),
            role: SystemRole::Owner,
            status: "active".to_string(),
            email_verified: true,
            mfa_enforced: true,
            enroll_totp: true,
            membership_active: true,
            is_platform_admin: false,
            legacy_v1_iterations: None,
        },
    )
    .await
    .unwrap();

    // Downgrade stored hash to v2 (60,000 iterations) and stored TOTP ciphertext to legacy FQMF1
    let v2_hash = hash_password_with_params(
        password,
        PASSWORD_HASH_VERSION_V2,
        PBKDF2_ITERATIONS_V2,
        &[9u8; 16],
    );
    assert!(v2_hash.starts_with("$pbkdf2-sha256$v=2$i=60000$"));
    sqlx::query("UPDATE users SET password_hash = $1, password_hash_version = 2 WHERE id = $2")
        .bind(&v2_hash)
        .bind(prov.user_id.as_uuid())
        .execute(&pool)
        .await
        .unwrap();

    let raw_secret = base32_decode(prov.totp_secret_base32.as_ref().unwrap()).unwrap();
    let legacy_fqmf1_ct =
        encrypt_totp_secret_fqmf1_legacy(TEST_MASTER_KEY.as_bytes(), 1, prov.user_id, &raw_secret)
            .unwrap();
    assert!(is_fqmf1_legacy_ciphertext(&legacy_fqmf1_ct));
    sqlx::query(
        "UPDATE mfa_factors SET secret_ciphertext = $1, secret_encryption_format = 'FQMF1' WHERE user_id = $2",
    )
    .bind(&legacy_fqmf1_ct)
    .bind(prov.user_id.as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    // Login transparently upgrades v=2 (60,000) -> v=3 (600,000 iterations) without invalidating login! (Scenarios 67, 68)
    let r_login = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "email": email, "password": password }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_login.status(), StatusCode::OK);
    let login_body = json_body(r_login).await;
    let chall_tok = login_body["mfa_challenge_token"].as_str().unwrap();

    let (rehashed_pw, pw_ver): (String, i16) =
        sqlx::query_as("SELECT password_hash, password_hash_version FROM users WHERE id = $1")
            .bind(prov.user_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(rehashed_pw.starts_with("$pbkdf2-sha256$v=3$i=600000$"));
    assert_eq!(pw_ver, 3);

    // MFA Verify transparently decrypts legacy FQMF1 AND upgrades stored factor -> FQMF2 in PostgreSQL! (Scenarios 58, 59, 60)
    let code = totp_for_base32_at_offset(prov.totp_secret_base32.as_ref().unwrap(), 0);
    let r_mfa = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/mfa/verify")
                .header("authorization", format!("Bearer {chall_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({ "totp_code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_mfa.status(), StatusCode::OK);

    let (factor_id, upgraded_ct, upgraded_fmt): (Uuid, Vec<u8>, String) = sqlx::query_as(
        "SELECT id, secret_ciphertext, secret_encryption_format FROM mfa_factors WHERE user_id = $1 AND revoked_at IS NULL",
    )
    .bind(prov.user_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(upgraded_ct.starts_with(b"FQMF2"));
    assert_eq!(upgraded_fmt, "FQMF2");
    assert_eq!(
        decrypt_totp_secret_for_factor(
            TEST_MASTER_KEY.as_bytes(),
            1,
            prov.user_id,
            factor_id,
            &upgraded_ct
        )
        .unwrap(),
        raw_secret
    );

    // Scenarios 61–64: FQMF2 tampered ciphertext, wrong AAD purpose, wrong user ID, wrong key version rejected
    let mut tampered = upgraded_ct.clone();
    let mid = tampered.len() - 20;
    tampered[mid] ^= 0x55;
    assert!(decrypt_totp_secret_for_factor(
        TEST_MASTER_KEY.as_bytes(),
        1,
        prov.user_id,
        factor_id,
        &tampered
    )
    .is_err());
    assert!(decrypt_secret_aead_fqmf2(
        TEST_MASTER_KEY.as_bytes(),
        SecretAeadContext {
            purpose: "wrong_purpose",
            key_version: 1,
            owner_id: prov.user_id.as_uuid(),
            subject_id: factor_id,
        },
        &upgraded_ct
    )
    .is_err());
    assert!(decrypt_totp_secret_for_factor(
        TEST_MASTER_KEY.as_bytes(),
        1,
        UserId::new(),
        factor_id,
        &upgraded_ct
    )
    .is_err());
    assert!(decrypt_totp_secret_for_factor(
        TEST_MASTER_KEY.as_bytes(),
        2,
        prov.user_id,
        factor_id,
        &upgraded_ct
    )
    .is_err());

    // Controlled batch FQMF1 -> FQMF2 migration helper
    sqlx::query(
        "UPDATE mfa_factors SET secret_ciphertext = $1, secret_encryption_format = 'FQMF1' WHERE id = $2",
    )
    .bind(&legacy_fqmf1_ct)
    .bind(factor_id)
    .execute(&pool)
    .await
    .unwrap();
    let migrated_count = PgIdentityRepository::migrate_fqmf1_factors_to_fqmf2(
        &pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        RequestId::new(),
    )
    .await
    .unwrap();
    assert!(migrated_count >= 1);

    // -------------------------------------------------------------------------
    // Scenario 71: Progressive lockout cool-down (60s -> 120s -> 300s -> 900s) & unlock recovery
    // -------------------------------------------------------------------------
    assert_eq!(compute_progressive_lockout_duration(4), None);
    assert_eq!(
        compute_progressive_lockout_duration(5).map(|d| d.num_seconds()),
        Some(60)
    );
    assert_eq!(
        compute_progressive_lockout_duration(6).map(|d| d.num_seconds()),
        Some(120)
    );
    assert_eq!(
        compute_progressive_lockout_duration(7).map(|d| d.num_seconds()),
        Some(300)
    );
    assert_eq!(
        compute_progressive_lockout_duration(9).map(|d| d.num_seconds()),
        Some(900)
    );

    sqlx::query(
        "UPDATE users SET failed_login_attempts = 5, locked_until = now() + interval '60 seconds' WHERE id = $1",
    )
    .bind(prov.user_id.as_uuid())
    .execute(&pool)
    .await
    .unwrap();
    PgIdentityRepository::unlock_staff_account(
        &pool,
        store_id,
        prov.user_id,
        prov.user_id,
        RequestId::new(),
    )
    .await
    .unwrap();
    let (cleared_attempts, cleared_lock): (i32, Option<chrono::DateTime<Utc>>) =
        sqlx::query_as("SELECT failed_login_attempts, locked_until FROM users WHERE id = $1")
            .bind(prov.user_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(cleared_attempts, 0);
    assert!(cleared_lock.is_none());

    // -------------------------------------------------------------------------
    // P4-02-00.D: First-Time TOTP Enrollment -> Confirm -> Revoke & Re-Enroll Lifecycle
    // -------------------------------------------------------------------------
    let new_staff_email = format!("enroll-{suffix}@ferqora.app");
    let new_staff = PgIdentityRepository::provision_staff_user(
        &pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        RequestId::new(),
        &ProvisionStaffUserInput {
            store_id,
            email: new_staff_email.clone(),
            full_name: "New Staff".to_string(),
            password: password.to_string(),
            role: SystemRole::StoreAdmin,
            status: "active".to_string(),
            email_verified: true,
            mfa_enforced: true,
            enroll_totp: false,
            membership_active: true,
            is_platform_admin: false,
            legacy_v1_iterations: None,
        },
    )
    .await
    .unwrap();

    // Begin enrollment -> creates pending unverified factor + 8 recovery codes
    let pending = PgIdentityRepository::begin_totp_enrollment(
        &pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        store_id,
        new_staff.user_id,
        "YubiKey Authenticator",
        RequestId::new(),
    )
    .await
    .unwrap();
    assert_eq!(pending.recovery_codes.len(), 8);
    assert!(pending.otpauth_uri.starts_with("otpauth://totp/FERQORA:"));

    // Confirm enrollment with live RFC 6238 TOTP code -> activates factor
    let enroll_code = totp_for_base32_at_offset(&pending.totp_secret_base32, -1);
    let activated = PgIdentityRepository::confirm_totp_enrollment(
        &pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        store_id,
        new_staff.user_id,
        pending.factor_id,
        &enroll_code,
        RequestId::new(),
    )
    .await
    .unwrap();
    assert_eq!(activated.factor_id, pending.factor_id);

    // Lost-device revocation & re-enrollment
    let reenrolled = PgIdentityRepository::revoke_and_reenroll_totp(
        &pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        store_id,
        new_staff.user_id,
        prov.user_id,
        "lost_hardware_device",
        RequestId::new(),
    )
    .await
    .unwrap();
    assert_ne!(reenrolled.factor_id, pending.factor_id);
    assert_ne!(reenrolled.totp_secret_base32, pending.totp_secret_base32);

    let reenroll_code = totp_for_base32_at_offset(&reenrolled.totp_secret_base32, 0);
    PgIdentityRepository::confirm_totp_enrollment(
        &pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        store_id,
        new_staff.user_id,
        reenrolled.factor_id,
        &reenroll_code,
        RequestId::new(),
    )
    .await
    .unwrap();

    // -------------------------------------------------------------------------
    // Migration v9 -> v10 incremental upgrade test on disposable PG16 database
    // -------------------------------------------------------------------------
    let base_url = test_database_url();
    let (prefix, _) = base_url.rsplit_once('/').unwrap();
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&format!("{prefix}/postgres"))
        .await
        .unwrap();
    let v9_db = format!(
        "ferqora_p402_v9_{}",
        &Uuid::new_v4().simple().to_string()[..8]
    );
    sqlx::query(&format!("DROP DATABASE IF EXISTS {v9_db}"))
        .execute(&admin_pool)
        .await
        .unwrap();
    sqlx::query(&format!("CREATE DATABASE {v9_db}"))
        .execute(&admin_pool)
        .await
        .unwrap();

    let v9_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&format!("{prefix}/{v9_db}"))
        .await
        .unwrap();
    for (ver, name, sql, checksum) in MigrationRunner::expected_migrations()
        .into_iter()
        .filter(|(v, ..)| *v <= 9)
    {
        sqlx::raw_sql(sql).execute(&v9_pool).await.unwrap();
        sqlx::query(
            "INSERT INTO schema_version (version, name, checksum_sha256) VALUES ($1, $2, $3) ON CONFLICT (version) DO UPDATE SET name = EXCLUDED.name, checksum_sha256 = EXCLUDED.checksum_sha256",
        )
        .bind(ver)
        .bind(name)
        .bind(checksum)
        .execute(&v9_pool)
        .await
        .unwrap();
    }
    assert_eq!(MigrationRunner::current_version(&v9_pool).await.unwrap(), 9);
    let applied_v10 = MigrationRunner::run_pending_migrations(&v9_pool)
        .await
        .unwrap();
    assert_eq!(
        applied_v10,
        vec![10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28]
    );
    assert_eq!(
        MigrationRunner::current_version(&v9_pool).await.unwrap(),
        LATEST_SCHEMA_VERSION
    );
    v9_pool.close().await;
    let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {v9_db}"))
        .execute(&admin_pool)
        .await;
}
