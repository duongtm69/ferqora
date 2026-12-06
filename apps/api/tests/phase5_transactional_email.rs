//! Phase 5 Wave 1 Milestone 1.2: Transactional Email Engine, FQMF2 Credential
//! Encryption, Local Mock SMTP Protocol, Outbox Fan-out, Terminal PII Wipe & DSAR
//! Tombstone Suppression Tests (Real PG16 + Local TCP Mock SMTP).

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    body::Body,
    http::{Request, StatusCode},
    Router,
};
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_extension::{
    EmailDeliveryEngine, NewOutboxEvent, PgEmailNotificationRepository, PgOutboxRepository,
    ProductionEmailTransportRouter,
};
use ferqora_foundation::{CurrencyCode, MigrationRunner, StoreId};
use ferqora_identity::{sha256_token_hex, PgIdentityRepository, SystemRole};
use ferqora_store::PgStoreRepository;
use sqlx::{postgres::PgPoolOptions, PgPool};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};
use tower::ServiceExt;
use uuid::Uuid;

const DEFAULT_BASE_URL: &str = "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test";

fn base_db_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| DEFAULT_BASE_URL.to_string())
}

fn admin_postgres_url(url: &str) -> String {
    if let Some((prefix, _)) = url.rsplit_once('/') {
        format!("{prefix}/postgres")
    } else {
        url.to_string()
    }
}

fn db_url_for(base: &str, db_name: &str) -> String {
    if let Some((prefix, _)) = base.rsplit_once('/') {
        format!("{prefix}/{db_name}")
    } else {
        base.to_string()
    }
}

async fn create_isolated_db(prefix: &str) -> (String, String, PgPool) {
    let base = base_db_url();
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_postgres_url(&base))
        .await
        .expect("connect postgres admin db");
    let db_name = format!("{prefix}_{}", &Uuid::new_v4().simple().to_string()[..10]);
    sqlx::query(&format!("CREATE DATABASE {db_name}"))
        .execute(&admin_pool)
        .await
        .expect("create isolated test db");
    admin_pool.close().await;

    let url = db_url_for(&base, &db_name);
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&url)
        .await
        .expect("connect isolated test db");
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("run migrations");
    (db_name, url, pool)
}

async fn drop_isolated_db(db_name: &str, pool: PgPool) {
    pool.close().await;
    let base = base_db_url();
    if let Ok(admin_pool) = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_postgres_url(&base))
        .await
    {
        let _ = sqlx::query(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
        )
        .bind(db_name)
        .execute(&admin_pool)
        .await;
        let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {db_name}"))
            .execute(&admin_pool)
            .await;
        admin_pool.close().await;
    }
}

fn make_api_config(db_url: &str, env_name: &str) -> ApiConfig {
    let mut vars = HashMap::new();
    vars.insert("FERQORA_ENV".to_string(), env_name.to_string());
    vars.insert("DATABASE_URL".to_string(), db_url.to_string());
    vars.insert("FERQORA_BIND_ADDR".to_string(), "127.0.0.1:0".to_string());
    vars.insert(
        "FERQORA_MASTER_KEY".to_string(),
        "test_master_key_32_bytes_minimum_email19".to_string(),
    );
    vars.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "test_session_secret_32_bytes_min_email19".to_string(),
    );
    vars.insert(
        "FERQORA_STRIPE_WEBHOOK_SECRET".to_string(),
        "whsec_test_local_email19_32_bytes_00".to_string(),
    );
    vars.insert(
        "FERQORA_RUN_MIGRATIONS_ON_STARTUP".to_string(),
        "false".to_string(),
    );
    vars.insert(
        "FERQORA_REQUEST_TIMEOUT_MS".to_string(),
        "30000".to_string(),
    );
    vars.insert("FERQORA_MAX_BODY_BYTES".to_string(), "65536".to_string());
    vars.insert(
        "FERQORA_CORS_ALLOWED_ORIGINS".to_string(),
        "https://admin.ferqora.app,https://shop.ferqora.app".to_string(),
    );
    ApiConfig::from_map(&vars).expect("valid ApiConfig")
}

async fn seed_store_with_owner(
    pool: &PgPool,
    slug: &str,
    currency: CurrencyCode,
) -> (StoreId, uuid::Uuid, String) {
    let (store_id, channel_id) =
        PgStoreRepository::create_store_with_default_channel(pool, slug, "Aurora Store", currency)
            .await
            .unwrap();
    let token = format!("adm_email_{}", Uuid::new_v4().simple());
    PgIdentityRepository::create_staff_session(
        pool,
        store_id,
        &format!("owner-{slug}-{}@ferqora.test", Uuid::new_v4().simple()),
        SystemRole::Owner,
        &token,
        true,
        true,
    )
    .await
    .unwrap();
    (store_id, channel_id.as_uuid(), token)
}

async fn send_json(
    app: &Router,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder().method(method).uri(path);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = match body {
        Some(json) => builder
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&json).unwrap()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 262_144)
        .await
        .unwrap();
    let parsed = serde_json::from_slice(&bytes).unwrap_or_else(|_| serde_json::json!({}));
    (status, parsed)
}

#[derive(Debug, Clone)]
struct CapturedSmtpMessage {
    mail_from: String,
    rcpt_to: String,
    data: String,
}

async fn start_mock_smtp_server() -> (u16, Arc<Mutex<Vec<CapturedSmtpMessage>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let captured_conn = Arc::clone(&captured_bg);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let _ = reader
                    .get_mut()
                    .write_all(b"220 mock-smtp.local ESMTP Service Ready\r\n")
                    .await;
                let mut mail_from = String::new();
                let mut rcpt_to = String::new();

                loop {
                    let mut line = String::new();
                    let Ok(n) = reader.read_line(&mut line).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    let upper = trimmed.to_ascii_uppercase();
                    if upper.starts_with("EHLO") || upper.starts_with("HELO") {
                        let _ = reader
                            .get_mut()
                            .write_all(b"250-mock-smtp.local\r\n250 AUTH PLAIN\r\n")
                            .await;
                    } else if upper.starts_with("AUTH PLAIN") {
                        let _ = reader
                            .get_mut()
                            .write_all(b"235 2.7.0 Authentication successful\r\n")
                            .await;
                    } else if upper.starts_with("MAIL FROM:") {
                        mail_from = trimmed.to_string();
                        let _ = reader.get_mut().write_all(b"250 2.1.0 Ok\r\n").await;
                    } else if upper.starts_with("RCPT TO:") {
                        rcpt_to = trimmed.to_string();
                        let _ = reader.get_mut().write_all(b"250 2.1.5 Ok\r\n").await;
                    } else if upper == "DATA" {
                        let _ = reader
                            .get_mut()
                            .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                            .await;
                        let mut data = String::new();
                        loop {
                            let mut body_line = String::new();
                            let Ok(bn) = reader.read_line(&mut body_line).await else {
                                break;
                            };
                            if bn == 0 || body_line == ".\r\n" || body_line == ".\n" {
                                break;
                            }
                            data.push_str(&body_line);
                        }
                        captured_conn.lock().unwrap().push(CapturedSmtpMessage {
                            mail_from: mail_from.clone(),
                            rcpt_to: rcpt_to.clone(),
                            data,
                        });
                        let _ = reader
                            .get_mut()
                            .write_all(b"250 2.0.0 Ok: queued as mock-msg-1\r\n")
                            .await;
                    } else if upper == "QUIT" {
                        let _ = reader.get_mut().write_all(b"221 2.0.0 Bye\r\n").await;
                        break;
                    } else {
                        let _ = reader.get_mut().write_all(b"250 Ok\r\n").await;
                    }
                }
            });
        }
    });

    (port, captured)
}

#[tokio::test]
async fn transactional_email_end_to_end_smtp_aead_pii_wipe_and_tombstone_suppression() {
    let (db_name, db_url, pool) = create_isolated_db("fq_p5_email").await;
    let cfg = make_api_config(&db_url, "test");
    let master_key = cfg.master_key.expose_secret().as_bytes().to_vec();
    let app = build_api_router(ApiAppState {
        pool: pool.clone(),
        config: Arc::new(cfg),
    });

    let (store_a, channel_a, owner_a_tok) =
        seed_store_with_owner(&pool, "email-store-a", CurrencyCode::USD).await;
    let (_store_b, _channel_b, owner_b_tok) =
        seed_store_with_owner(&pool, "email-store-b", CurrencyCode::USD).await;
    let auth_a = format!("Bearer {owner_a_tok}");
    let auth_b = format!("Bearer {owner_b_tok}");

    // 1. Default email config is disabled
    let (st, def_cfg) = send_json(
        &app,
        "GET",
        "/api/v1/admin/settings/notifications/email",
        &[("authorization", auth_a.as_str())],
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(def_cfg["provider_kind"], "disabled");
    assert_eq!(def_cfg["enabled"], false);
    assert_eq!(def_cfg["has_credential"], false);

    // 2. PUT without Step-Up MFA header must be rejected fail-closed
    let (st, _) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/settings/notifications/email",
        &[("authorization", auth_a.as_str())],
        Some(serde_json::json!({
            "provider_kind": "console_sink",
            "enabled": true,
            "from_name": "Aurora",
            "from_email": "orders@aurora.example"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // 3. CRLF header injection must be rejected
    let (st, _) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/settings/notifications/email",
        &[
            ("authorization", auth_a.as_str()),
            ("x-step-up-verified", "true"),
        ],
        Some(serde_json::json!({
            "provider_kind": "console_sink",
            "enabled": true,
            "from_name": "Aurora\r\nBcc: attacker@evil.test",
            "from_email": "orders@aurora.example"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // 4. Plaintext none_local_test forbidden in production config
    let mut prod_tx = pool.begin().await.unwrap();
    let prod_scope = ferqora_store::StoreScopeGuard::new(store_a);
    let prod_res = PgEmailNotificationRepository::upsert_config_in_tx(
        &mut prod_tx,
        prod_scope,
        ferqora_foundation::UserId::new(),
        ferqora_foundation::RequestId::new(),
        &master_key,
        1,
        true,
        &ferqora_extension::UpsertEmailConfigInput {
            provider_kind: ferqora_extension::EmailProviderKind::Smtp,
            enabled: true,
            from_name: "Aurora".to_string(),
            from_email: "orders@aurora.example".to_string(),
            reply_to_email: None,
            smtp_host: Some("smtp.aurora.example".to_string()),
            smtp_port: Some(25),
            smtp_tls_mode: Some(ferqora_extension::SmtpTlsMode::NoneLocalTest),
            smtp_username: Some("mailer".to_string()),
            credential: Some("secret_password_1234".to_string()),
            api_endpoint_url: None,
            notify_order_confirmed: Some(true),
            notify_fulfillment_shipped: Some(true),
            notify_refund_succeeded: Some(true),
        },
    )
    .await;
    prod_tx.rollback().await.unwrap();
    assert!(prod_res.is_err());

    // 5. Start local mock SMTP listener and save encrypted SMTP config via HTTP PUT
    let (smtp_port, captured_msgs) = start_mock_smtp_server().await;
    let (st, saved_cfg) = send_json(
        &app,
        "PUT",
        "/api/v1/admin/settings/notifications/email",
        &[
            ("authorization", auth_a.as_str()),
            ("x-step-up-verified", "true"),
        ],
        Some(serde_json::json!({
            "provider_kind": "smtp",
            "enabled": true,
            "from_name": "Aurora Store",
            "from_email": "orders@aurora.example",
            "reply_to_email": "support@aurora.example",
            "smtp_host": "127.0.0.1",
            "smtp_port": smtp_port,
            "smtp_tls_mode": "none_local_test",
            "smtp_username": "mailer",
            "credential": "smtp_secret_pass_9999"
        })),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "upsert email config: {saved_cfg}");
    assert_eq!(saved_cfg["provider_kind"], "smtp");
    assert_eq!(saved_cfg["has_credential"], true);
    assert_eq!(saved_cfg["credential_hint"], "****9999");
    assert!(!saved_cfg.to_string().contains("smtp_secret_pass_9999"));

    // Verify FQMF2 ciphertext prefix stored in PostgreSQL
    let (ct_bytes,): (Vec<u8>,) =
        sqlx::query_as("SELECT credential_ciphertext FROM store_email_configs WHERE store_id = $1")
            .bind(store_a.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(ct_bytes.starts_with(b"FQMF2"));

    // 6. Queue test email idempotently
    let (st, queued_test) = send_json(
        &app,
        "POST",
        "/api/v1/admin/settings/notifications/email/test",
        &[
            ("authorization", auth_a.as_str()),
            ("x-step-up-verified", "true"),
            ("idempotency-key", "idem-test-email-01"),
        ],
        Some(serde_json::json!({
            "recipient_email": "Merchant.Owner@Aurora.Example",
            "locale": "vi-VN"
        })),
    )
    .await;
    assert_eq!(
        st,
        StatusCode::ACCEPTED,
        "test email enqueue: {queued_test}"
    );
    let test_delivery_id = queued_test["id"].as_str().unwrap().to_string();
    assert_eq!(queued_test["status"], "queued");

    // Idempotent replay returns identical delivery without duplicating row
    let (st_rep, replay_test) = send_json(
        &app,
        "POST",
        "/api/v1/admin/settings/notifications/email/test",
        &[
            ("authorization", auth_a.as_str()),
            ("x-step-up-verified", "true"),
            ("idempotency-key", "idem-test-email-01"),
        ],
        Some(serde_json::json!({
            "recipient_email": "Merchant.Owner@Aurora.Example",
            "locale": "vi-VN"
        })),
    )
    .await;
    assert_eq!(st_rep, StatusCode::ACCEPTED);
    assert_eq!(replay_test["id"], test_delivery_id);

    // Store B must NOT see Store A's config or deliveries
    let (st_b, del_b) = send_json(
        &app,
        "GET",
        "/api/v1/admin/notifications/email/deliveries",
        &[("authorization", auth_b.as_str())],
        None,
    )
    .await;
    assert_eq!(st_b, StatusCode::OK);
    assert_eq!(del_b["items"].as_array().unwrap().len(), 0);

    // 7. Seed a live order + outbox event with HTML XSS payload and fan it out
    let order_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO orders (
            id, store_id, channel_id, customer_email, order_number, currency,
            subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor,
            order_status, payment_status, fulfillment_status, return_status, version
        ) VALUES (
            $1, $2, $3, 'buyer@example.com', 'FQ-<script>alert(1)</script>', 'USD',
            2500, 0, 500, 200, 3200,
            'confirmed', 'paid', 'unfulfilled', 'none', 1
        )
        "#,
    )
    .bind(order_id)
    .bind(store_a.as_uuid())
    .bind(channel_a)
    .execute(&pool)
    .await
    .unwrap();

    let mut out_tx = pool.begin().await.unwrap();
    let event_id = PgOutboxRepository::enqueue_in_tx(
        &mut out_tx,
        &NewOutboxEvent {
            store_id: store_a,
            event_type: "order.placed.v1".to_string(),
            aggregate_type: "order".to_string(),
            aggregate_id: order_id,
            correlation_id: Some(Uuid::new_v4()),
            payload: serde_json::json!({
                "order_id": order_id,
                "locale": "en-US"
            }),
            max_attempts: 5,
        },
    )
    .await
    .unwrap();
    let claimed = PgOutboxRepository::claim_batch_in_tx(&mut out_tx, 10)
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    let fanned = PgEmailNotificationRepository::fanout_outbox_event_in_tx(
        &mut out_tx,
        &claimed[0],
        &master_key,
        1,
    )
    .await
    .unwrap();
    assert_eq!(fanned, 1);
    PgOutboxRepository::mark_processed_in_tx(&mut out_tx, event_id)
        .await
        .unwrap();
    out_tx.commit().await.unwrap();

    // 8. Dispatch both deliveries via EmailDeliveryEngine against local mock SMTP server
    let engine = EmailDeliveryEngine::new(
        pool.clone(),
        master_key.clone(),
        1,
        Arc::new(ProductionEmailTransportRouter::new(false)),
    );
    let disp = engine.process_due_deliveries(20).await.unwrap();
    assert_eq!(disp.claimed, 2);
    assert_eq!(disp.sent, 2);

    let sent_msgs = captured_msgs.lock().unwrap().clone();
    assert_eq!(sent_msgs.len(), 2);
    let order_msg = sent_msgs
        .iter()
        .find(|m| m.rcpt_to.contains("buyer@example.com"))
        .expect("order confirmation sent via SMTP");
    assert!(order_msg.mail_from.contains("orders@aurora.example"));
    assert!(order_msg
        .data
        .contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!order_msg.data.contains("<strong>FQ-<script>"));

    // Verify terminal PII ciphertext is wiped cleanly in PostgreSQL!
    let (wiped_cnt,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM email_deliveries WHERE store_id = $1 AND status = 'sent' AND octet_length(recipient_email_ciphertext) = 0",
    )
    .bind(store_a.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(wiped_cnt, 2);

    // 9. DSAR erasure tombstone suppression test before dispatch
    let (st_tomb, tomb_del) = send_json(
        &app,
        "POST",
        "/api/v1/admin/settings/notifications/email/test",
        &[
            ("authorization", auth_a.as_str()),
            ("x-step-up-verified", "true"),
            ("idempotency-key", "idem-test-email-tomb"),
        ],
        Some(serde_json::json!({
            "recipient_email": "erased.buyer@example.com",
            "locale": "en-US"
        })),
    )
    .await;
    assert_eq!(st_tomb, StatusCode::ACCEPTED);
    let tomb_del_id = Uuid::parse_str(tomb_del["id"].as_str().unwrap()).unwrap();

    // Record tombstone right after queuing -> EmailDeliveryEngine must suppress it
    sqlx::query(
        r#"
        INSERT INTO privacy_erasure_tombstones (
            id, store_id, subject_type, subject_email_sha256, reason_code, tombstone_sha256
        ) VALUES ($1, $2, 'customer', $3, 'dsar_erasure', 'deadbeef')
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(store_a.as_uuid())
    .bind(sha256_token_hex("erased.buyer@example.com"))
    .execute(&pool)
    .await
    .unwrap();

    let disp2 = engine.process_due_deliveries(20).await.unwrap();
    assert_eq!(disp2.suppressed_tombstone, 1);
    assert_eq!(disp2.sent, 0);

    let (tomb_status, tomb_ct_len): (String, i32) = sqlx::query_as(
        "SELECT status, octet_length(recipient_email_ciphertext) FROM email_deliveries WHERE id = $1",
    )
    .bind(tomb_del_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(tomb_status, "suppressed_tombstone");
    assert_eq!(tomb_ct_len, 0);

    drop_isolated_db(&db_name, pool).await;
}
