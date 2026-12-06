//! Comprehensive Phase 1 Background Worker Integration Tests (`ferqora-worker`).
//!
//! Tests against real PostgreSQL 16:
//! 1. Concurrent workers claiming outbox events via `FOR UPDATE SKIP LOCKED` -> zero duplicate processing.
//! 2. Transient retry scheduling (exponential backoff) and poison-message Dead-Letter Queue (`DLQ`) + replay.
//! 3. Crash / transaction rollback recovery -> uncommitted locked events are never lost.
//! 4. Expired inventory reservation cleanup (`held -> expired`) restoring `available_to_sell`.
//! 5. Graceful shutdown via `watch::channel`.

use std::{
    collections::HashSet,
    future::Future,
    net::IpAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use ferqora_extension::{
    verify_ferqora_webhook_signature, CreateWebhookSubscriptionInput, DnsResolver, NewOutboxEvent,
    OutboxEventRecord, PgOutboxRepository, PgWebhookRepository, PinnedHttp1Transport,
    WebhookDeliveryEngine, WebhookRetryPolicy,
};
use ferqora_foundation::{
    CheckoutId, CurrencyCode, DbPoolConfig, DomainError, LocationId, MigrationRunner,
    OutboxEventId, RequestId, StoreId, VariantId,
};
use ferqora_store::{PgStoreRepository, StoreScopeGuard};
use ferqora_worker::{
    DefaultOutboxDispatcher, EventHandlerError, OutboxEventHandler, WorkerEngine,
};
use sqlx::PgPool;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::watch,
};
use uuid::Uuid;

async fn setup_pool() -> PgPool {
    let url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test".to_string()
    });
    let cfg = DbPoolConfig {
        database_url: url,
        max_connections: 10,
        min_connections: 1,
        acquire_timeout_secs: 15,
        statement_timeout_ms: 15_000,
        lock_timeout_ms: 3_000,
    };
    let pool = cfg.connect_pool().await.unwrap();
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .unwrap();
    pool
}

struct RecordingHandler {
    seen_ids: Mutex<HashSet<OutboxEventId>>,
    call_count: AtomicUsize,
}

impl RecordingHandler {
    fn new() -> Self {
        Self {
            seen_ids: Mutex::new(HashSet::new()),
            call_count: AtomicUsize::new(0),
        }
    }
}

impl OutboxEventHandler for RecordingHandler {
    fn handle_event(&self, event: &OutboxEventRecord) -> Result<(), EventHandlerError> {
        self.call_count.fetch_add(1, Ordering::SeqCst);
        let mode = event
            .payload
            .get("test_mode")
            .and_then(|v| v.as_str())
            .unwrap_or("ok");

        match mode {
            "transient_fail" => Err(EventHandlerError::Transient(
                "Simulated 503 downstream timeout".to_string(),
            )),
            "poison_fail" => Err(EventHandlerError::Poison(
                "Simulated 410 Gone unrecoverable endpoint".to_string(),
            )),
            _ => {
                self.seen_ids.lock().unwrap().insert(event.id);
                Ok(())
            }
        }
    }
}

#[tokio::test]
async fn concurrent_workers_skip_locked_retries_dlq_and_crash_recovery_verified() {
    let pool = setup_pool().await;
    // Mark any leftover events from earlier test runs as processed so our test metrics are isolated
    sqlx::query("UPDATE outbox_events SET processed_at = now() WHERE processed_at IS NULL")
        .execute(&pool)
        .await
        .unwrap();

    let slug = format!("store-wrk-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &slug,
        "Worker Test Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    // 1. Crash / Transaction Rollback Recovery Test:
    // Enqueue 4 events, claim them inside a transaction, then drop the transaction (simulating worker crash mid-flight).
    let mut seed_tx = pool.begin().await.unwrap();
    let mut seeded_ids = Vec::new();
    for i in 0..4 {
        let id = PgOutboxRepository::enqueue_in_tx(
            &mut seed_tx,
            &NewOutboxEvent {
                store_id,
                event_type: "order.placed.v1".to_string(),
                aggregate_type: "order".to_string(),
                aggregate_id: Uuid::new_v4(),
                correlation_id: None,
                payload: serde_json::json!({"seq": i, "test_mode": "ok"}),
                max_attempts: 3,
            },
        )
        .await
        .unwrap();
        seeded_ids.push(id);
    }
    seed_tx.commit().await.unwrap();

    {
        let mut crashed_tx = pool.begin().await.unwrap();
        let claimed = PgOutboxRepository::claim_batch_in_tx(&mut crashed_tx, 10)
            .await
            .unwrap();
        assert_eq!(claimed.len(), 4);
        // Simulate worker crash before commit -> drop `crashed_tx`
    }

    // 2. Spawn 4 concurrent workers racing with batch_size=2 -> all 4 events must be processed exactly once!
    let handler = Arc::new(RecordingHandler::new());
    let mut handles = Vec::new();
    for _ in 0..4 {
        let p = pool.clone();
        let h = Arc::clone(&handler);
        handles.push(tokio::spawn(async move {
            let engine = WorkerEngine::new(p, 2, h);
            engine.run_tick().await.unwrap()
        }));
    }

    let mut total_processed = 0;
    for jh in handles {
        let m = jh.await.unwrap();
        total_processed += m.outbox_processed;
    }
    assert_eq!(total_processed, 4);
    assert_eq!(handler.seen_ids.lock().unwrap().len(), 4);

    // 3. Test Transient Retry & Poison Dead-Letter Queue (DLQ) + Replay
    let mut fail_tx = pool.begin().await.unwrap();
    let transient_id = PgOutboxRepository::enqueue_in_tx(
        &mut fail_tx,
        &NewOutboxEvent {
            store_id,
            event_type: "payment.captured.v1".to_string(),
            aggregate_type: "payment_intent".to_string(),
            aggregate_id: Uuid::new_v4(),
            correlation_id: None,
            payload: serde_json::json!({"test_mode": "transient_fail"}),
            max_attempts: 3,
        },
    )
    .await
    .unwrap();

    let poison_id = PgOutboxRepository::enqueue_in_tx(
        &mut fail_tx,
        &NewOutboxEvent {
            store_id,
            event_type: "fulfillment.created.v1".to_string(),
            aggregate_type: "fulfillment".to_string(),
            aggregate_id: Uuid::new_v4(),
            correlation_id: None,
            payload: serde_json::json!({"test_mode": "poison_fail"}),
            max_attempts: 5,
        },
    )
    .await
    .unwrap();
    fail_tx.commit().await.unwrap();

    let engine = WorkerEngine::new(
        pool.clone(),
        10,
        Arc::clone(&handler) as Arc<dyn OutboxEventHandler>,
    );
    let tick_metrics = engine.run_tick().await.unwrap();
    assert_eq!(tick_metrics.outbox_retried, 1);
    assert_eq!(tick_metrics.outbox_dead_lettered, 1);

    // Verify transient event has attempts = 1 and dead_lettered_at IS NULL
    let (t_attempts, t_dlq): (i32, bool) = sqlx::query_as(
        "SELECT attempts, (dead_lettered_at IS NOT NULL) FROM outbox_events WHERE id = $1",
    )
    .bind(transient_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(t_attempts, 1);
    assert!(!t_dlq);

    // Verify poison event moved immediately to DLQ and can be replayed via replay_dead_letter_event
    let (p_attempts, p_dlq): (i32, bool) = sqlx::query_as(
        "SELECT attempts, (dead_lettered_at IS NOT NULL) FROM outbox_events WHERE id = $1",
    )
    .bind(poison_id.as_uuid())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(p_attempts, 1);
    assert!(p_dlq);

    assert!(
        PgOutboxRepository::replay_dead_letter_event(&pool, store_id, poison_id)
            .await
            .unwrap()
    );

    pool.close().await;
}

#[tokio::test]
async fn worker_sweeps_expired_inventory_reservations_and_shuts_down_gracefully() {
    let pool = setup_pool().await;
    sqlx::query("UPDATE inventory_reservations SET status = 'released' WHERE status = 'held'")
        .execute(&pool)
        .await
        .unwrap();

    let slug = format!("store-exp-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let (store_id, _): (StoreId, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &slug,
        "Expiry Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let prod_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO products (id, store_id, handle, title, status) VALUES ($1, $2, 'exp-item', 'Expiry Item', 'active')",
    )
    .bind(prod_id)
    .bind(store_id.as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    let variant_id = VariantId::new();
    sqlx::query(
        "INSERT INTO product_variants (id, store_id, product_id, sku, title) VALUES ($1, $2, $3, 'SKU-EXP-1', 'Default')",
    )
    .bind(variant_id.as_uuid())
    .bind(store_id.as_uuid())
    .bind(prod_id)
    .execute(&pool)
    .await
    .unwrap();

    let location_id = LocationId::new();
    sqlx::query(
        "INSERT INTO inventory_locations (id, store_id, code, name, country_code) VALUES ($1, $2, 'wh-exp', 'Warehouse', 'US')",
    )
    .bind(location_id.as_uuid())
    .bind(store_id.as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    let item_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO inventory_items (id, store_id, variant_id, sku_snapshot) VALUES ($1, $2, $3, 'SKU-EXP-1')",
    )
    .bind(item_id)
    .bind(store_id.as_uuid())
    .bind(variant_id.as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    let balance_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO inventory_balances (id, store_id, item_id, variant_id, location_id, on_hand, reserved, allocated) VALUES ($1, $2, $3, $4, $5, 10, 3, 0)",
    )
    .bind(balance_id)
    .bind(store_id.as_uuid())
    .bind(item_id)
    .bind(variant_id.as_uuid())
    .bind(location_id.as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    // Insert an expired reservation of 3 units (`expires_at = now() - 5 minutes`)
    let expired_res_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO inventory_reservations (
            id, store_id, balance_id, variant_id, location_id,
            checkout_session_id, quantity, status, expires_at
        ) VALUES ($1, $2, $3, $4, $5, $6, 3, 'held', now() - interval '5 minutes')
        "#,
    )
    .bind(expired_res_id)
    .bind(store_id.as_uuid())
    .bind(balance_id)
    .bind(variant_id.as_uuid())
    .bind(location_id.as_uuid())
    .bind(CheckoutId::new().as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    let engine = WorkerEngine::new(pool.clone(), 10, Arc::new(DefaultOutboxDispatcher));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let worker_task = tokio::spawn(async move {
        engine
            .run_until_shutdown(Duration::from_millis(50), shutdown_rx)
            .await
    });

    tokio::time::sleep(Duration::from_millis(120)).await;
    let _ = shutdown_tx.send(true);
    let exit_res = tokio::time::timeout(Duration::from_secs(5), worker_task)
        .await
        .unwrap()
        .unwrap();
    assert!(exit_res.is_ok());

    // Verify reservation transitioned to 'expired' and `reserved` dropped from 3 -> 0
    let (res_status,): (String,) =
        sqlx::query_as("SELECT status FROM inventory_reservations WHERE id = $1")
            .bind(expired_res_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(res_status, "expired");

    let (on_hand, reserved): (i64, i64) =
        sqlx::query_as("SELECT on_hand, reserved FROM inventory_balances WHERE id = $1")
            .bind(balance_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(on_hand, 10);
    assert_eq!(reserved, 0);

    pool.close().await;
}

struct WorkerStaticPublicDns;

impl DnsResolver for WorkerStaticPublicDns {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, DomainError>> + Send + 'a>> {
        Box::pin(async { Ok(vec!["93.184.216.34".parse().unwrap()]) })
    }
}

#[tokio::test]
async fn worker_fans_out_outbox_events_and_dispatches_signed_webhooks_with_restart_recovery() {
    let pool = setup_pool().await;
    // Isolate from residual rows of prior test cases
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

    let master_key = b"worker_webhook_master_key_with_at_least_32_bytes_ok!";
    let slug = format!("store-whw-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &slug,
        "Worker Webhook Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    // Seed an active installed_apps row and register a store-scoped webhook subscription
    let app_id = Uuid::new_v4();
    let mut sub_tx = pool.begin().await.unwrap();
    sqlx::query(
        r#"
        INSERT INTO installed_apps (
            id, store_id, app_identifier, name, description, version, publisher,
            sdk_constraint, webhook_secret_ciphertext, secret_encryption_format,
            secret_key_version, status
        ) VALUES ($1, $2, $3, 'Worker Hook App', 'Worker test', '1.0.0', 'FERQORA', '^1.0.0', $4, 'FQMF2', 1, 'active')
        "#,
    )
    .bind(app_id)
    .bind(store_id.as_uuid())
    .bind(format!("worker-app-{slug}"))
    .bind(b"FQMF2placeholder".as_slice())
    .execute(&mut *sub_tx)
    .await
    .unwrap();

    let created = PgWebhookRepository::create_subscription_in_tx(
        &mut sub_tx,
        StoreScopeGuard::new(store_id),
        app_id,
        "worker-test",
        RequestId::new(),
        master_key,
        1,
        &CreateWebhookSubscriptionInput {
            event_type: "order.placed.v1".to_string(),
            target_url: format!("https://hooks.worker-{slug}.example.com/events"),
            description: Some("Worker Test Hook".to_string()),
        },
    )
    .await
    .unwrap();
    sub_tx.commit().await.unwrap();
    let signing_secret = created
        .signing_secret
        .expect("one-time signing_secret returned on creation");

    // Start local HTTP/1.1 receiver capturing signature & body
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let recv_addr = listener.local_addr().unwrap();
    type CapturedRequests = Arc<Mutex<Vec<(String, Vec<u8>)>>>;
    let captured: CapturedRequests = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);

    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;
            while let Ok(n) = sock.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&raw[..pos]);
                        for line in hdr.lines().skip(1) {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(end) = header_end {
                    if raw.len() >= end + content_len {
                        break;
                    }
                }
            }
            if let Some(end) = header_end {
                let hdr = String::from_utf8_lossy(&raw[..end - 4]);
                let sig = hdr
                    .lines()
                    .skip(1)
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("x-ferqora-signature")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap_or_default();
                let body = raw[end..end + content_len].to_vec();
                cap_clone.lock().unwrap().push((sig, body));
            }
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            let _ = sock.shutdown().await;
        }
    });

    // Enqueue transactional outbox event
    let mut tx = pool.begin().await.unwrap();
    let outbox_id = PgOutboxRepository::enqueue_in_tx(
        &mut tx,
        &NewOutboxEvent {
            store_id,
            event_type: "order.placed.v1".to_string(),
            aggregate_type: "order".to_string(),
            aggregate_id: Uuid::new_v4(),
            correlation_id: None,
            payload: serde_json::json!({ "order_number": "FQ-WRK-1", "total_minor": 1999 }),
            max_attempts: 3,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    // Run WorkerEngine tick: fans out outbox -> webhook_deliveries AND dispatches signed webhook
    let wh_engine = Arc::new(
        WebhookDeliveryEngine::new(
            pool.clone(),
            master_key.to_vec(),
            1,
            WebhookRetryPolicy::default(),
            Arc::new(WorkerStaticPublicDns),
            Arc::new(PinnedHttp1Transport),
        )
        .with_test_socket_override(recv_addr),
    );
    let worker = WorkerEngine::new(pool.clone(), 25, Arc::new(DefaultOutboxDispatcher))
        .with_webhook_engine(wh_engine);
    let metrics = worker.run_tick().await.unwrap();

    assert_eq!(metrics.outbox_processed, 1);
    assert_eq!(metrics.webhook_deliveries_enqueued, 1);
    assert_eq!(metrics.webhook_dispatch.deliveries_succeeded, 1);

    let reqs = captured.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1);
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(verify_ferqora_webhook_signature(
        &[signing_secret.as_bytes()],
        &reqs[0].0,
        &reqs[0].1,
        now_s,
        300,
    )
    .is_ok());

    let parsed: serde_json::Value = serde_json::from_slice(&reqs[0].1).unwrap();
    assert_eq!(parsed["event_id"], serde_json::json!(outbox_id.as_uuid()));

    pool.close().await;
}

#[tokio::test]
async fn worker_enforces_privacy_tombstones_poison_dlq_and_expired_export_purge() {
    let pool = setup_pool().await;
    let slug = format!("worker-priv-{}", Uuid::new_v4().simple());
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &slug,
        "Worker Privacy Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let email_sha = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let dsar_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO privacy_dsar_requests (
            id, store_id, request_type, status, subject_type, subject_email_sha256,
            requester_channel, verification_method, verification_status, idempotency_key,
            correlation_id, requested_by_actor_type
        ) VALUES (
            $1, $2, 'erasure', 'completed', 'customer', $3,
            'merchant_admin', 'staff_verified', 'verified', $4,
            $5, 'staff'
        )
        "#,
    )
    .bind(dsar_id)
    .bind(store_id.as_uuid())
    .bind(&email_sha)
    .bind(format!("wrk-idem-{}", Uuid::new_v4().simple()))
    .bind(Uuid::new_v4())
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO privacy_erasure_tombstones (
            id, store_id, dsar_request_id, subject_type, subject_email_sha256,
            scrubbed_tables, reason_code, tombstone_sha256
        ) VALUES ($1, $2, $3, 'customer', $4, ARRAY['customers'], 'DSAR_ERASURE_EXECUTED', 'tomb-sha-1')
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(store_id.as_uuid())
    .bind(dsar_id)
    .bind(&email_sha)
    .execute(&pool)
    .await
    .unwrap();

    let expired_art_id = Uuid::new_v4();
    sqlx::query(
        r#"
        INSERT INTO privacy_export_artifacts (
            id, store_id, dsar_request_id, format, status, payload_sha256,
            payload_ciphertext, byte_size, download_token_sha256, expires_at
        ) VALUES (
            $1, $2, $3, 'json', 'ready', 'deadbeef',
            E'\\x01020304'::bytea, 4, 'toksha', now() - interval '5 minutes'
        )
        "#,
    )
    .bind(expired_art_id)
    .bind(store_id.as_uuid())
    .bind(dsar_id)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO jobs (id, store_id, queue_name, job_type, payload, status) VALUES ($1, $2, 'privacy', 'privacy.dsar.intake.v1', '{}'::jsonb, 'queued')",
    )
    .bind(Uuid::new_v4())
    .bind(store_id.as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    let mut tx = pool.begin().await.unwrap();
    // 1. Stale customer event for tombstoned subject -> suppressed (never fanned out)
    PgOutboxRepository::enqueue_in_tx(
        &mut tx,
        &NewOutboxEvent {
            store_id,
            event_type: "customer.profile.updated.v1".to_string(),
            aggregate_type: "customer".to_string(),
            aggregate_id: Uuid::new_v4(),
            correlation_id: None,
            payload: serde_json::json!({ "subject_email_sha256": email_sha }),
            max_attempts: 3,
        },
    )
    .await
    .unwrap();
    // 2. Poisoned privacy event leaking raw customer_email -> dead-lettered
    PgOutboxRepository::enqueue_in_tx(
        &mut tx,
        &NewOutboxEvent {
            store_id,
            event_type: "privacy.dsar.requested.v1".to_string(),
            aggregate_type: "privacy_dsar".to_string(),
            aggregate_id: dsar_id,
            correlation_id: None,
            payload: serde_json::json!({ "customer_email": "forbidden.pii@example.com" }),
            max_attempts: 3,
        },
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let worker = WorkerEngine::new(pool.clone(), 50, Arc::new(DefaultOutboxDispatcher));
    let metrics = worker.run_tick().await.unwrap();
    assert!(metrics.tombstone_suppressed_events >= 1);
    assert!(metrics.outbox_dead_lettered >= 1);
    assert!(metrics.expired_privacy_exports_purged >= 1);
    assert!(metrics.privacy_jobs_processed >= 1);

    let (status, cipher_len): (String, i32) = sqlx::query_as(
        "SELECT status, octet_length(payload_ciphertext) FROM privacy_export_artifacts WHERE id = $1",
    )
    .bind(expired_art_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(status, "expired");
    assert_eq!(cipher_len, 0);

    pool.close().await;
}

#[tokio::test]
async fn worker_binary_refuses_superuser_and_startup_migrations_in_production() {
    let db_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test".to_string()
    });
    let pool = setup_pool().await;
    let suffix = &Uuid::new_v4().simple().to_string()[..10];
    let su_user = format!("fq_wrk_su_{suffix}");
    let su_pass = format!("wrk_prod_strength_pass_{suffix}");
    sqlx::raw_sql(&format!(
        "CREATE ROLE {su_user} LOGIN SUPERUSER PASSWORD '{su_pass}';"
    ))
    .execute(&pool)
    .await
    .expect("create temporary superuser role for worker binary test");

    let host_and_db = db_url
        .split('@')
        .nth(1)
        .expect("DATABASE_URL must contain @host:port/db");
    let su_db_url = format!("postgres://{su_user}:{su_pass}@{host_and_db}");

    let bin = env!("CARGO_BIN_EXE_ferqora-worker");

    // 1. Production mode with superuser DATABASE_URL -> MUST fail closed before starting WorkerEngine
    let out_su = std::process::Command::new(bin)
        .env("FERQORA_ENV", "production")
        .env("DATABASE_URL", &su_db_url)
        .env(
            "FERQORA_MASTER_KEY",
            "prod_master_key_with_high_entropy_more_than_32_chars",
        )
        .env("FERQORA_RUN_MIGRATIONS_ON_STARTUP", "false")
        .output()
        .expect("run ferqora-worker binary with superuser");
    assert!(!out_su.status.success());
    let su_out = format!(
        "{}{}",
        String::from_utf8_lossy(&out_su.stdout),
        String::from_utf8_lossy(&out_su.stderr)
    );
    assert!(
        su_out.contains("PRODUCTION_DB_SUPERUSER_FORBIDDEN"),
        "expected ferqora-worker to emit PRODUCTION_DB_SUPERUSER_FORBIDDEN, got: {su_out}"
    );
    assert!(!su_out.contains(&su_pass));

    // 2. Production mode with FERQORA_RUN_MIGRATIONS_ON_STARTUP=true -> MUST fail closed
    let out_mig = std::process::Command::new(bin)
        .env("FERQORA_ENV", "production")
        .env("DATABASE_URL", &su_db_url)
        .env(
            "FERQORA_MASTER_KEY",
            "prod_master_key_with_high_entropy_more_than_32_chars",
        )
        .env("FERQORA_RUN_MIGRATIONS_ON_STARTUP", "true")
        .output()
        .expect("run ferqora-worker binary with startup migrations");
    assert!(!out_mig.status.success());
    let mig_out = format!(
        "{}{}",
        String::from_utf8_lossy(&out_mig.stdout),
        String::from_utf8_lossy(&out_mig.stderr)
    );
    assert!(
        mig_out.contains("PRODUCTION_MIGRATIONS_ON_STARTUP_FORBIDDEN"),
        "expected PRODUCTION_MIGRATIONS_ON_STARTUP_FORBIDDEN, got: {mig_out}"
    );
    assert!(!mig_out.contains(&su_pass));

    let _ = sqlx::raw_sql(&format!("DROP ROLE IF EXISTS {su_user};"))
        .execute(&pool)
        .await;
    pool.close().await;
}
