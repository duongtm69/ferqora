//! `ferqora-worker` — Production Background Worker for FERQORA Phase 1 Foundation.
//!
//! Capabilities (Task 5):
//! 1. Transactional outbox processing with `FOR UPDATE SKIP LOCKED` job claiming.
//! 2. Bounded batch concurrency.
//! 3. Exponential backoff retries and poison-message Dead-Letter Queue (`dead_lettered_at`).
//! 4. Expired inventory reservation cleanup (`held -> expired`, restoring `available_to_sell`).
//! 5. Idempotent event handler interface, crash recovery via PostgreSQL transaction rollback,
//!    graceful shutdown, and structured `WorkerTickMetrics`.

use std::{collections::HashMap, fmt, sync::Arc, time::Duration};

use ferqora_extension::{
    EmailDeliveryEngine, EmailDispatchMetrics, OutboxEventRecord, OutboxFailureDisposition,
    PgBulkJobRepository, PgEmailNotificationRepository, PgOutboxRepository,
    PgWebhookDeliveryRepository, PinnedHttp1Transport, ProductionEmailTransportRouter,
    SystemDnsResolver, WebhookDeliveryEngine, WebhookDispatchMetrics, WebhookRetryPolicy,
};
use ferqora_foundation::{DbPoolConfig, DomainError, RequestId};
use ferqora_inventory::PgInventoryRepository;
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository, RedactedSecret};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::sync::watch;

#[derive(Clone)]
pub struct WorkerConfig {
    pub is_production_like: bool,
    pub database_url: RedactedSecret,
    pub master_key: RedactedSecret,
    pub db_max_connections: u32,
    pub batch_size: u32,
    pub poll_interval_ms: u64,
    pub run_migrations_on_startup: bool,
}

impl fmt::Debug for WorkerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WorkerConfig")
            .field("is_production_like", &self.is_production_like)
            .field("database_url", &self.database_url)
            .field("master_key", &self.master_key)
            .field("db_max_connections", &self.db_max_connections)
            .field("batch_size", &self.batch_size)
            .field("poll_interval_ms", &self.poll_interval_ms)
            .field("run_migrations_on_startup", &self.run_migrations_on_startup)
            .finish()
    }
}

fn read_worker_secret_or_file(
    vars: &HashMap<String, String>,
    key: &str,
    code: &'static str,
) -> Result<String, DomainError> {
    if let Some(val) = vars.get(key).filter(|s| !s.trim().is_empty()) {
        return Ok(val.clone());
    }
    let file_key = format!("{key}_FILE");
    if let Some(path) = vars.get(&file_key).filter(|s| !s.trim().is_empty()) {
        let content =
            std::fs::read_to_string(path.trim()).map_err(|err| DomainError::Validation {
                code,
                message: format!("Failed to read secret file from {file_key}: {err}"),
            })?;
        let trimmed = content.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    Err(DomainError::Validation {
        code,
        message: format!("{key} (or {file_key}) is required for ferqora-worker"),
    })
}

impl WorkerConfig {
    pub fn from_map(vars: &HashMap<String, String>) -> Result<Self, DomainError> {
        let raw_db = read_worker_secret_or_file(vars, "DATABASE_URL", "MISSING_DATABASE_URL")?;
        let raw_key = read_worker_secret_or_file(vars, "FERQORA_MASTER_KEY", "MISSING_MASTER_KEY")?;

        let is_production_like = vars.get("FERQORA_ENV").is_some_and(|v| {
            v.eq_ignore_ascii_case("production") || v.eq_ignore_ascii_case("staging")
        });
        if is_production_like && (raw_db.contains("dev_only") || raw_key.contains("dev_only")) {
            return Err(DomainError::Validation {
                code: "INSECURE_DEV_CREDENTIALS_IN_PRODUCTION",
                message: "Development/test credentials cannot be used when FERQORA_ENV=production"
                    .to_string(),
            });
        }

        let batch_size: u32 = vars
            .get("FERQORA_WORKER_BATCH_SIZE")
            .map(|v| {
                v.parse().map_err(|_| DomainError::Validation {
                    code: "INVALID_WORKER_BATCH_SIZE",
                    message: "FERQORA_WORKER_BATCH_SIZE must be a positive integer".to_string(),
                })
            })
            .transpose()?
            .unwrap_or(25);

        if !(1..=500).contains(&batch_size) {
            return Err(DomainError::Validation {
                code: "OUT_OF_RANGE_WORKER_BATCH_SIZE",
                message: "FERQORA_WORKER_BATCH_SIZE must be between 1 and 500".to_string(),
            });
        }

        let poll_interval_ms: u64 = vars
            .get("FERQORA_WORKER_POLL_INTERVAL_MS")
            .map(|v| {
                v.parse().map_err(|_| DomainError::Validation {
                    code: "INVALID_WORKER_POLL_INTERVAL",
                    message: "FERQORA_WORKER_POLL_INTERVAL_MS must be a positive integer"
                        .to_string(),
                })
            })
            .transpose()?
            .unwrap_or(1_000);

        let run_migrations_on_startup = vars
            .get("FERQORA_RUN_MIGRATIONS_ON_STARTUP")
            .is_none_or(|v| v == "true" || v == "1");

        if is_production_like && run_migrations_on_startup {
            return Err(DomainError::Forbidden {
                code: "PRODUCTION_MIGRATIONS_ON_STARTUP_FORBIDDEN",
                message: "FERQORA_RUN_MIGRATIONS_ON_STARTUP must be false in production/staging; run 'ferqora migrate' separately with the migration role".to_string(),
            });
        }

        Ok(Self {
            is_production_like,
            database_url: RedactedSecret::new(raw_db)?,
            master_key: RedactedSecret::new_min_entropy(raw_key, 32)?,
            db_max_connections: 10,
            batch_size,
            poll_interval_ms,
            run_migrations_on_startup,
        })
    }

    pub fn from_env() -> Result<Self, DomainError> {
        let vars: HashMap<String, String> = std::env::vars().collect();
        Self::from_map(&vars)
    }

    #[must_use]
    pub fn db_pool_config(&self) -> DbPoolConfig {
        DbPoolConfig {
            database_url: self.database_url.expose_secret().to_string(),
            max_connections: self.db_max_connections,
            min_connections: 1,
            acquire_timeout_secs: 15,
            statement_timeout_ms: 15_000,
            lock_timeout_ms: 3_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventHandlerError {
    /// Transient error (e.g., network timeout, HTTP 502/503/429); eligible for exponential backoff retry.
    Transient(String),
    /// Non-retryable poison error (e.g., malformed payload, SSRF blocked target, HTTP 410 Gone); move immediately to DLQ.
    Poison(String),
}

pub trait OutboxEventHandler: Send + Sync {
    fn handle_event(&self, event: &OutboxEventRecord) -> Result<(), EventHandlerError>;
}

/// Default production outbox handler that validates event schema integrity and logs dispatch readiness.
pub struct DefaultOutboxDispatcher;

impl OutboxEventHandler for DefaultOutboxDispatcher {
    fn handle_event(&self, event: &OutboxEventRecord) -> Result<(), EventHandlerError> {
        if !event.payload.is_object() {
            return Err(EventHandlerError::Poison(
                "Outbox payload must be a JSON object".to_string(),
            ));
        }
        // Fail-closed market-access enforcement at asynchronous order-processing boundary:
        // Never silently process an order event carrying a non-ALLOW market-access decision.
        if matches!(
            event.event_type.as_str(),
            "order.placed.v1" | "order.confirmed.v1" | "fulfillment.requested.v1"
        ) {
            if let Some(outcome) = event
                .payload
                .get("market_access_outcome")
                .and_then(|v| v.as_str())
            {
                if outcome != "ALLOW" {
                    return Err(EventHandlerError::Poison(format!(
                        "Order event '{}' rejected by market-access policy guard (outcome={outcome})",
                        event.event_type
                    )));
                }
            }
        }
        // Fail-closed privacy data-minimization guard:
        // Never process privacy outbox events that leak raw credentials or unredacted PII keys.
        if event.event_type.starts_with("privacy.") {
            if let Some(obj) = event.payload.as_object() {
                for forbidden in [
                    "password_hash",
                    "secret_key",
                    "mfa_secret",
                    "customer_email",
                    "recipient_name",
                ] {
                    if obj.contains_key(forbidden) {
                        return Err(EventHandlerError::Poison(format!(
                            "Privacy event '{}' rejected by data-minimization guard (forbidden field '{forbidden}')",
                            event.event_type
                        )));
                    }
                }
            }
        }
        tracing::info!(
            event_id = %event.id,
            store_id = %event.store_id,
            event_type = %event.event_type,
            attempt = event.attempts + 1,
            "Processed outbox event"
        );
        Ok(())
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerTickMetrics {
    pub outbox_claimed: usize,
    pub outbox_processed: usize,
    pub outbox_retried: usize,
    pub outbox_dead_lettered: usize,
    pub expired_reservations_released: usize,
    pub expired_privacy_exports_purged: usize,
    pub privacy_jobs_processed: usize,
    pub bulk_jobs_processed: usize,
    pub tombstone_suppressed_events: usize,
    pub webhook_deliveries_enqueued: usize,
    pub webhook_dispatch: WebhookDispatchMetrics,
    pub email_deliveries_enqueued: usize,
    pub email_dispatch: EmailDispatchMetrics,
}

pub struct WorkerEngine {
    pool: PgPool,
    batch_size: u32,
    handler: Arc<dyn OutboxEventHandler>,
    webhook_engine: Option<Arc<WebhookDeliveryEngine>>,
    email_engine: Option<Arc<EmailDeliveryEngine>>,
}

impl WorkerEngine {
    #[must_use]
    pub fn new(pool: PgPool, batch_size: u32, handler: Arc<dyn OutboxEventHandler>) -> Self {
        Self {
            pool,
            batch_size,
            handler,
            webhook_engine: None,
            email_engine: None,
        }
    }

    /// Enables durable, SSRF-safe outbound webhook delivery on every worker tick (`P4-02-09`).
    #[must_use]
    pub fn with_webhook_engine(mut self, engine: Arc<WebhookDeliveryEngine>) -> Self {
        self.webhook_engine = Some(engine);
        self
    }

    /// Builds a default production `WebhookDeliveryEngine` using `SystemDnsResolver` and `PinnedHttp1Transport`.
    #[must_use]
    pub fn with_default_webhook_delivery(mut self, master_key: Vec<u8>, key_version: u16) -> Self {
        let engine = WebhookDeliveryEngine::new(
            self.pool.clone(),
            master_key,
            key_version,
            WebhookRetryPolicy::default(),
            Arc::new(SystemDnsResolver),
            Arc::new(PinnedHttp1Transport),
        );
        self.webhook_engine = Some(Arc::new(engine));
        self
    }

    /// Enables durable, AEAD-encrypted transactional email delivery on every worker tick (`M1.2`).
    #[must_use]
    pub fn with_email_engine(mut self, engine: Arc<EmailDeliveryEngine>) -> Self {
        self.email_engine = Some(engine);
        self
    }

    /// Builds a default production `EmailDeliveryEngine` using `ProductionEmailTransportRouter`.
    #[must_use]
    pub fn with_default_email_delivery(
        mut self,
        master_key: Vec<u8>,
        key_version: u16,
        is_production_like: bool,
    ) -> Self {
        let engine = EmailDeliveryEngine::new(
            self.pool.clone(),
            master_key,
            key_version,
            Arc::new(ProductionEmailTransportRouter::new(is_production_like)),
        );
        self.email_engine = Some(Arc::new(engine));
        self
    }

    /// Executes one atomic tick:
    /// 1. Claims up to `batch_size` pending `outbox_events` with `FOR UPDATE SKIP LOCKED`, processes them,
    ///    and idempotently fans out matching events to `webhook_deliveries`.
    /// 2. Dispatches due `webhook_deliveries` via the configured `WebhookDeliveryEngine` (if enabled).
    /// 3. Sweeps up to `batch_size` expired `inventory_reservations` (`held -> expired`) with `FOR UPDATE SKIP LOCKED`.
    pub async fn run_tick(&self) -> Result<WorkerTickMetrics, DomainError> {
        let mut metrics = WorkerTickMetrics::default();

        // 1. Outbox batch processing inside a transaction holding SKIP LOCKED row locks
        let mut tx = self.pool.begin().await?;
        let events = PgOutboxRepository::claim_batch_in_tx(&mut tx, self.batch_size).await?;
        metrics.outbox_claimed = events.len();

        for event in &events {
            // Anti-resurrection tombstone guard: never fan out stale customer events for erased subjects.
            if !event.event_type.starts_with("privacy.") {
                if let Some(email_sha) = event
                    .payload
                    .get("subject_email_sha256")
                    .and_then(|v| v.as_str())
                {
                    let tombstoned: (bool,) = sqlx::query_as(
                        r#"
                        SELECT EXISTS (
                            SELECT 1 FROM privacy_erasure_tombstones
                             WHERE store_id = $1 AND subject_email_sha256 = $2
                        )
                        "#,
                    )
                    .bind(event.store_id.as_uuid())
                    .bind(email_sha)
                    .fetch_one(&mut *tx)
                    .await?;
                    if tombstoned.0 {
                        PgOutboxRepository::mark_processed_in_tx(&mut tx, event.id).await?;
                        metrics.tombstone_suppressed_events += 1;
                        metrics.outbox_processed += 1;
                        continue;
                    }
                }
            }

            match self.handler.handle_event(event) {
                Ok(()) => {
                    let enqueued =
                        PgWebhookDeliveryRepository::fanout_outbox_event_in_tx(&mut tx, event, 6)
                            .await?;
                    metrics.webhook_deliveries_enqueued += enqueued;
                    if let Some(ref em_engine) = self.email_engine {
                        let (mk, kv) = em_engine.master_key_and_version();
                        let em_enqueued = PgEmailNotificationRepository::fanout_outbox_event_in_tx(
                            &mut tx, event, mk, kv,
                        )
                        .await?;
                        metrics.email_deliveries_enqueued += em_enqueued;
                    }
                    PgOutboxRepository::mark_processed_in_tx(&mut tx, event.id).await?;
                    metrics.outbox_processed += 1;
                }
                Err(EventHandlerError::Transient(reason)) => {
                    let disp =
                        PgOutboxRepository::record_failure_in_tx(&mut tx, event, &reason, false)
                            .await?;
                    match disp {
                        OutboxFailureDisposition::RetryScheduled { .. } => {
                            metrics.outbox_retried += 1;
                        }
                        OutboxFailureDisposition::DeadLettered { attempt } => {
                            metrics.outbox_dead_lettered += 1;
                            PgAuditRepository::record_in_tx(
                                &mut tx,
                                &NewAuditEvent {
                                    store_id: Some(event.store_id),
                                    actor_type: AuditActorType::System,
                                    actor_id: "ferqora-worker".to_string(),
                                    action: "outbox.dead_lettered".to_string(),
                                    target_type: "outbox_event".to_string(),
                                    target_id: event.id.to_string(),
                                    request_id: RequestId::new(),
                                    ip_hash: None,
                                    metadata: serde_json::json!({
                                        "event_type": event.event_type,
                                        "attempts": attempt,
                                        "reason": reason
                                    }),
                                },
                            )
                            .await?;
                        }
                    }
                }
                Err(EventHandlerError::Poison(reason)) => {
                    let disp =
                        PgOutboxRepository::record_failure_in_tx(&mut tx, event, &reason, true)
                            .await?;
                    if let OutboxFailureDisposition::DeadLettered { attempt } = disp {
                        metrics.outbox_dead_lettered += 1;
                        PgAuditRepository::record_in_tx(
                            &mut tx,
                            &NewAuditEvent {
                                store_id: Some(event.store_id),
                                actor_type: AuditActorType::System,
                                actor_id: "ferqora-worker".to_string(),
                                action: "outbox.poison_dead_lettered".to_string(),
                                target_type: "outbox_event".to_string(),
                                target_id: event.id.to_string(),
                                request_id: RequestId::new(),
                                ip_hash: None,
                                metadata: serde_json::json!({
                                    "event_type": event.event_type,
                                    "attempts": attempt,
                                    "poison_reason": reason
                                }),
                            },
                        )
                        .await?;
                    }
                }
            }
        }
        tx.commit().await?;

        // 2. Dispatch due outbound webhook deliveries outside any long-lived transaction
        if let Some(ref wh_engine) = self.webhook_engine {
            metrics.webhook_dispatch = wh_engine.process_due_deliveries(self.batch_size).await?;
        }

        // 2b. Dispatch due outbound transactional email deliveries outside any long-lived transaction
        if let Some(ref em_engine) = self.email_engine {
            metrics.email_dispatch = em_engine.process_due_deliveries(self.batch_size).await?;
        }

        // 3. Sweep expired inventory reservations
        let released =
            PgInventoryRepository::sweep_expired_reservations(&self.pool, self.batch_size).await?;
        metrics.expired_reservations_released = released.len();

        // 4. Purge expired privacy export artifacts (zero ciphertext retention past TTL)
        let expired_exports = sqlx::query(
            r#"
            UPDATE privacy_export_artifacts
               SET status = 'expired',
                   payload_ciphertext = ''::bytea
             WHERE status = 'ready' AND expires_at <= now()
            "#,
        )
        .execute(&self.pool)
        .await?
        .rows_affected();
        metrics.expired_privacy_exports_purged = usize::try_from(expired_exports).unwrap_or(0);

        // 5. Mark queued privacy intake jobs succeeded idempotently (SKIP LOCKED)
        let privacy_jobs = sqlx::query(
            r#"
            WITH due AS (
                SELECT id FROM jobs
                 WHERE queue_name = 'privacy'
                   AND status = 'queued'
                   AND run_at <= now()
                 ORDER BY created_at ASC
                 LIMIT $1
                 FOR UPDATE SKIP LOCKED
            )
            UPDATE jobs
               SET status = 'succeeded',
                   attempts = attempts + 1,
                   completed_at = now()
              FROM due
             WHERE jobs.id = due.id
            "#,
        )
        .bind(i64::from(self.batch_size))
        .execute(&self.pool)
        .await?
        .rows_affected();
        metrics.privacy_jobs_processed = usize::try_from(privacy_jobs).unwrap_or(0);
        metrics.bulk_jobs_processed =
            PgBulkJobRepository::process_pending_bulk_jobs_batch(&self.pool, 4).await?;

        Ok(metrics)
    }

    /// Runs the worker loop until `shutdown_rx` signals `true`, finishing any in-flight tick cleanly.
    pub async fn run_until_shutdown(
        &self,
        poll_interval: Duration,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), DomainError> {
        loop {
            if *shutdown_rx.borrow() {
                tracing::info!(
                    "ferqora-worker shutdown signal observed before tick; exiting cleanly"
                );
                return Ok(());
            }

            let metrics = self.run_tick().await?;
            if metrics.outbox_claimed > 0
                || metrics.expired_reservations_released > 0
                || metrics.email_dispatch.claimed > 0
            {
                tracing::info!(?metrics, "Completed worker tick");
            }

            tokio::select! {
                _ = tokio::time::sleep(poll_interval) => {}
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        tracing::info!("ferqora-worker received graceful shutdown signal; exiting");
                        return Ok(());
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use ferqora_foundation::{OutboxEventId, StoreId};
    use uuid::Uuid;

    #[test]
    fn default_outbox_dispatcher_fails_closed_on_non_allow_market_access_order_event() {
        let dispatcher = DefaultOutboxDispatcher;
        let denied = OutboxEventRecord {
            id: OutboxEventId::new(),
            store_id: StoreId::new(),
            event_type: "order.placed.v1".to_string(),
            aggregate_type: "order".to_string(),
            aggregate_id: Uuid::new_v4(),
            schema_version: 1,
            payload: serde_json::json!({
                "order_id": Uuid::new_v4(),
                "market_access_outcome": "DENY",
                "destination_country": "KP"
            }),
            attempts: 0,
            max_attempts: 5,
            occurred_at: Utc::now(),
        };
        assert!(matches!(
            dispatcher.handle_event(&denied),
            Err(EventHandlerError::Poison(_))
        ));

        let allowed = OutboxEventRecord {
            payload: serde_json::json!({
                "order_id": Uuid::new_v4(),
                "market_access_outcome": "ALLOW",
                "destination_country": "HK"
            }),
            ..denied
        };
        assert!(dispatcher.handle_event(&allowed).is_ok());
    }

    #[test]
    fn default_outbox_dispatcher_rejects_raw_pii_in_privacy_events() {
        let dispatcher = DefaultOutboxDispatcher;
        let poisoned = OutboxEventRecord {
            id: OutboxEventId::new(),
            store_id: StoreId::new(),
            event_type: "privacy.dsar.requested.v1".to_string(),
            aggregate_type: "privacy_dsar".to_string(),
            aggregate_id: Uuid::new_v4(),
            schema_version: 1,
            payload: serde_json::json!({
                "dsar_request_id": Uuid::new_v4(),
                "customer_email": "raw.pii.leak@example.com"
            }),
            attempts: 0,
            max_attempts: 5,
            occurred_at: Utc::now(),
        };
        assert!(matches!(
            dispatcher.handle_event(&poisoned),
            Err(EventHandlerError::Poison(_))
        ));

        let minimized = OutboxEventRecord {
            payload: serde_json::json!({
                "dsar_request_id": Uuid::new_v4(),
                "subject_email_sha256": "deadbeef"
            }),
            ..poisoned
        };
        assert!(dispatcher.handle_event(&minimized).is_ok());
    }
}
