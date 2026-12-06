//! `ferqora-extension` — Layer 2 (`L2`) out-of-process extension app registry,
//! webhook subscriptions, SSRF-safe DNS-pinned outbound delivery, HMAC-SHA256 signing,
//! and transactional outbox (`FOR UPDATE SKIP LOCKED`, exponential backoff, and DLQ).
//!
//! Ownership (`docs/02-architecture.md` & `docs/04-extensions-themes-ux.md`):
//! - Tables: `installed_apps`, `app_grants`, `webhook_subscriptions`, `outbox_events`,
//!   `webhook_deliveries`, `webhook_delivery_attempts`
//! - Allowed internal crate dependencies: `L0`, `ferqora-store`, `ferqora-identity`

use std::{
    collections::{HashMap, HashSet},
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    str::FromStr,
    sync::Arc,
    time::{Duration as StdDuration, Instant},
};

use bytes::Bytes;
use chrono::{DateTime, Duration, Utc};
use ferqora_foundation::{
    validate_public_egress_ip, DomainError, OutboxEventId, PaginationLimit, RequestId, StoreId,
    UserId,
};
use ferqora_identity::{
    decrypt_webhook_signing_secret, encrypt_webhook_signing_secret, generate_prefixed_token,
    sha256_token_hex, PermissionScope, PrincipalContext,
};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sqlx::{PgPool, Postgres, Transaction};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use url::{Host, Url};
use uuid::Uuid;

pub mod adapters;
pub mod bulk_jobs;
pub mod wasm_sandbox;
pub use wasm_sandbox::*;
pub mod email;
pub use adapters::*;
pub use bulk_jobs::*;
pub use email::*;

type HmacSha256 = Hmac<Sha256>;

pub const EXTENSION_SDK_CONTRACT_MAJOR: u32 = 1;
pub const EXTENSION_SDK_CONTRACT_VERSION: &str = "1.0.0";
pub const WEBHOOK_API_VERSION: &str = "2026-01";
pub const MAX_WEBHOOK_RESPONSE_BODY_BYTES: usize = 65_536;
pub const MAX_WEBHOOK_EXCERPT_CHARS: usize = 512;
pub const DEFAULT_WEBHOOK_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_DNS_TIMEOUT_MS: u64 = 3_000;
pub const MAX_CONSECUTIVE_SUBSCRIPTION_FAILURES: i32 = 10;

pub const ALLOWED_WEBHOOK_EVENT_TYPES: &[&str] = &[
    "product.published.v1",
    "order.placed.v1",
    "payment.captured.v1",
    "fulfillment.created.v1",
    "refund.succeeded.v1",
];

const SENSITIVE_PAYLOAD_KEYS: &[&str] = &[
    "password",
    "password_hash",
    "totp_secret",
    "totp_secret_base32",
    "secret_ciphertext",
    "signing_secret",
    "webhook_secret",
    "api_key",
    "access_token",
    "mfa_challenge_token",
    "guest_lookup_token",
    "guest_lookup_token_sha256",
    "card_number",
    "cvv",
    "cvc",
    "private_key",
    "recovery_codes",
];

// =============================================================================
// 1. TRANSACTIONAL OUTBOX (PHASE 1 — PRESERVED & EXTENDED)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutboxEventRecord {
    pub id: OutboxEventId,
    pub store_id: StoreId,
    pub event_type: String,
    pub aggregate_type: String,
    pub aggregate_id: Uuid,
    pub schema_version: i32,
    pub payload: serde_json::Value,
    pub attempts: i32,
    pub max_attempts: i32,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewOutboxEvent {
    pub store_id: StoreId,
    pub event_type: String,
    pub aggregate_type: String,
    pub aggregate_id: Uuid,
    pub correlation_id: Option<Uuid>,
    pub payload: serde_json::Value,
    pub max_attempts: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxFailureDisposition {
    /// Event scheduled for future retry after `backoff_seconds`.
    RetryScheduled { attempt: i32, backoff_seconds: i64 },
    /// Event exceeded `max_attempts` or encountered a poison error and was moved to the Dead-Letter Queue.
    DeadLettered { attempt: i32 },
}

/// Computes bounded exponential backoff in seconds: $\min(3600,\; 5 \times 2^{\text{attempt}-1})$.
#[must_use]
pub fn compute_exponential_backoff_secs(attempt: i32) -> i64 {
    let exp = u32::try_from((attempt - 1).clamp(0, 12)).unwrap_or(0);
    let delay = 5_i64.saturating_mul(2_i64.saturating_pow(exp));
    delay.min(3600)
}

/// Computes bounded exponential backoff with deterministic per-delivery jitter (up to +20%)
/// to prevent synchronized webhook retry storms (`P4-02-07`).
#[must_use]
pub fn compute_webhook_retry_backoff_secs(attempt: i32, delivery_id: Uuid) -> i64 {
    let base = compute_exponential_backoff_secs(attempt);
    let jitter_max = (base / 5).max(1);
    let jitter_seed = i64::from(u16::from_be_bytes([
        delivery_id.as_bytes()[0],
        delivery_id.as_bytes()[1],
    ]));
    let jitter = jitter_seed % jitter_max;
    (base + jitter).min(3600)
}

pub struct PgOutboxRepository;

impl PgOutboxRepository {
    /// Enqueues an outbox event inside the caller's ACID transaction.
    pub async fn enqueue_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        event: &NewOutboxEvent,
    ) -> Result<OutboxEventId, DomainError> {
        let id = OutboxEventId::new();
        sqlx::query(
            r#"
            INSERT INTO outbox_events (
                id, store_id, event_type, aggregate_type, aggregate_id,
                correlation_id, payload, max_attempts
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            "#,
        )
        .bind(id.as_uuid())
        .bind(event.store_id.as_uuid())
        .bind(&event.event_type)
        .bind(&event.aggregate_type)
        .bind(event.aggregate_id)
        .bind(event.correlation_id)
        .bind(&event.payload)
        .bind(event.max_attempts.max(1))
        .execute(&mut **tx)
        .await?;

        Ok(id)
    }

    /// Claims up to `batch_size` pending outbox events inside `tx` using `FOR UPDATE SKIP LOCKED`
    /// so multiple concurrent worker processes never double-claim the same row.
    pub async fn claim_batch_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        batch_size: u32,
    ) -> Result<Vec<OutboxEventRecord>, DomainError> {
        type OutboxRowTuple = (
            Uuid,
            Uuid,
            String,
            String,
            Uuid,
            i32,
            serde_json::Value,
            i32,
            i32,
            DateTime<Utc>,
        );
        let rows: Vec<OutboxRowTuple> = sqlx::query_as(
            r#"
            SELECT id, store_id, event_type, aggregate_type, aggregate_id,
                   schema_version, payload, attempts, max_attempts, occurred_at
              FROM outbox_events
             WHERE processed_at IS NULL
               AND dead_lettered_at IS NULL
               AND available_at <= now()
             ORDER BY available_at ASC, occurred_at ASC, id ASC
             LIMIT $1
             FOR UPDATE SKIP LOCKED
            "#,
        )
        .bind(i64::from(batch_size))
        .fetch_all(&mut **tx)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| OutboxEventRecord {
                id: OutboxEventId::from_uuid(r.0),
                store_id: StoreId::from_uuid(r.1),
                event_type: r.2,
                aggregate_type: r.3,
                aggregate_id: r.4,
                schema_version: r.5,
                payload: r.6,
                attempts: r.7,
                max_attempts: r.8,
                occurred_at: r.9,
            })
            .collect())
    }

    pub async fn mark_processed_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        event_id: OutboxEventId,
    ) -> Result<(), DomainError> {
        sqlx::query(
            r#"
            UPDATE outbox_events
               SET attempts = attempts + 1,
                   processed_at = now(),
                   last_error = NULL
             WHERE id = $1
            "#,
        )
        .bind(event_id.as_uuid())
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Records a processing failure, either scheduling an exponential-backoff retry or moving
    /// the event to the Dead-Letter Queue (`dead_lettered_at = now()`) when `attempts + 1 >= max_attempts`
    /// or `is_poison` is true.
    pub async fn record_failure_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        event: &OutboxEventRecord,
        error_msg: &str,
        is_poison: bool,
    ) -> Result<OutboxFailureDisposition, DomainError> {
        let next_attempt = event.attempts + 1;
        if is_poison || next_attempt >= event.max_attempts {
            sqlx::query(
                r#"
                UPDATE outbox_events
                   SET attempts = $1,
                       dead_lettered_at = now(),
                       last_error = $2
                 WHERE id = $3
                "#,
            )
            .bind(next_attempt)
            .bind(error_msg)
            .bind(event.id.as_uuid())
            .execute(&mut **tx)
            .await?;

            Ok(OutboxFailureDisposition::DeadLettered {
                attempt: next_attempt,
            })
        } else {
            let backoff_secs = compute_exponential_backoff_secs(next_attempt);
            sqlx::query(
                r#"
                UPDATE outbox_events
                   SET attempts = $1,
                       available_at = now() + ($2 || ' seconds')::interval,
                       last_error = $3
                 WHERE id = $4
                "#,
            )
            .bind(next_attempt)
            .bind(backoff_secs.to_string())
            .bind(error_msg)
            .bind(event.id.as_uuid())
            .execute(&mut **tx)
            .await?;

            Ok(OutboxFailureDisposition::RetryScheduled {
                attempt: next_attempt,
                backoff_seconds: backoff_secs,
            })
        }
    }

    pub async fn replay_dead_letter_event(
        pool: &PgPool,
        store_id: StoreId,
        event_id: OutboxEventId,
    ) -> Result<bool, DomainError> {
        let res = sqlx::query(
            r#"
            UPDATE outbox_events
               SET dead_lettered_at = NULL,
                   attempts = 0,
                   available_at = now(),
                   last_error = NULL
             WHERE store_id = $1 AND id = $2 AND dead_lettered_at IS NOT NULL
            "#,
        )
        .bind(store_id.as_uuid())
        .bind(event_id.as_uuid())
        .execute(pool)
        .await?;

        Ok(res.rows_affected() == 1)
    }
}

// =============================================================================
// 2. EXTENSION APP DOMAIN & REGISTRY (P4-02-03 & P4-02-04)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppInstallationStatus {
    Active,
    Disabled,
    Revoked,
}

impl AppInstallationStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
            Self::Revoked => "revoked",
        }
    }
}

impl FromStr for AppInstallationStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "active" => Ok(Self::Active),
            "disabled" => Ok(Self::Disabled),
            "revoked" => Ok(Self::Revoked),
            other => Err(DomainError::Validation {
                code: "INVALID_APP_STATUS",
                message: format!("Invalid app installation status: '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct AppVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl AppVersion {
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim().trim_start_matches('v');
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() != 3 {
            return Err(DomainError::Validation {
                code: "INVALID_APP_VERSION",
                message: format!("App version '{raw}' must use MAJOR.MINOR.PATCH"),
            });
        }
        let major = parts[0]
            .parse::<u32>()
            .map_err(|_| DomainError::Validation {
                code: "INVALID_APP_VERSION",
                message: format!("Invalid major version in '{raw}'"),
            })?;
        let minor = parts[1]
            .parse::<u32>()
            .map_err(|_| DomainError::Validation {
                code: "INVALID_APP_VERSION",
                message: format!("Invalid minor version in '{raw}'"),
            })?;
        let patch = parts[2]
            .parse::<u32>()
            .map_err(|_| DomainError::Validation {
                code: "INVALID_APP_VERSION",
                message: format!("Invalid patch version in '{raw}'"),
            })?;
        Ok(Self {
            major,
            minor,
            patch,
        })
    }

    pub fn validate_sdk_constraint(constraint: &str) -> Result<(), DomainError> {
        let c = constraint.trim();
        if c == "*" || c.is_empty() {
            return Err(DomainError::Validation {
                code: "UNSUPPORTED_SDK_CONSTRAINT",
                message: "Wildcard or empty sdk_constraint is forbidden; pin to ^1.0.0".to_string(),
            });
        }
        let stripped = c.trim_start_matches('^').trim_start_matches('~');
        let parsed = Self::parse(stripped)?;
        if parsed.major != EXTENSION_SDK_CONTRACT_MAJOR {
            return Err(DomainError::Validation {
                code: "UNSUPPORTED_SDK_CONSTRAINT",
                message: format!(
                    "App sdk_constraint '{constraint}' is incompatible with FERQORA Extension SDK v{EXTENSION_SDK_CONTRACT_VERSION}"
                ),
            });
        }
        Ok(())
    }
}

pub type AppScope = PermissionScope;
pub type AppPermission = PermissionScope;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppManifest {
    pub app_identifier: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub version: String,
    #[serde(default = "default_publisher")]
    pub publisher: String,
    pub sdk_constraint: String,
    pub permissions: Vec<String>,
    #[serde(default)]
    pub supported_events: Vec<String>,
    #[serde(default)]
    pub admin_extensions: Vec<serde_json::Value>,
    #[serde(default)]
    pub theme_extensions: Vec<serde_json::Value>,
}

fn default_publisher() -> String {
    "Merchant First-Party".to_string()
}

pub type InstallAppInput = AppManifest;
pub type ExtensionApp = InstalledAppView;
pub type StoreAppInstallation = InstalledAppView;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledAppView {
    pub id: Uuid,
    pub store_id: StoreId,
    pub app_identifier: String,
    pub name: String,
    pub description: String,
    pub version: String,
    pub publisher: String,
    pub sdk_constraint: String,
    pub status: AppInstallationStatus,
    pub permissions: Vec<String>,
    pub supported_events: Vec<String>,
    pub secret_key_version: i16,
    pub installed_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
    /// One-time integration API key revealed ONLY on initial installation (`POST /api/v1/admin/apps`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// One-time webhook signing secret revealed ONLY on initial installation (`POST /api/v1/admin/apps`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook_signing_secret: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppLifecycleEvent {
    pub app_id: Uuid,
    pub store_id: StoreId,
    pub action: String,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct ValidatedAppManifest {
    pub app_identifier: String,
    pub name: String,
    pub description: String,
    pub version: String,
    pub publisher: String,
    pub sdk_constraint: String,
    pub scopes: Vec<PermissionScope>,
    pub supported_events: Vec<String>,
}

/// Strictly validates an extension app manifest (`P4-02-03`):
/// - Enforces safe app identifier format, SemVer version, and FERQORA SDK v1.x compatibility.
/// - Enforces least privilege: every requested scope must be in `PermissionScope::allowed_for_extension_app()`.
/// - Rejects arbitrary code/script fields and disallowed webhook event types.
pub fn validate_app_manifest(manifest: &AppManifest) -> Result<ValidatedAppManifest, DomainError> {
    let app_id = manifest.app_identifier.trim();
    if !(3..=100).contains(&app_id.len())
        || !app_id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.' || b == b'-'
        })
    {
        return Err(DomainError::Validation {
            code: "INVALID_APP_IDENTIFIER",
            message: "app_identifier must match ^[a-z0-9_.-]{3,100}$".to_string(),
        });
    }

    let name = manifest.name.trim();
    if name.is_empty() || name.len() > 120 || name.contains('<') || name.contains('>') {
        return Err(DomainError::Validation {
            code: "INVALID_APP_NAME",
            message: "App name must be 1..=120 characters without HTML markup".to_string(),
        });
    }

    let description = manifest.description.trim();
    if description.len() > 500 || description.to_ascii_lowercase().contains("<script") {
        return Err(DomainError::Validation {
            code: "INVALID_APP_DESCRIPTION",
            message: "App description must be <= 500 characters without executable markup"
                .to_string(),
        });
    }

    let publisher = manifest.publisher.trim();
    if publisher.is_empty() || publisher.len() > 120 {
        return Err(DomainError::Validation {
            code: "INVALID_APP_PUBLISHER",
            message: "App publisher must be 1..=120 characters".to_string(),
        });
    }

    let _ = AppVersion::parse(&manifest.version)?;
    AppVersion::validate_sdk_constraint(&manifest.sdk_constraint)?;

    if manifest.permissions.is_empty() {
        return Err(DomainError::Validation {
            code: "EMPTY_APP_PERMISSIONS",
            message: "At least one explicit least-privilege permission scope is required"
                .to_string(),
        });
    }

    let mut seen_scopes = HashSet::new();
    let mut scopes = Vec::with_capacity(manifest.permissions.len());
    for raw_scope in &manifest.permissions {
        let scope =
            PermissionScope::from_str(raw_scope.trim()).map_err(|_| DomainError::Validation {
                code: "UNDECLARED_OR_UNKNOWN_APP_SCOPE",
                message: format!("Unknown or undeclared app permission scope: '{raw_scope}'"),
            })?;
        if !scope.allowed_for_extension_app() {
            return Err(DomainError::Forbidden {
                code: "SCOPE_FORBIDDEN_FOR_EXTENSION_APP",
                message: format!(
                    "Privileged scope '{}' cannot be granted to an extension app",
                    scope.as_str()
                ),
            });
        }
        if seen_scopes.insert(scope) {
            scopes.push(scope);
        }
    }

    let mut seen_events = HashSet::new();
    let mut supported_events = Vec::new();
    for raw_ev in &manifest.supported_events {
        let ev = raw_ev.trim();
        if !ALLOWED_WEBHOOK_EVENT_TYPES.contains(&ev) {
            return Err(DomainError::Validation {
                code: "UNSUPPORTED_WEBHOOK_EVENT_TYPE",
                message: format!("Unsupported webhook event type in app manifest: '{ev}'"),
            });
        }
        if seen_events.insert(ev.to_string()) {
            supported_events.push(ev.to_string());
        }
    }

    Ok(ValidatedAppManifest {
        app_identifier: app_id.to_string(),
        name: name.to_string(),
        description: description.to_string(),
        version: manifest.version.trim().to_string(),
        publisher: publisher.to_string(),
        sdk_constraint: manifest.sdk_constraint.trim().to_string(),
        scopes,
        supported_events,
    })
}

pub struct PgExtensionAppRepository;

impl PgExtensionAppRepository {
    /// Installs an out-of-process extension app in `tx` (`POST /api/v1/admin/apps`),
    /// encrypting its webhook signing secret at rest with `FQMF2` AEAD and issuing a bound
    /// scoped integration API key stored only as `key_sha256` in `api_keys`.
    #[allow(clippy::too_many_arguments)]
    pub async fn install_app_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_user_id: UserId,
        request_id: RequestId,
        master_key: &[u8],
        key_version: u16,
        input: &InstallAppInput,
    ) -> Result<InstalledAppView, DomainError> {
        let validated = validate_app_manifest(input)?;

        let duplicate: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM installed_apps WHERE store_id = $1 AND app_identifier = $2",
        )
        .bind(scope.store_id().as_uuid())
        .bind(&validated.app_identifier)
        .fetch_optional(&mut **tx)
        .await?;
        if duplicate.is_some() {
            return Err(DomainError::Conflict {
                code: "APP_ALREADY_INSTALLED",
                message: format!(
                    "Extension app '{}' is already installed for this store",
                    validated.app_identifier
                ),
            });
        }

        let app_id = Uuid::new_v4();
        let raw_webhook_secret = generate_prefixed_token("whsec_");
        let encrypted_secret = encrypt_webhook_signing_secret(
            master_key,
            key_version,
            scope.store_id(),
            app_id,
            raw_webhook_secret.as_bytes(),
        )?;

        let raw_api_key = generate_prefixed_token("int_app_");
        let api_key_prefix: String = raw_api_key.chars().take(12).collect();
        let api_key_hash = sha256_token_hex(&raw_api_key);
        let api_key_id = Uuid::new_v4();
        let scope_strs: Vec<String> = validated
            .scopes
            .iter()
            .map(|s| s.as_str().to_string())
            .collect();
        let manifest_json = serde_json::to_value(input).unwrap_or_else(|_| serde_json::json!({}));
        let admin_ext_json =
            serde_json::to_value(&input.admin_extensions).unwrap_or_else(|_| serde_json::json!([]));
        let theme_ext_json =
            serde_json::to_value(&input.theme_extensions).unwrap_or_else(|_| serde_json::json!([]));
        let now = Utc::now();

        sqlx::query(
            r#"
            INSERT INTO installed_apps (
                id, store_id, app_identifier, name, description, version, publisher,
                sdk_constraint, webhook_secret_ciphertext, secret_encryption_format,
                secret_key_version, status, installed_by, installed_at,
                manifest_json, supported_events, admin_extensions_json, theme_extensions_json
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'FQMF2', $10, 'active', $11, $12, $13, $14, $15, $16)
            "#,
        )
        .bind(app_id)
        .bind(scope.store_id().as_uuid())
        .bind(&validated.app_identifier)
        .bind(&validated.name)
        .bind(&validated.description)
        .bind(&validated.version)
        .bind(&validated.publisher)
        .bind(&validated.sdk_constraint)
        .bind(&encrypted_secret)
        .bind(i16::try_from(key_version).unwrap_or(1))
        .bind(actor_user_id.as_uuid())
        .bind(now)
        .bind(&manifest_json)
        .bind(&validated.supported_events)
        .bind(&admin_ext_json)
        .bind(&theme_ext_json)
        .execute(&mut **tx)
        .await?;

        for scope_str in &scope_strs {
            sqlx::query(
                r#"
                INSERT INTO app_grants (store_id, installed_app_id, permission_scope)
                VALUES ($1, $2, $3)
                "#,
            )
            .bind(scope.store_id().as_uuid())
            .bind(app_id)
            .bind(scope_str)
            .execute(&mut **tx)
            .await?;
        }

        sqlx::query(
            r#"
            INSERT INTO api_keys (
                id, store_id, name, key_prefix, key_sha256, key_type, scopes, installed_app_id
            ) VALUES ($1, $2, $3, $4, $5, 'integration_scoped', $6, $7)
            "#,
        )
        .bind(api_key_id)
        .bind(scope.store_id().as_uuid())
        .bind(format!("App: {}", validated.name))
        .bind(api_key_prefix)
        .bind(api_key_hash)
        .bind(&scope_strs)
        .bind(app_id)
        .execute(&mut **tx)
        .await?;

        sqlx::query("UPDATE installed_apps SET api_key_id = $1 WHERE store_id = $2 AND id = $3")
            .bind(api_key_id)
            .bind(scope.store_id().as_uuid())
            .bind(app_id)
            .execute(&mut **tx)
            .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_user_id.to_string(),
                action: "app.installed".to_string(),
                target_type: "installed_app".to_string(),
                target_id: app_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "app_identifier": validated.app_identifier,
                    "version": validated.version,
                    "permissions": scope_strs,
                    "supported_events": validated.supported_events,
                    "encryption_format": "FQMF2"
                }),
            },
        )
        .await?;

        Ok(InstalledAppView {
            id: app_id,
            store_id: scope.store_id(),
            app_identifier: validated.app_identifier,
            name: validated.name,
            description: validated.description,
            version: validated.version,
            publisher: validated.publisher,
            sdk_constraint: validated.sdk_constraint,
            status: AppInstallationStatus::Active,
            permissions: scope_strs,
            supported_events: validated.supported_events,
            secret_key_version: i16::try_from(key_version).unwrap_or(1),
            installed_at: now,
            revoked_at: None,
            api_key: Some(raw_api_key),
            webhook_signing_secret: Some(raw_webhook_secret),
        })
    }

    /// Lists store-scoped installed extension apps (`GET /api/v1/admin/apps`).
    /// Never exposes signing secrets, API keys, or ciphertexts.
    pub async fn list_installed_apps(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: PaginationLimit,
    ) -> Result<Vec<InstalledAppView>, DomainError> {
        type AppRow = (
            Uuid,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            Vec<String>,
            i16,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
        );
        let rows: Vec<AppRow> = sqlx::query_as(
            r#"
            SELECT id, app_identifier, name, description, version, publisher,
                   sdk_constraint, status, supported_events, secret_key_version,
                   installed_at, revoked_at
              FROM installed_apps
             WHERE store_id = $1
             ORDER BY installed_at DESC, id ASC
             LIMIT $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(limit.get())
        .fetch_all(pool)
        .await?;

        if rows.is_empty() {
            return Ok(Vec::new());
        }

        let app_ids: Vec<Uuid> = rows.iter().map(|r| r.0).collect();
        let grant_rows: Vec<(Uuid, String)> = sqlx::query_as(
            r#"
            SELECT installed_app_id, permission_scope
              FROM app_grants
             WHERE store_id = $1 AND installed_app_id = ANY($2)
             ORDER BY permission_scope ASC
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(&app_ids)
        .fetch_all(pool)
        .await?;

        let mut grants_map: HashMap<Uuid, Vec<String>> = HashMap::new();
        for (aid, perm) in grant_rows {
            grants_map.entry(aid).or_default().push(perm);
        }

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(InstalledAppView {
                id: r.0,
                store_id: scope.store_id(),
                app_identifier: r.1,
                name: r.2,
                description: r.3,
                version: r.4,
                publisher: r.5,
                sdk_constraint: r.6,
                status: AppInstallationStatus::from_str(&r.7)?,
                permissions: grants_map.remove(&r.0).unwrap_or_default(),
                supported_events: r.8,
                secret_key_version: r.9,
                installed_at: r.10,
                revoked_at: r.11,
                api_key: None,
                webhook_signing_secret: None,
            });
        }
        Ok(out)
    }

    /// Transitions an installed app between `active`, `disabled`, and `revoked` (uninstalled).
    /// Disabling or revoking immediately blocks API key auth; revoking permanently revokes linked
    /// `api_keys` and deactivates linked `webhook_subscriptions`.
    pub async fn set_app_status(
        pool: &PgPool,
        scope: StoreScopeGuard,
        app_id: Uuid,
        new_status: AppInstallationStatus,
        actor_user_id: UserId,
        request_id: RequestId,
    ) -> Result<InstalledAppView, DomainError> {
        let mut tx = pool.begin().await?;
        let current: Option<(String,)> = sqlx::query_as(
            "SELECT status FROM installed_apps WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(scope.store_id().as_uuid())
        .bind(app_id)
        .fetch_optional(&mut *tx)
        .await?;

        let (cur_str,) = current.ok_or_else(|| DomainError::NotFound {
            code: "INSTALLED_APP_NOT_FOUND",
            message: format!("Installed app '{app_id}' not found in store scope"),
        })?;
        let cur = AppInstallationStatus::from_str(&cur_str)?;
        if cur == AppInstallationStatus::Revoked && new_status != AppInstallationStatus::Revoked {
            return Err(DomainError::Conflict {
                code: "APP_ALREADY_REVOKED",
                message: "A revoked/uninstalled app cannot be re-enabled".to_string(),
            });
        }

        let now = Utc::now();
        let revoked_at = if new_status == AppInstallationStatus::Revoked {
            Some(now)
        } else {
            None
        };

        sqlx::query(
            r#"
            UPDATE installed_apps
               SET status = $1,
                   revoked_at = COALESCE($2, revoked_at),
                   updated_at = $3
             WHERE store_id = $4 AND id = $5
            "#,
        )
        .bind(new_status.as_str())
        .bind(revoked_at)
        .bind(now)
        .bind(scope.store_id().as_uuid())
        .bind(app_id)
        .execute(&mut *tx)
        .await?;

        if new_status == AppInstallationStatus::Revoked {
            sqlx::query(
                "UPDATE api_keys SET revoked_at = $1 WHERE store_id = $2 AND installed_app_id = $3 AND revoked_at IS NULL",
            )
            .bind(now)
            .bind(scope.store_id().as_uuid())
            .bind(app_id)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                "UPDATE webhook_subscriptions SET active = false, updated_at = $1 WHERE store_id = $2 AND installed_app_id = $3",
            )
            .bind(now)
            .bind(scope.store_id().as_uuid())
            .bind(app_id)
            .execute(&mut *tx)
            .await?;
        }

        let action = match new_status {
            AppInstallationStatus::Active => "app.enabled",
            AppInstallationStatus::Disabled => "app.disabled",
            AppInstallationStatus::Revoked => "app.revoked",
        };
        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_user_id.to_string(),
                action: action.to_string(),
                target_type: "installed_app".to_string(),
                target_id: app_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "previous_status": cur.as_str(),
                    "new_status": new_status.as_str()
                }),
            },
        )
        .await?;

        tx.commit().await?;

        let all = Self::list_installed_apps(pool, scope, PaginationLimit::new(Some(100))?).await?;
        all.into_iter()
            .find(|a| a.id == app_id)
            .ok_or_else(|| DomainError::NotFound {
                code: "INSTALLED_APP_NOT_FOUND",
                message: format!("Installed app '{app_id}' not found"),
            })
    }
}

// =============================================================================
// 3. SSRF-SAFE ENDPOINT VALIDATION & DNS-PINNED RESOLUTION (P4-02-06)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedWebhookTarget {
    pub normalized_url: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub literal_ip: Option<IpAddr>,
}

/// Strictly validates an untrusted webhook target URL (`P4-02-06`):
/// - HTTPS only (rejects http, file, ftp, gopher, data, etc.)
/// - Rejects userinfo (`user:pass@host`)
/// - Rejects localhost, `.localhost`, `.local`, `.internal`, and cloud metadata hostnames
/// - Restricts outbound port to `443`
/// - Rejects any loopback, private IPv4/IPv6, link-local, CGNAT, multicast, reserved, or metadata IP literal.
pub fn validate_webhook_target_url(raw_url: &str) -> Result<ValidatedWebhookTarget, DomainError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(char::is_control) {
        return Err(DomainError::Validation {
            code: "INVALID_WEBHOOK_URL",
            message: "Webhook target_url must be a valid non-empty HTTPS URL (<= 2048 chars)"
                .to_string(),
        });
    }

    let parsed = Url::parse(trimmed).map_err(|_| DomainError::Validation {
        code: "INVALID_WEBHOOK_URL",
        message: "Webhook target_url is not a valid URL".to_string(),
    })?;

    if parsed.scheme() != "https" {
        return Err(DomainError::Validation {
            code: "UNSUPPORTED_WEBHOOK_SCHEME",
            message: format!(
                "Webhook target_url scheme '{}' is forbidden; only 'https' is permitted",
                parsed.scheme()
            ),
        });
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DomainError::Validation {
            code: "WEBHOOK_URL_USERINFO_FORBIDDEN",
            message: "Webhook target_url must not contain userinfo credentials".to_string(),
        });
    }

    let port = parsed.port_or_known_default().unwrap_or(443);
    if port != 443 {
        return Err(DomainError::Validation {
            code: "DISALLOWED_WEBHOOK_PORT",
            message: format!(
                "Webhook outbound port {port} is disallowed; only port 443 is allowed"
            ),
        });
    }

    let host_parsed = parsed.host().ok_or_else(|| DomainError::Validation {
        code: "MISSING_WEBHOOK_HOST",
        message: "Webhook target_url must contain a valid hostname".to_string(),
    })?;

    let (host_str, literal_ip) = match host_parsed {
        Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if lower.is_empty()
                || lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
                || lower == "metadata.google.internal"
                || lower == "metadata.goog"
                || lower == "instance-data"
                || !lower.contains('.')
            {
                return Err(DomainError::Validation {
                    code: "SSRF_FORBIDDEN_HOST",
                    message: format!("Webhook host '{domain}' is forbidden by SSRF policy"),
                });
            }
            (lower, None)
        }
        Host::Ipv4(v4) => {
            let ip = IpAddr::V4(v4);
            validate_public_egress_ip(ip)?;
            (v4.to_string(), Some(ip))
        }
        Host::Ipv6(v6) => {
            let ip = IpAddr::V6(v6);
            validate_public_egress_ip(ip)?;
            (format!("[{v6}]"), Some(ip))
        }
    };

    let path_and_query = match parsed.query() {
        Some(q) => format!("{}?{q}", parsed.path()),
        None => parsed.path().to_string(),
    };

    Ok(ValidatedWebhookTarget {
        normalized_url: parsed.to_string(),
        host: host_str,
        port,
        path_and_query,
        literal_ip,
    })
}

/// Async DNS resolver abstraction enabling delivery-time SSRF validation & IP pinning
/// in production (`SystemDnsResolver`) and deterministic adversarial DNS-rebinding tests.
pub trait DnsResolver: Send + Sync {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, DomainError>> + Send + 'a>>;
}

pub struct SystemDnsResolver;

impl DnsResolver for SystemDnsResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, DomainError>> + Send + 'a>> {
        Box::pin(async move {
            let lookup = tokio::time::timeout(
                StdDuration::from_millis(DEFAULT_DNS_TIMEOUT_MS),
                tokio::net::lookup_host((host, port)),
            )
            .await
            .map_err(|_| DomainError::Validation {
                code: "DNS_RESOLUTION_TIMEOUT",
                message: format!("DNS resolution timed out for host '{host}'"),
            })?
            .map_err(|e| DomainError::Validation {
                code: "DNS_RESOLUTION_FAILED",
                message: format!("DNS resolution failed for host '{host}': {e}"),
            })?;

            let ips: Vec<IpAddr> = lookup.map(|sa| sa.ip()).collect();
            Ok(ips)
        })
    }
}

/// Resolves `raw_url` at delivery time, validates EVERY resolved A and AAAA address against
/// `validate_public_egress_ip` (rejecting mixed public/private DNS and DNS rebinding), and returns
/// the pinned `SocketAddr` for direct connection without a second DNS lookup (`P4-02-06`).
pub async fn resolve_and_validate_pinned_endpoint(
    raw_url: &str,
    resolver: &dyn DnsResolver,
) -> Result<(ValidatedWebhookTarget, SocketAddr), DomainError> {
    let target = validate_webhook_target_url(raw_url)?;
    if let Some(ip) = target.literal_ip {
        validate_public_egress_ip(ip)?;
        return Ok((target.clone(), SocketAddr::new(ip, target.port)));
    }

    let resolved_ips = resolver.resolve(&target.host, target.port).await?;
    if resolved_ips.is_empty() {
        return Err(DomainError::Validation {
            code: "DNS_RESOLUTION_EMPTY",
            message: format!("DNS resolution returned no addresses for '{}'", target.host),
        });
    }

    // Reject the entire delivery if ANY resolved A/AAAA address is private, loopback, link-local, or reserved
    for &ip in &resolved_ips {
        validate_public_egress_ip(ip)?;
    }

    let pinned_ip = resolved_ips[0];
    Ok((target.clone(), SocketAddr::new(pinned_ip, target.port)))
}

// =============================================================================
// 4. WEBHOOK SUBSCRIPTION DOMAIN, SIGNING & ENVELOPE (P4-02-05, P4-02-07, P4-02-08)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WebhookEventType {
    ProductPublishedV1,
    OrderPlacedV1,
    PaymentCapturedV1,
    FulfillmentCreatedV1,
    RefundSucceededV1,
}

impl WebhookEventType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProductPublishedV1 => "product.published.v1",
            Self::OrderPlacedV1 => "order.placed.v1",
            Self::PaymentCapturedV1 => "payment.captured.v1",
            Self::FulfillmentCreatedV1 => "fulfillment.created.v1",
            Self::RefundSucceededV1 => "refund.succeeded.v1",
        }
    }
}

impl FromStr for WebhookEventType {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "product.published.v1" => Ok(Self::ProductPublishedV1),
            "order.placed.v1" => Ok(Self::OrderPlacedV1),
            "payment.captured.v1" => Ok(Self::PaymentCapturedV1),
            "fulfillment.created.v1" => Ok(Self::FulfillmentCreatedV1),
            "refund.succeeded.v1" => Ok(Self::RefundSucceededV1),
            other => Err(DomainError::Validation {
                code: "UNSUPPORTED_WEBHOOK_EVENT_TYPE",
                message: format!("Webhook event type '{other}' is not in the allowlist"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookDeliveryStatus {
    Pending,
    Processing,
    Succeeded,
    Retrying,
    Failed,
    DeadLettered,
}

impl WebhookDeliveryStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Processing => "processing",
            Self::Succeeded => "succeeded",
            Self::Retrying => "retrying",
            Self::Failed => "failed",
            Self::DeadLettered => "dead_lettered",
        }
    }
}

impl FromStr for WebhookDeliveryStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "processing" => Ok(Self::Processing),
            "succeeded" => Ok(Self::Succeeded),
            "retrying" => Ok(Self::Retrying),
            "failed" => Ok(Self::Failed),
            "dead_lettered" => Ok(Self::DeadLettered),
            other => Err(DomainError::Validation {
                code: "INVALID_DELIVERY_STATUS",
                message: format!("Invalid webhook delivery status: '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookRetryPolicy {
    pub max_attempts: i16,
    pub max_delivery_age_secs: i64,
    pub request_timeout_ms: u64,
    pub max_response_body_bytes: usize,
    pub suspend_after_consecutive_failures: i32,
}

impl Default for WebhookRetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 6,
            max_delivery_age_secs: 86_400,
            request_timeout_ms: DEFAULT_WEBHOOK_TIMEOUT_MS,
            max_response_body_bytes: MAX_WEBHOOK_RESPONSE_BODY_BYTES,
            suspend_after_consecutive_failures: MAX_CONSECUTIVE_SUBSCRIPTION_FAILURES,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookSigningSecret {
    pub key_version: i16,
    pub format: String,
    pub rotated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookEndpointVerification {
    pub verified: bool,
    pub verified_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateWebhookSubscriptionInput {
    pub event_type: String,
    pub target_url: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookSubscription {
    pub id: Uuid,
    pub store_id: StoreId,
    pub installed_app_id: Uuid,
    pub event_type: String,
    pub target_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub active: bool,
    pub secret_key_version: i16,
    pub consecutive_failures: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_delivery_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_delivery_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suspended_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    /// Revealed ONLY ONCE upon subscription creation or secret rotation (`P4-02-05`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_secret: Option<String>,
    /// One-time verification challenge token revealed ONLY on creation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_challenge: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookEventEnvelope {
    pub event_id: Uuid,
    pub event_type: String,
    pub api_version: String,
    pub created_at: DateTime<Utc>,
    pub store_id: StoreId,
    pub resource_type: String,
    pub resource_id: Uuid,
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookDelivery {
    pub id: Uuid,
    pub store_id: StoreId,
    pub subscription_id: Uuid,
    pub outbox_event_id: OutboxEventId,
    pub event_type: String,
    pub status: WebhookDeliveryStatus,
    pub attempt_count: i16,
    pub max_attempts: i16,
    pub next_retry_at: DateTime<Utc>,
    pub last_http_status: Option<i16>,
    pub last_error: Option<String>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub dead_lettered_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookDeliveryAttempt {
    pub id: Uuid,
    pub delivery_id: Option<Uuid>,
    pub subscription_id: Uuid,
    pub outbox_event_id: OutboxEventId,
    pub attempt_number: i16,
    pub response_status: Option<i16>,
    pub duration_ms: Option<i32>,
    pub retryable: bool,
    pub error_message: Option<String>,
    pub response_body_excerpt: Option<String>,
    pub attempted_at: DateTime<Utc>,
}

fn scrub_sensitive_json(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if SENSITIVE_PAYLOAD_KEYS.iter().any(|forbidden| {
                    lower == *forbidden || lower.contains("secret") || lower.contains("password")
                }) {
                    continue;
                }
                out.insert(k.clone(), scrub_sensitive_json(v));
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(scrub_sensitive_json).collect())
        }
        other => other.clone(),
    }
}

/// Builds the versioned, sanitized public webhook event envelope (`P4-02-07`) with stable `event_id`.
#[must_use]
pub fn build_sanitized_webhook_envelope(event: &OutboxEventRecord) -> WebhookEventEnvelope {
    WebhookEventEnvelope {
        event_id: event.id.as_uuid(),
        event_type: event.event_type.clone(),
        api_version: WEBHOOK_API_VERSION.to_string(),
        created_at: event.occurred_at,
        store_id: event.store_id,
        resource_type: event.aggregate_type.clone(),
        resource_id: event.aggregate_id,
        data: scrub_sensitive_json(&event.payload),
    }
}

fn compute_webhook_hmac_hex(secret: &[u8], timestamp_secs: i64, raw_body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(timestamp_secs.to_string().as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    hex::encode(mac.finalize().into_bytes())
}

/// Computes the versioned `X-Ferqora-Signature` header (`t=<ts>,v1=<hex>[,v1=<prev_hex>],kv=<kv>`)
/// over the exact raw request body bytes (`P4-02-07`). Supports dual signatures during secret rotation!
#[must_use]
pub fn sign_webhook_payload_header(
    primary_secret: &[u8],
    previous_secret: Option<&[u8]>,
    timestamp_secs: i64,
    key_version: u16,
    raw_body: &[u8],
) -> String {
    let sig_primary = compute_webhook_hmac_hex(primary_secret, timestamp_secs, raw_body);
    if let Some(prev) = previous_secret {
        let sig_prev = compute_webhook_hmac_hex(prev, timestamp_secs, raw_body);
        format!("t={timestamp_secs},v1={sig_primary},v1={sig_prev},kv={key_version}")
    } else {
        format!("t={timestamp_secs},v1={sig_primary},kv={key_version}")
    }
}

/// Reference receiving-side constant-time signature verification (`P4-02-07`) with timestamp
/// replay tolerance and multi-secret rotation compatibility.
pub fn verify_ferqora_webhook_signature(
    candidate_secrets: &[&[u8]],
    signature_header: &str,
    raw_body: &[u8],
    now_secs: i64,
    max_skew_secs: i64,
) -> Result<i64, DomainError> {
    let mut ts_opt: Option<i64> = None;
    let mut v1_sigs: Vec<Vec<u8>> = Vec::new();

    for part in signature_header.split(',') {
        let part = part.trim();
        if let Some(t_str) = part.strip_prefix("t=") {
            ts_opt = t_str.parse::<i64>().ok();
        } else if let Some(sig_hex) = part.strip_prefix("v1=") {
            if let Ok(bytes) = hex::decode(sig_hex) {
                if bytes.len() == 32 {
                    v1_sigs.push(bytes);
                }
            }
        }
    }

    let ts = ts_opt.ok_or(DomainError::WebhookSignatureInvalid)?;
    if (now_secs - ts).abs() > max_skew_secs {
        return Err(DomainError::WebhookTimestampExpired);
    }
    if v1_sigs.is_empty() || candidate_secrets.is_empty() {
        return Err(DomainError::WebhookSignatureInvalid);
    }

    for secret in candidate_secrets {
        let expected_hex = compute_webhook_hmac_hex(secret, ts, raw_body);
        let expected_bytes = hex::decode(expected_hex).unwrap_or_default();
        for provided in &v1_sigs {
            if bool::from(expected_bytes.as_slice().ct_eq(provided.as_slice())) {
                return Ok(ts);
            }
        }
    }

    Err(DomainError::WebhookSignatureInvalid)
}

/// Redacts any secret-bearing excerpts before storing diagnostics in `webhook_delivery_attempts`.
#[must_use]
pub fn sanitize_response_excerpt(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    let truncated: String = text
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(MAX_WEBHOOK_EXCERPT_CHARS)
        .collect();
    if truncated.to_ascii_lowercase().contains("whsec_")
        || truncated.to_ascii_lowercase().contains("bearer ")
        || truncated
            .to_ascii_lowercase()
            .contains("x-ferqora-signature")
    {
        "[REDACTED_SENSITIVE_RESPONSE]".to_string()
    } else {
        truncated
    }
}

pub struct PgWebhookRepository;

impl PgWebhookRepository {
    /// Resolves the `installed_apps.id` associated with an authenticated `PrincipalContext::IntegrationApp`.
    /// For standalone integration API keys created before app installation, binds a store-scoped system
    /// integration app record inside `tx` so referential integrity and app-level isolation always hold.
    pub async fn resolve_or_bind_app_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        principal: &PrincipalContext,
        master_key: &[u8],
        key_version: u16,
    ) -> Result<Uuid, DomainError> {
        let (app_or_key_id, store_id) = match principal {
            PrincipalContext::IntegrationApp {
                app_or_key_id,
                store_id,
                ..
            } => (*app_or_key_id, *store_id),
            _ => {
                return Err(DomainError::Forbidden {
                    code: "INTEGRATION_TOKEN_REQUIRED",
                    message: "Endpoint requires an authenticated integration token".to_string(),
                });
            }
        };

        // Check if app_or_key_id is already an active installed_apps row in this store
        let existing_app: Option<(Uuid, String)> =
            sqlx::query_as("SELECT id, status FROM installed_apps WHERE store_id = $1 AND id = $2")
                .bind(store_id.as_uuid())
                .bind(app_or_key_id)
                .fetch_optional(&mut **tx)
                .await?;

        if let Some((aid, status)) = existing_app {
            if status != "active" {
                return Err(DomainError::Forbidden {
                    code: "APP_INSTALLATION_NOT_ACTIVE",
                    message: "Extension app installation is disabled or revoked".to_string(),
                });
            }
            return Ok(aid);
        }

        // Otherwise check if this standalone api_keys row already has an installed_app_id
        let key_row: Option<(Option<Uuid>, String)> = sqlx::query_as(
            "SELECT installed_app_id, name FROM api_keys WHERE store_id = $1 AND id = $2 AND revoked_at IS NULL",
        )
        .bind(store_id.as_uuid())
        .bind(app_or_key_id)
        .fetch_optional(&mut **tx)
        .await?;

        let (linked_app_opt, key_name) = key_row.ok_or_else(|| DomainError::Unauthorized {
            code: "INVALID_INTEGRATION_TOKEN",
            message: "Integration API key not found or revoked".to_string(),
        })?;
        if let Some(aid) = linked_app_opt {
            return Ok(aid);
        }

        let new_app_id = Uuid::new_v4();
        let raw_secret = generate_prefixed_token("whsec_");
        let enc_secret = encrypt_webhook_signing_secret(
            master_key,
            key_version,
            store_id,
            new_app_id,
            raw_secret.as_bytes(),
        )?;
        let ident = format!("key-{}", &app_or_key_id.simple().to_string()[..12]);

        sqlx::query(
            r#"
            INSERT INTO installed_apps (
                id, store_id, app_identifier, name, description, version, publisher,
                sdk_constraint, webhook_secret_ciphertext, secret_encryption_format,
                secret_key_version, status, api_key_id
            ) VALUES ($1, $2, $3, $4, 'Scoped API Key Integration', '1.0.0', 'Merchant First-Party', '^1.0.0', $5, 'FQMF2', $6, 'active', $7)
            "#,
        )
        .bind(new_app_id)
        .bind(store_id.as_uuid())
        .bind(ident)
        .bind(key_name)
        .bind(&enc_secret)
        .bind(i16::try_from(key_version).unwrap_or(1))
        .bind(app_or_key_id)
        .execute(&mut **tx)
        .await?;

        sqlx::query("UPDATE api_keys SET installed_app_id = $1 WHERE store_id = $2 AND id = $3")
            .bind(new_app_id)
            .bind(store_id.as_uuid())
            .bind(app_or_key_id)
            .execute(&mut **tx)
            .await?;

        Ok(new_app_id)
    }

    /// Registers a store-scoped, app-owned HTTPS webhook subscription (`POST /api/v1/integrations/webhooks/subscriptions`),
    /// validating SSRF policy and encrypting the signing secret with `FQMF2` AEAD.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_subscription_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        installed_app_id: Uuid,
        actor_label: &str,
        request_id: RequestId,
        master_key: &[u8],
        key_version: u16,
        input: &CreateWebhookSubscriptionInput,
    ) -> Result<WebhookSubscription, DomainError> {
        let ev = WebhookEventType::from_str(&input.event_type)?;
        let validated_url = validate_webhook_target_url(&input.target_url)?;

        // Check app is active and (if app declared supported_events) event is declared
        let app_row: Option<(String, Vec<String>)> = sqlx::query_as(
            "SELECT status, supported_events FROM installed_apps WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(scope.store_id().as_uuid())
        .bind(installed_app_id)
        .fetch_optional(&mut **tx)
        .await?;
        let (app_status, supported_events) = app_row.ok_or_else(|| DomainError::NotFound {
            code: "INSTALLED_APP_NOT_FOUND",
            message: "Owning extension app not found in store scope".to_string(),
        })?;
        if app_status != "active" {
            return Err(DomainError::Forbidden {
                code: "APP_INSTALLATION_NOT_ACTIVE",
                message: "Cannot register webhooks for a disabled or revoked app".to_string(),
            });
        }
        if !supported_events.is_empty() && !supported_events.iter().any(|e| e == ev.as_str()) {
            return Err(DomainError::Forbidden {
                code: "UNDECLARED_WEBHOOK_EVENT",
                message: format!(
                    "Event '{}' is not declared in this app's supported_events manifest",
                    ev.as_str()
                ),
            });
        }

        let dup: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM webhook_subscriptions WHERE installed_app_id = $1 AND event_type = $2 AND target_url = $3",
        )
        .bind(installed_app_id)
        .bind(ev.as_str())
        .bind(&validated_url.normalized_url)
        .fetch_optional(&mut **tx)
        .await?;
        if dup.is_some() {
            return Err(DomainError::Conflict {
                code: "WEBHOOK_SUBSCRIPTION_EXISTS",
                message:
                    "A webhook subscription for this app, event_type, and target_url already exists"
                        .to_string(),
            });
        }

        let sub_id = Uuid::new_v4();
        let raw_signing_secret = generate_prefixed_token("whsec_sub_");
        let encrypted_secret = encrypt_webhook_signing_secret(
            master_key,
            key_version,
            scope.store_id(),
            sub_id,
            raw_signing_secret.as_bytes(),
        )?;
        let raw_challenge = generate_prefixed_token("whchk_");
        let challenge_sha = sha256_token_hex(&raw_challenge);
        let now = Utc::now();

        sqlx::query(
            r#"
            INSERT INTO webhook_subscriptions (
                id, store_id, installed_app_id, event_type, target_url, description,
                active, signing_secret_ciphertext, secret_encryption_format,
                secret_key_version, verification_challenge_sha256, verified_at, created_at, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, true, $7, 'FQMF2', $8, $9, $10, $10, $10)
            "#,
        )
        .bind(sub_id)
        .bind(scope.store_id().as_uuid())
        .bind(installed_app_id)
        .bind(ev.as_str())
        .bind(&validated_url.normalized_url)
        .bind(input.description.as_deref().map(str::trim))
        .bind(&encrypted_secret)
        .bind(i16::try_from(key_version).unwrap_or(1))
        .bind(challenge_sha)
        .bind(now)
        .execute(&mut **tx)
        .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::App,
                actor_id: actor_label.to_string(),
                action: "webhook.subscription_created".to_string(),
                target_type: "webhook_subscription".to_string(),
                target_id: sub_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "installed_app_id": installed_app_id,
                    "event_type": ev.as_str(),
                    "target_host": validated_url.host,
                    "encryption_format": "FQMF2"
                }),
            },
        )
        .await?;

        Ok(WebhookSubscription {
            id: sub_id,
            store_id: scope.store_id(),
            installed_app_id,
            event_type: ev.as_str().to_string(),
            target_url: validated_url.normalized_url,
            description: input.description.as_deref().map(|s| s.trim().to_string()),
            active: true,
            secret_key_version: i16::try_from(key_version).unwrap_or(1),
            consecutive_failures: 0,
            last_delivery_status: None,
            last_delivery_at: None,
            suspended_at: None,
            created_at: now,
            signing_secret: Some(raw_signing_secret),
            verification_challenge: Some(raw_challenge),
        })
    }

    /// Lists webhook subscriptions strictly scoped to `(store_id, installed_app_id)` (`GET /api/v1/integrations/webhooks/subscriptions`).
    /// Never reveals signing secrets or ciphertexts.
    pub async fn list_subscriptions_for_app(
        pool: &PgPool,
        scope: StoreScopeGuard,
        installed_app_id: Uuid,
        limit: PaginationLimit,
    ) -> Result<Vec<WebhookSubscription>, DomainError> {
        type SubRow = (
            Uuid,
            String,
            String,
            Option<String>,
            bool,
            i16,
            i32,
            Option<String>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            DateTime<Utc>,
        );
        let rows: Vec<SubRow> = sqlx::query_as(
            r#"
            SELECT id, event_type, target_url, description, active, secret_key_version,
                   consecutive_failures, last_delivery_status, last_delivery_at,
                   suspended_at, created_at
              FROM webhook_subscriptions
             WHERE store_id = $1 AND installed_app_id = $2
             ORDER BY created_at DESC, id ASC
             LIMIT $3
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(installed_app_id)
        .bind(limit.get())
        .fetch_all(pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| WebhookSubscription {
                id: r.0,
                store_id: scope.store_id(),
                installed_app_id,
                event_type: r.1,
                target_url: r.2,
                description: r.3,
                active: r.4,
                secret_key_version: r.5,
                consecutive_failures: r.6,
                last_delivery_status: r.7,
                last_delivery_at: r.8,
                suspended_at: r.9,
                created_at: r.10,
                signing_secret: None,
                verification_challenge: None,
            })
            .collect())
    }

    /// Lists all webhook subscriptions belonging to `scope` across all installed apps
    /// (`GET /api/v1/admin/webhooks/subscriptions`). Never reveals signing secrets or ciphertexts.
    pub async fn list_subscriptions_for_store(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: PaginationLimit,
    ) -> Result<Vec<WebhookSubscription>, DomainError> {
        type StoreSubRow = (
            Uuid,
            Uuid,
            String,
            String,
            Option<String>,
            bool,
            i16,
            i32,
            Option<String>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            DateTime<Utc>,
        );
        let rows: Vec<StoreSubRow> = sqlx::query_as(
            r#"
            SELECT id, installed_app_id, event_type, target_url, description, active,
                   secret_key_version, consecutive_failures, last_delivery_status,
                   last_delivery_at, suspended_at, created_at
              FROM webhook_subscriptions
             WHERE store_id = $1
             ORDER BY created_at DESC, id ASC
             LIMIT $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(limit.get())
        .fetch_all(pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| WebhookSubscription {
                id: r.0,
                store_id: scope.store_id(),
                installed_app_id: r.1,
                event_type: r.2,
                target_url: r.3,
                description: r.4,
                active: r.5,
                secret_key_version: r.6,
                consecutive_failures: r.7,
                last_delivery_status: r.8,
                last_delivery_at: r.9,
                suspended_at: r.10,
                created_at: r.11,
                signing_secret: None,
                verification_challenge: None,
            })
            .collect())
    }

    /// Rotates a subscription's `FQMF2` signing secret while preserving the previous secret for
    /// `grace_hours` so in-flight deliveries continue validating seamlessly (`P4-02-05`).
    #[allow(clippy::too_many_arguments)]
    pub async fn rotate_subscription_secret(
        pool: &PgPool,
        scope: StoreScopeGuard,
        subscription_id: Uuid,
        master_key: &[u8],
        new_key_version: u16,
        grace_hours: i64,
        actor_label: &str,
        request_id: RequestId,
    ) -> Result<String, DomainError> {
        let mut tx = pool.begin().await?;
        let row: Option<(Option<Vec<u8>>, i16)> = sqlx::query_as(
            r#"
            SELECT signing_secret_ciphertext, secret_key_version
              FROM webhook_subscriptions
             WHERE store_id = $1 AND id = $2
             FOR UPDATE
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(subscription_id)
        .fetch_optional(&mut *tx)
        .await?;

        let (prev_ct, prev_ver) = row.ok_or_else(|| DomainError::NotFound {
            code: "WEBHOOK_SUBSCRIPTION_NOT_FOUND",
            message: format!("Webhook subscription '{subscription_id}' not found in store scope"),
        })?;

        let new_raw_secret = generate_prefixed_token("whsec_sub_");
        let new_ct = encrypt_webhook_signing_secret(
            master_key,
            new_key_version,
            scope.store_id(),
            subscription_id,
            new_raw_secret.as_bytes(),
        )?;
        let now = Utc::now();
        let prev_expires = now + Duration::hours(grace_hours.clamp(1, 168));

        sqlx::query(
            r#"
            UPDATE webhook_subscriptions
               SET previous_signing_secret_ciphertext = $1,
                   previous_secret_key_version = $2,
                   previous_secret_expires_at = $3,
                   signing_secret_ciphertext = $4,
                   secret_encryption_format = 'FQMF2',
                   secret_key_version = $5,
                   updated_at = $6
             WHERE store_id = $7 AND id = $8
            "#,
        )
        .bind(prev_ct)
        .bind(prev_ver)
        .bind(prev_expires)
        .bind(&new_ct)
        .bind(i16::try_from(new_key_version).unwrap_or(1))
        .bind(now)
        .bind(scope.store_id().as_uuid())
        .bind(subscription_id)
        .execute(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_label.to_string(),
                action: "webhook.secret_rotated".to_string(),
                target_type: "webhook_subscription".to_string(),
                target_id: subscription_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "previous_key_version": prev_ver,
                    "new_key_version": new_key_version,
                    "grace_expires_at": prev_expires
                }),
            },
        )
        .await?;

        tx.commit().await?;
        Ok(new_raw_secret)
    }
}

// =============================================================================
// 5. DURABLE OUTBOUND WEBHOOK DELIVERY ENGINE & HTTP TRANSPORT (P4-02-07 & P4-02-09)
// =============================================================================

#[derive(Debug, Clone)]
pub struct OutboundHttpRequest {
    pub url: String,
    pub pinned_addr: SocketAddr,
    pub host_header: String,
    pub path_and_query: String,
    pub event_id: Uuid,
    pub event_type: String,
    pub signature_header: String,
    pub delivery_attempt: i16,
    pub raw_body: Bytes,
    pub timeout_ms: u64,
    pub max_response_bytes: usize,
}

#[derive(Debug, Clone)]
pub enum OutboundHttpOutcome {
    Response {
        status_code: u16,
        retry_after_secs: Option<i64>,
        body_excerpt: String,
        duration_ms: i32,
    },
    NetworkTimeout {
        duration_ms: i32,
        message: String,
    },
    ConnectionError {
        duration_ms: i32,
        message: String,
    },
}

pub trait WebhookHttpTransport: Send + Sync {
    fn send<'a>(
        &'a self,
        req: OutboundHttpRequest,
    ) -> Pin<Box<dyn Future<Output = OutboundHttpOutcome> + Send + 'a>>;
}

/// Real pinned-IP HTTP/1.1 transport using `tokio::net::TcpStream::connect(pinned_addr)` + `httparse`,
/// enforcing explicit timeout, redirect rejection (3xx never followed), and capped response reading (`64 KiB`).
pub struct PinnedHttp1Transport;

impl WebhookHttpTransport for PinnedHttp1Transport {
    fn send<'a>(
        &'a self,
        req: OutboundHttpRequest,
    ) -> Pin<Box<dyn Future<Output = OutboundHttpOutcome> + Send + 'a>> {
        Box::pin(async move {
            let started = Instant::now();
            let timeout = StdDuration::from_millis(req.timeout_ms.max(500));

            let op = async {
                let mut stream = TcpStream::connect(req.pinned_addr)
                    .await
                    .map_err(|e| format!("TCP connect failed: {e}"))?;

                let head = format!(
                    "POST {} HTTP/1.1\r\n\
                     Host: {}\r\n\
                     Content-Type: application/json\r\n\
                     User-Agent: FERQORA-Webhook-Worker/1.0\r\n\
                     X-Ferqora-Event-Id: {}\r\n\
                     X-Ferqora-Event-Type: {}\r\n\
                     X-Ferqora-Signature: {}\r\n\
                     X-Ferqora-Delivery-Attempt: {}\r\n\
                     Content-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    req.path_and_query,
                    req.host_header,
                    req.event_id,
                    req.event_type,
                    req.signature_header,
                    req.delivery_attempt,
                    req.raw_body.len()
                );

                stream
                    .write_all(head.as_bytes())
                    .await
                    .map_err(|e| format!("HTTP header write failed: {e}"))?;
                stream
                    .write_all(&req.raw_body)
                    .await
                    .map_err(|e| format!("HTTP body write failed: {e}"))?;
                stream
                    .flush()
                    .await
                    .map_err(|e| format!("HTTP flush failed: {e}"))?;

                // Read up to 16 KiB headers + max_response_bytes body so a hostile endpoint cannot OOM the worker
                let cap = req.max_response_bytes.saturating_add(16_384);
                let mut buf = Vec::with_capacity(4096);
                let mut chunk = [0u8; 4096];
                while buf.len() < cap {
                    let n = stream
                        .read(&mut chunk)
                        .await
                        .map_err(|e| format!("HTTP response read failed: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    let take = n.min(cap - buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                }

                let mut headers = [httparse::EMPTY_HEADER; 64];
                let mut parsed = httparse::Response::new(&mut headers);
                let body_offset = match parsed
                    .parse(&buf)
                    .map_err(|e| format!("Malformed HTTP response: {e}"))?
                {
                    httparse::Status::Complete(off) => off,
                    httparse::Status::Partial => {
                        return Err("Truncated HTTP response headers".to_string());
                    }
                };

                let status_code = parsed
                    .code
                    .ok_or_else(|| "Missing HTTP status code".to_string())?;
                let mut retry_after_secs: Option<i64> = None;
                for h in parsed.headers.iter() {
                    if h.name.eq_ignore_ascii_case("retry-after") {
                        if let Ok(s) = std::str::from_utf8(h.value) {
                            if let Ok(secs) = s.trim().parse::<i64>() {
                                retry_after_secs = Some(secs.clamp(1, 3600));
                            }
                        }
                    }
                }

                let raw_body_slice = &buf[body_offset..];
                let capped_body =
                    &raw_body_slice[..raw_body_slice.len().min(req.max_response_bytes)];

                Ok::<_, String>((
                    status_code,
                    retry_after_secs,
                    sanitize_response_excerpt(capped_body),
                ))
            };

            let elapsed_ms = || i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX);
            match tokio::time::timeout(timeout, op).await {
                Ok(Ok((status_code, retry_after_secs, body_excerpt))) => {
                    OutboundHttpOutcome::Response {
                        status_code,
                        retry_after_secs,
                        body_excerpt,
                        duration_ms: elapsed_ms(),
                    }
                }
                Ok(Err(message)) => OutboundHttpOutcome::ConnectionError {
                    duration_ms: elapsed_ms(),
                    message,
                },
                Err(_) => OutboundHttpOutcome::NetworkTimeout {
                    duration_ms: elapsed_ms(),
                    message: format!("Webhook HTTP request timed out after {}ms", req.timeout_ms),
                },
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryClassification {
    Succeeded,
    Retryable { delay_secs: i64, reason: String },
    PermanentFailure { reason: String },
}

/// Classifies an outbound webhook HTTP outcome according to `P4-02-07`:
/// - `2xx` -> Succeeded
/// - `3xx` -> PermanentFailure (redirect strictly rejected; never silently followed)
/// - `408` -> Retryable (exponential backoff + jitter)
/// - `429` -> Retryable (respects bounded `Retry-After` if present)
/// - `5xx` -> Retryable (exponential backoff + jitter)
/// - Other `4xx` -> PermanentFailure (no retry storm)
/// - NetworkTimeout / ConnectionError -> Retryable (exponential backoff + jitter)
#[must_use]
pub fn classify_delivery_outcome(
    outcome: &OutboundHttpOutcome,
    attempt_number: i16,
    delivery_id: Uuid,
) -> DeliveryClassification {
    let default_delay = compute_webhook_retry_backoff_secs(i32::from(attempt_number), delivery_id);
    match outcome {
        OutboundHttpOutcome::Response {
            status_code,
            retry_after_secs,
            ..
        } => match *status_code {
            200..=299 => DeliveryClassification::Succeeded,
            300..=399 => DeliveryClassification::PermanentFailure {
                reason: format!("HTTP {status_code} redirect rejected by SSRF policy"),
            },
            408 => DeliveryClassification::Retryable {
                delay_secs: default_delay,
                reason: "HTTP 408 Request Timeout".to_string(),
            },
            429 => DeliveryClassification::Retryable {
                delay_secs: retry_after_secs.unwrap_or(default_delay).clamp(1, 3600),
                reason: "HTTP 429 Too Many Requests".to_string(),
            },
            500..=599 => DeliveryClassification::Retryable {
                delay_secs: default_delay,
                reason: format!("HTTP {status_code} server error"),
            },
            other => DeliveryClassification::PermanentFailure {
                reason: format!("HTTP {other} non-retryable client error"),
            },
        },
        OutboundHttpOutcome::NetworkTimeout { message, .. } => DeliveryClassification::Retryable {
            delay_secs: default_delay,
            reason: message.clone(),
        },
        OutboundHttpOutcome::ConnectionError { message, .. } => DeliveryClassification::Retryable {
            delay_secs: default_delay,
            reason: message.clone(),
        },
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookDispatchMetrics {
    pub deliveries_claimed: usize,
    pub deliveries_succeeded: usize,
    pub deliveries_retried: usize,
    pub deliveries_failed_permanent: usize,
    pub deliveries_dead_lettered: usize,
    pub deliveries_ssrf_blocked: usize,
}

pub struct PgWebhookDeliveryRepository;

impl PgWebhookDeliveryRepository {
    /// Idempotently fans out an `outbox_events` record into per-subscription durable `webhook_deliveries` rows
    /// (`ON CONFLICT (subscription_id, outbox_event_id) DO NOTHING`).
    pub async fn fanout_outbox_event_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        event: &OutboxEventRecord,
        max_attempts: i16,
    ) -> Result<usize, DomainError> {
        let sub_ids: Vec<(Uuid,)> = sqlx::query_as(
            r#"
            SELECT ws.id
              FROM webhook_subscriptions ws
              JOIN installed_apps ia ON ia.store_id = ws.store_id AND ia.id = ws.installed_app_id
             WHERE ws.store_id = $1
               AND ws.event_type = $2
               AND ws.active = true
               AND ws.suspended_at IS NULL
               AND ia.status = 'active'
               AND ia.revoked_at IS NULL
            "#,
        )
        .bind(event.store_id.as_uuid())
        .bind(&event.event_type)
        .fetch_all(&mut **tx)
        .await?;

        if sub_ids.is_empty() {
            return Ok(0);
        }

        let envelope = build_sanitized_webhook_envelope(event);
        let envelope_json =
            serde_json::to_value(&envelope).unwrap_or_else(|_| serde_json::json!({}));

        let mut inserted = 0usize;
        for (sub_id,) in sub_ids {
            let res = sqlx::query(
                r#"
                INSERT INTO webhook_deliveries (
                    id, store_id, subscription_id, outbox_event_id,
                    event_type, event_payload, status, attempt_count, max_attempts, next_retry_at
                ) VALUES ($1, $2, $3, $4, $5, $6, 'pending', 0, $7, now())
                ON CONFLICT (subscription_id, outbox_event_id) DO NOTHING
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(event.store_id.as_uuid())
            .bind(sub_id)
            .bind(event.id.as_uuid())
            .bind(&event.event_type)
            .bind(&envelope_json)
            .bind(max_attempts.clamp(1, 20))
            .execute(&mut **tx)
            .await?;

            if res.rows_affected() == 1 {
                inserted += 1;
            }
        }
        Ok(inserted)
    }

    /// Safe manual operator redrive of a dead-lettered or failed webhook delivery (`P4-02-07`).
    pub async fn redrive_dead_letter_delivery(
        pool: &PgPool,
        scope: StoreScopeGuard,
        delivery_id: Uuid,
        actor_id: &str,
        request_id: RequestId,
    ) -> Result<bool, DomainError> {
        let mut tx = pool.begin().await?;
        let res = sqlx::query(
            r#"
            UPDATE webhook_deliveries
               SET status = 'pending',
                   attempt_count = 0,
                   next_retry_at = now(),
                   dead_lettered_at = NULL,
                   last_error = NULL,
                   updated_at = now()
             WHERE store_id = $1
               AND id = $2
               AND status IN ('dead_lettered', 'failed')
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(delivery_id)
        .execute(&mut *tx)
        .await?;

        if res.rows_affected() == 0 {
            return Ok(false);
        }

        // Also clear suspension on the subscription if operator explicitly redrives
        sqlx::query(
            r#"
            UPDATE webhook_subscriptions ws
               SET suspended_at = NULL,
                   consecutive_failures = 0,
                   updated_at = now()
              FROM webhook_deliveries wd
             WHERE wd.store_id = $1 AND wd.id = $2
               AND ws.store_id = wd.store_id AND ws.id = wd.subscription_id
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(delivery_id)
        .execute(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "webhook.delivery_redriven".to_string(),
                target_type: "webhook_delivery".to_string(),
                target_id: delivery_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({ "redriven": true }),
            },
        )
        .await?;

        tx.commit().await?;
        Ok(true)
    }

    /// Lists delivery attempts for a specific delivery (store-scoped).
    pub async fn list_attempts_for_delivery(
        pool: &PgPool,
        scope: StoreScopeGuard,
        delivery_id: Uuid,
    ) -> Result<Vec<WebhookDeliveryAttempt>, DomainError> {
        type AttemptRow = (
            Uuid,
            Option<Uuid>,
            Uuid,
            Uuid,
            i16,
            Option<i16>,
            Option<i32>,
            bool,
            Option<String>,
            Option<String>,
            DateTime<Utc>,
        );
        let rows: Vec<AttemptRow> = sqlx::query_as(
            r#"
            SELECT id, delivery_id, subscription_id, outbox_event_id, attempt_number,
                   response_status, duration_ms, retryable, error_message,
                   response_body_excerpt, attempted_at
              FROM webhook_delivery_attempts
             WHERE store_id = $1 AND delivery_id = $2
             ORDER BY attempt_number ASC
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(delivery_id)
        .fetch_all(pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| WebhookDeliveryAttempt {
                id: r.0,
                delivery_id: r.1,
                subscription_id: r.2,
                outbox_event_id: OutboxEventId::from_uuid(r.3),
                attempt_number: r.4,
                response_status: r.5,
                duration_ms: r.6,
                retryable: r.7,
                error_message: r.8,
                response_body_excerpt: r.9,
                attempted_at: r.10,
            })
            .collect())
    }

    /// Lists outbound webhook deliveries for `scope` (`GET /api/v1/admin/webhooks/deliveries`),
    /// optionally filtered by delivery status (`pending`, `retrying`, `succeeded`, `failed`, `dead_lettered`).
    pub async fn list_deliveries_for_store(
        pool: &PgPool,
        scope: StoreScopeGuard,
        status_filter: Option<&str>,
        limit: PaginationLimit,
    ) -> Result<Vec<WebhookDeliverySummary>, DomainError> {
        type DeliveryRow = (
            Uuid,
            Uuid,
            Uuid,
            String,
            String,
            String,
            i16,
            i16,
            Option<i16>,
            Option<String>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            DateTime<Utc>,
        );
        let rows: Vec<DeliveryRow> = sqlx::query_as(
            r#"
            SELECT d.id, d.subscription_id, d.outbox_event_id, d.event_type, ws.target_url,
                   d.status, d.attempt_count, d.max_attempts, d.last_http_status,
                   d.last_error, d.next_retry_at, d.delivered_at,
                   d.dead_lettered_at, d.created_at
              FROM webhook_deliveries d
              JOIN webhook_subscriptions ws
                ON ws.store_id = d.store_id AND ws.id = d.subscription_id
             WHERE d.store_id = $1
               AND ($2::text IS NULL OR d.status = $2)
             ORDER BY d.created_at DESC, d.id ASC
             LIMIT $3
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(status_filter)
        .bind(limit.get())
        .fetch_all(pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| WebhookDeliverySummary {
                id: r.0,
                store_id: scope.store_id(),
                subscription_id: r.1,
                outbox_event_id: OutboxEventId::from_uuid(r.2),
                event_type: r.3,
                target_url: r.4,
                status: r.5,
                attempt_count: r.6,
                max_attempts: r.7,
                last_http_status: r.8,
                last_error_message: r.9,
                next_retry_at: r.10,
                delivered_at: r.11,
                dead_lettered_at: r.12,
                created_at: r.13,
            })
            .collect())
    }
}

/// Admin summary view of a durable outbound webhook delivery (`GET /api/v1/admin/webhooks/deliveries`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookDeliverySummary {
    pub id: Uuid,
    pub store_id: StoreId,
    pub subscription_id: Uuid,
    pub outbox_event_id: OutboxEventId,
    pub event_type: String,
    pub target_url: String,
    pub status: String,
    pub attempt_count: i16,
    pub max_attempts: i16,
    pub last_http_status: Option<i16>,
    pub last_error_message: Option<String>,
    pub next_retry_at: Option<DateTime<Utc>>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub dead_lettered_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Durable, bounded, SSRF-safe outbound webhook delivery engine (`P4-02-09`).
pub struct WebhookDeliveryEngine {
    pool: PgPool,
    master_key: Vec<u8>,
    key_version: u16,
    policy: WebhookRetryPolicy,
    resolver: Arc<dyn DnsResolver>,
    transport: Arc<dyn WebhookHttpTransport>,
    /// Test-harness override allowing explicit pinned socket address (e.g. local `127.0.0.1` HTTP server)
    /// WITHOUT disabling production SSRF checks when `None`.
    test_pinned_override: Option<SocketAddr>,
    max_per_store_per_tick: usize,
    max_per_host_per_tick: usize,
}

impl WebhookDeliveryEngine {
    #[must_use]
    pub fn new(
        pool: PgPool,
        master_key: Vec<u8>,
        key_version: u16,
        policy: WebhookRetryPolicy,
        resolver: Arc<dyn DnsResolver>,
        transport: Arc<dyn WebhookHttpTransport>,
    ) -> Self {
        Self {
            pool,
            master_key,
            key_version,
            policy,
            resolver,
            transport,
            test_pinned_override: None,
            max_per_store_per_tick: 16,
            max_per_host_per_tick: 8,
        }
    }

    /// Configures a local test-harness transport override for real TCP socket integration tests.
    /// Production binaries never invoke this method.
    #[must_use]
    pub fn with_test_socket_override(mut self, addr: SocketAddr) -> Self {
        self.test_pinned_override = Some(addr);
        self
    }

    /// Claims up to `batch_size` due `webhook_deliveries`, enforces per-store/per-host bounds,
    /// validates DNS/SSRF at delivery time, signs with `FQMF2`-decrypted secret(s), executes HTTP POST,
    /// records idempotent `webhook_delivery_attempts`, and updates retry / dead-letter state.
    pub async fn process_due_deliveries(
        &self,
        batch_size: u32,
    ) -> Result<WebhookDispatchMetrics, DomainError> {
        let mut metrics = WebhookDispatchMetrics::default();

        // Phase A: Claim due rows transactionally (`FOR UPDATE SKIP LOCKED`) and mark `processing`
        // so crash recovery or concurrent workers never hold a DB transaction open during network I/O!
        struct ClaimedDeliveryRow {
            delivery_id: Uuid,
            store_id: Uuid,
            subscription_id: Uuid,
            outbox_event_id: Uuid,
            event_type: String,
            event_payload: serde_json::Value,
            attempt_count: i16,
            max_attempts: i16,
            target_url: String,
            signing_secret_ciphertext: Option<Vec<u8>>,
            sub_secret_key_version: i16,
            previous_signing_secret_ciphertext: Option<Vec<u8>>,
            previous_secret_key_version: Option<i16>,
            previous_secret_expires_at: Option<DateTime<Utc>>,
            app_id: Uuid,
            webhook_secret_ciphertext: Vec<u8>,
            app_secret_key_version: i16,
        }
        impl<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> for ClaimedDeliveryRow {
            fn from_row(row: &'r sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
                use sqlx::Row;
                Ok(Self {
                    delivery_id: row.try_get("delivery_id")?,
                    store_id: row.try_get("store_id")?,
                    subscription_id: row.try_get("subscription_id")?,
                    outbox_event_id: row.try_get("outbox_event_id")?,
                    event_type: row.try_get("event_type")?,
                    event_payload: row.try_get("event_payload")?,
                    attempt_count: row.try_get("attempt_count")?,
                    max_attempts: row.try_get("max_attempts")?,
                    target_url: row.try_get("target_url")?,
                    signing_secret_ciphertext: row.try_get("signing_secret_ciphertext")?,
                    sub_secret_key_version: row.try_get("sub_secret_key_version")?,
                    previous_signing_secret_ciphertext: row
                        .try_get("previous_signing_secret_ciphertext")?,
                    previous_secret_key_version: row.try_get("previous_secret_key_version")?,
                    previous_secret_expires_at: row.try_get("previous_secret_expires_at")?,
                    app_id: row.try_get("app_id")?,
                    webhook_secret_ciphertext: row.try_get("webhook_secret_ciphertext")?,
                    app_secret_key_version: row.try_get("app_secret_key_version")?,
                })
            }
        }
        let mut claim_tx = self.pool.begin().await?;
        // Recover any deliveries stuck in `processing` for > 5 minutes (worker crash recovery)
        sqlx::query(
            r#"
            UPDATE webhook_deliveries
               SET status = 'retrying',
                   next_retry_at = now(),
                   updated_at = now()
             WHERE status = 'processing'
               AND updated_at < now() - interval '5 minutes'
            "#,
        )
        .execute(&mut *claim_tx)
        .await?;

        let rows: Vec<ClaimedDeliveryRow> = sqlx::query_as(
            r#"
            SELECT wd.id AS delivery_id,
                   wd.store_id,
                   wd.subscription_id,
                   wd.outbox_event_id,
                   wd.event_type,
                   wd.event_payload,
                   wd.attempt_count,
                   wd.max_attempts,
                   ws.target_url,
                   ws.signing_secret_ciphertext,
                   ws.secret_key_version AS sub_secret_key_version,
                   ws.previous_signing_secret_ciphertext,
                   ws.previous_secret_key_version,
                   ws.previous_secret_expires_at,
                   ia.id AS app_id,
                   ia.webhook_secret_ciphertext,
                   ia.secret_key_version AS app_secret_key_version
              FROM webhook_deliveries wd
              JOIN webhook_subscriptions ws ON ws.store_id = wd.store_id AND ws.id = wd.subscription_id
              JOIN installed_apps ia ON ia.store_id = ws.store_id AND ia.id = ws.installed_app_id
             WHERE wd.status IN ('pending', 'retrying')
               AND wd.next_retry_at <= now()
               AND ws.active = true
               AND ws.suspended_at IS NULL
               AND ia.status = 'active'
               AND ia.revoked_at IS NULL
             ORDER BY wd.next_retry_at ASC, wd.created_at ASC, wd.id ASC
             LIMIT $1
             FOR UPDATE OF wd SKIP LOCKED
            "#,
        )
        .bind(i64::from(batch_size))
        .fetch_all(&mut *claim_tx)
        .await?;

        if rows.is_empty() {
            claim_tx.commit().await?;
            return Ok(metrics);
        }

        // Apply per-store and per-host bounds before claiming
        let mut store_counts: HashMap<Uuid, usize> = HashMap::new();
        let mut host_counts: HashMap<String, usize> = HashMap::new();
        let mut selected = Vec::new();
        for row in rows {
            let store_n = store_counts.entry(row.store_id).or_insert(0);
            if *store_n >= self.max_per_store_per_tick {
                continue;
            }
            let host_key = Url::parse(&row.target_url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
                .unwrap_or_else(|| "invalid".to_string());
            let host_n = host_counts.entry(host_key).or_insert(0);
            if *host_n >= self.max_per_host_per_tick {
                continue;
            }
            *store_n += 1;
            *host_n += 1;
            selected.push(row);
        }

        for row in &selected {
            sqlx::query(
                "UPDATE webhook_deliveries SET status = 'processing', updated_at = now() WHERE id = $1",
            )
            .bind(row.delivery_id)
            .execute(&mut *claim_tx)
            .await?;
        }
        claim_tx.commit().await?;
        metrics.deliveries_claimed = selected.len();

        // Phase B: Execute SSRF-validated DNS resolution + HTTP POST outside any DB transaction
        for row in selected {
            let delivery_id = row.delivery_id;
            let store_id = StoreId::from_uuid(row.store_id);
            let sub_id = row.subscription_id;
            let outbox_event_id = OutboxEventId::from_uuid(row.outbox_event_id);
            let event_type = row.event_type;
            let event_payload = row.event_payload;
            let next_attempt = row.attempt_count + 1;
            let max_attempts = row.max_attempts;
            let target_url = row.target_url;
            let sub_secret_ct = row.signing_secret_ciphertext;
            let sub_secret_ver =
                u16::try_from(row.sub_secret_key_version).unwrap_or(self.key_version);
            let prev_secret_ct = row.previous_signing_secret_ciphertext;
            let prev_secret_ver = row
                .previous_secret_key_version
                .and_then(|v| u16::try_from(v).ok());
            let prev_secret_exp = row.previous_secret_expires_at;
            let app_id = row.app_id;
            let app_secret_ct = row.webhook_secret_ciphertext;
            let app_secret_ver =
                u16::try_from(row.app_secret_key_version).unwrap_or(self.key_version);

            // Decrypt primary signing secret (subscription-level or app-level FQMF2)
            let primary_secret = if let Some(ref ct) = sub_secret_ct {
                decrypt_webhook_signing_secret(
                    &self.master_key,
                    sub_secret_ver,
                    store_id,
                    sub_id,
                    ct,
                )
            } else {
                decrypt_webhook_signing_secret(
                    &self.master_key,
                    app_secret_ver,
                    store_id,
                    app_id,
                    &app_secret_ct,
                )
            };

            let Ok(primary_secret) = primary_secret else {
                self.record_permanent_or_dead_letter(
                    delivery_id,
                    store_id,
                    sub_id,
                    outbox_event_id,
                    next_attempt,
                    "SIGNING_SECRET_DECRYPTION_FAILED",
                    None,
                    None,
                    true,
                )
                .await?;
                metrics.deliveries_dead_lettered += 1;
                continue;
            };

            let now = Utc::now();
            let previous_secret = match (prev_secret_ct, prev_secret_ver, prev_secret_exp) {
                (Some(ref ct), Some(ver), Some(exp)) if exp > now => {
                    decrypt_webhook_signing_secret(&self.master_key, ver, store_id, sub_id, ct).ok()
                }
                _ => None,
            };

            // Delivery-time SSRF + DNS resolution validation
            let resolved =
                resolve_and_validate_pinned_endpoint(&target_url, self.resolver.as_ref()).await;
            let (validated_target, pinned_addr) = match resolved {
                Ok((t, addr)) => (t, self.test_pinned_override.unwrap_or(addr)),
                Err(err) => {
                    self.record_permanent_or_dead_letter(
                        delivery_id,
                        store_id,
                        sub_id,
                        outbox_event_id,
                        next_attempt,
                        &format!("SSRF_OR_DNS_BLOCKED: {err}"),
                        None,
                        None,
                        true,
                    )
                    .await?;
                    metrics.deliveries_ssrf_blocked += 1;
                    metrics.deliveries_dead_lettered += 1;
                    continue;
                }
            };

            let raw_body_vec = serde_json::to_vec(&event_payload).unwrap_or_default();
            let sig_header = sign_webhook_payload_header(
                &primary_secret,
                previous_secret.as_deref(),
                now.timestamp(),
                sub_secret_ver,
                &raw_body_vec,
            );
            // Store only redacted SHA-256 fingerprint of signature header in attempt history
            let sig_audit_ref = format!("sha256:{}", &sha256_token_hex(&sig_header)[..24]);

            let http_req = OutboundHttpRequest {
                url: validated_target.normalized_url,
                pinned_addr,
                host_header: validated_target.host,
                path_and_query: validated_target.path_and_query,
                event_id: outbox_event_id.as_uuid(),
                event_type: event_type.clone(),
                signature_header: sig_header,
                delivery_attempt: next_attempt,
                raw_body: Bytes::from(raw_body_vec),
                timeout_ms: self.policy.request_timeout_ms,
                max_response_bytes: self.policy.max_response_body_bytes,
            };

            let outcome = self.transport.send(http_req).await;
            let classification = classify_delivery_outcome(&outcome, next_attempt, delivery_id);

            let (http_status, duration_ms, excerpt) = match &outcome {
                OutboundHttpOutcome::Response {
                    status_code,
                    body_excerpt,
                    duration_ms,
                    ..
                } => (
                    i16::try_from(*status_code).ok(),
                    Some(*duration_ms),
                    Some(body_excerpt.clone()),
                ),
                OutboundHttpOutcome::NetworkTimeout { duration_ms, .. }
                | OutboundHttpOutcome::ConnectionError { duration_ms, .. } => {
                    (None, Some(*duration_ms), None)
                }
            };

            match classification {
                DeliveryClassification::Succeeded => {
                    let mut tx = self.pool.begin().await?;
                    sqlx::query(
                        r#"
                        INSERT INTO webhook_delivery_attempts (
                            id, store_id, delivery_id, subscription_id, outbox_event_id,
                            attempt_number, request_signature, response_status, duration_ms,
                            error_message, response_body_excerpt, retryable
                        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, NULL, $10, false)
                        ON CONFLICT (subscription_id, outbox_event_id, attempt_number) DO NOTHING
                        "#,
                    )
                    .bind(Uuid::new_v4())
                    .bind(store_id.as_uuid())
                    .bind(delivery_id)
                    .bind(sub_id)
                    .bind(outbox_event_id.as_uuid())
                    .bind(next_attempt)
                    .bind(&sig_audit_ref)
                    .bind(http_status)
                    .bind(duration_ms)
                    .bind(&excerpt)
                    .execute(&mut *tx)
                    .await?;

                    sqlx::query(
                        r#"
                        UPDATE webhook_deliveries
                           SET status = 'succeeded',
                               attempt_count = $1,
                               last_http_status = $2,
                               last_error = NULL,
                               delivered_at = now(),
                               updated_at = now()
                         WHERE id = $3
                        "#,
                    )
                    .bind(next_attempt)
                    .bind(http_status)
                    .bind(delivery_id)
                    .execute(&mut *tx)
                    .await?;

                    sqlx::query(
                        r#"
                        UPDATE webhook_subscriptions
                           SET consecutive_failures = 0,
                               last_delivery_status = 'succeeded',
                               last_delivery_at = now(),
                               last_error_message = NULL,
                               updated_at = now()
                         WHERE store_id = $1 AND id = $2
                        "#,
                    )
                    .bind(store_id.as_uuid())
                    .bind(sub_id)
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                    metrics.deliveries_succeeded += 1;
                }
                DeliveryClassification::Retryable { delay_secs, reason } => {
                    if next_attempt >= max_attempts {
                        self.record_permanent_or_dead_letter(
                            delivery_id,
                            store_id,
                            sub_id,
                            outbox_event_id,
                            next_attempt,
                            &reason,
                            http_status,
                            excerpt.as_deref(),
                            true,
                        )
                        .await?;
                        metrics.deliveries_dead_lettered += 1;
                    } else {
                        let next_retry_at = Utc::now() + Duration::seconds(delay_secs);
                        let mut tx = self.pool.begin().await?;
                        sqlx::query(
                            r#"
                            INSERT INTO webhook_delivery_attempts (
                                id, store_id, delivery_id, subscription_id, outbox_event_id,
                                attempt_number, request_signature, response_status, duration_ms,
                                error_message, response_body_excerpt, retryable, next_retry_at
                            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, true, $12)
                            ON CONFLICT (subscription_id, outbox_event_id, attempt_number) DO NOTHING
                            "#,
                        )
                        .bind(Uuid::new_v4())
                        .bind(store_id.as_uuid())
                        .bind(delivery_id)
                        .bind(sub_id)
                        .bind(outbox_event_id.as_uuid())
                        .bind(next_attempt)
                        .bind(&sig_audit_ref)
                        .bind(http_status)
                        .bind(duration_ms)
                        .bind(&reason)
                        .bind(&excerpt)
                        .bind(next_retry_at)
                        .execute(&mut *tx)
                        .await?;

                        sqlx::query(
                            r#"
                            UPDATE webhook_deliveries
                               SET status = 'retrying',
                                   attempt_count = $1,
                                   next_retry_at = $2,
                                   last_http_status = $3,
                                   last_error = $4,
                                   updated_at = now()
                             WHERE id = $5
                            "#,
                        )
                        .bind(next_attempt)
                        .bind(next_retry_at)
                        .bind(http_status)
                        .bind(&reason)
                        .bind(delivery_id)
                        .execute(&mut *tx)
                        .await?;

                        sqlx::query(
                            r#"
                            UPDATE webhook_subscriptions
                               SET consecutive_failures = consecutive_failures + 1,
                                   last_delivery_status = 'retrying',
                                   last_delivery_at = now(),
                                   last_error_message = $1,
                                   updated_at = now()
                             WHERE store_id = $2 AND id = $3
                            "#,
                        )
                        .bind(&reason)
                        .bind(store_id.as_uuid())
                        .bind(sub_id)
                        .execute(&mut *tx)
                        .await?;
                        tx.commit().await?;
                        metrics.deliveries_retried += 1;
                    }
                }
                DeliveryClassification::PermanentFailure { reason } => {
                    self.record_permanent_or_dead_letter(
                        delivery_id,
                        store_id,
                        sub_id,
                        outbox_event_id,
                        next_attempt,
                        &reason,
                        http_status,
                        excerpt.as_deref(),
                        false,
                    )
                    .await?;
                    metrics.deliveries_failed_permanent += 1;
                }
            }
        }

        Ok(metrics)
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_permanent_or_dead_letter(
        &self,
        delivery_id: Uuid,
        store_id: StoreId,
        sub_id: Uuid,
        outbox_event_id: OutboxEventId,
        attempt_number: i16,
        reason: &str,
        http_status: Option<i16>,
        excerpt: Option<&str>,
        is_dead_letter: bool,
    ) -> Result<(), DomainError> {
        let status_str = if is_dead_letter {
            "dead_lettered"
        } else {
            "failed"
        };
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            r#"
            INSERT INTO webhook_delivery_attempts (
                id, store_id, delivery_id, subscription_id, outbox_event_id,
                attempt_number, request_signature, response_status, duration_ms,
                error_message, response_body_excerpt, retryable
            ) VALUES ($1, $2, $3, $4, $5, $6, 'redacted', $7, NULL, $8, $9, false)
            ON CONFLICT (subscription_id, outbox_event_id, attempt_number) DO NOTHING
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_id.as_uuid())
        .bind(delivery_id)
        .bind(sub_id)
        .bind(outbox_event_id.as_uuid())
        .bind(attempt_number)
        .bind(http_status)
        .bind(reason)
        .bind(excerpt)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            UPDATE webhook_deliveries
               SET status = $1,
                   attempt_count = $2,
                   last_http_status = $3,
                   last_error = $4,
                   dead_lettered_at = CASE WHEN $5 THEN now() ELSE dead_lettered_at END,
                   updated_at = now()
             WHERE id = $6
            "#,
        )
        .bind(status_str)
        .bind(attempt_number)
        .bind(http_status)
        .bind(reason)
        .bind(is_dead_letter)
        .bind(delivery_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            UPDATE webhook_subscriptions
               SET consecutive_failures = consecutive_failures + 1,
                   last_delivery_status = $1,
                   last_delivery_at = now(),
                   last_error_message = $2,
                   suspended_at = CASE
                       WHEN consecutive_failures + 1 >= $3 THEN COALESCE(suspended_at, now())
                       ELSE suspended_at
                   END,
                   updated_at = now()
             WHERE store_id = $4 AND id = $5
            "#,
        )
        .bind(status_str)
        .bind(reason)
        .bind(self.policy.suspend_after_consecutive_failures)
        .bind(store_id.as_uuid())
        .bind(sub_id)
        .execute(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(store_id),
                actor_type: AuditActorType::System,
                actor_id: "ferqora-worker".to_string(),
                action: if is_dead_letter {
                    "webhook.delivery_dead_lettered".to_string()
                } else {
                    "webhook.delivery_failed".to_string()
                },
                target_type: "webhook_delivery".to_string(),
                target_id: delivery_id.to_string(),
                request_id: RequestId::new(),
                ip_hash: None,
                metadata: serde_json::json!({
                    "subscription_id": sub_id,
                    "outbox_event_id": outbox_event_id,
                    "attempts": attempt_number,
                    "http_status": http_status,
                    "reason": reason
                }),
            },
        )
        .await?;

        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct SequenceDnsResolver {
        responses: Mutex<Vec<Vec<IpAddr>>>,
    }

    impl DnsResolver for SequenceDnsResolver {
        fn resolve<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, DomainError>> + Send + 'a>> {
            let next = self.responses.lock().unwrap().remove(0);
            Box::pin(async move { Ok(next) })
        }
    }

    #[test]
    fn exponential_backoff_is_bounded_and_monotonic() {
        assert_eq!(compute_exponential_backoff_secs(1), 5);
        assert_eq!(compute_exponential_backoff_secs(2), 10);
        assert_eq!(compute_exponential_backoff_secs(3), 20);
        assert_eq!(compute_exponential_backoff_secs(4), 40);
        assert_eq!(compute_exponential_backoff_secs(20), 3600);
    }

    #[test]
    fn ssrf_url_validator_blocks_all_adversarial_destinations() {
        // Valid public HTTPS URL passes
        assert!(validate_webhook_target_url("https://hooks.partner-erp.example/v1/events").is_ok());

        // Invalid schemes, userinfo, ports, localhost, private IPv4/IPv6, metadata, link-local
        for bad in [
            "http://hooks.partner.example/events",
            "ftp://hooks.partner.example/events",
            "file:///etc/passwd",
            "https://user:pass@hooks.partner.example/events",
            "https://localhost/webhook",
            "https://sub.localhost/webhook",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://127.0.0.1/webhook",
            "https://10.0.0.1/webhook",
            "https://172.16.0.5/webhook",
            "https://192.168.1.10/webhook",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.64.0.1/webhook",
            "https://[::1]/webhook",
            "https://[fc00::1]/webhook",
            "https://[fe80::1]/webhook",
            "https://[::ffff:127.0.0.1]/webhook",
            "https://[::ffff:169.254.169.254]/webhook",
            "https://hooks.partner.example:8443/events",
            "https://hooks.partner.example:22/events",
            "blob:https://hooks.partner.example/events",
        ] {
            assert!(
                validate_webhook_target_url(bad).is_err(),
                "Expected SSRF rejection for URL: {bad}"
            );
        }
    }

    #[test]
    fn nested_blob_url_rejected_and_origin_does_not_stack_overflow() {
        // Regression test for RUSTSEC-2026-0592 (url >= 2.5.9):
        // 1. FERQORA webhook validation keeps strict HTTPS-only acceptance and rejects nested blob: URLs.
        let nested_short = format!("{}https://hooks.partner.example/events", "blob:".repeat(64));
        assert!(validate_webhook_target_url(&nested_short).is_err());

        // 2. Even on deeply nested blob: URLs, url::Url::origin() must not overflow the stack.
        let nested_deep = format!("{}https://example.com/resource", "blob:".repeat(10_000));
        let parsed = Url::parse(&nested_deep).expect("url crate parses nested blob URL");
        assert!(!parsed.origin().is_tuple());
    }

    #[tokio::test]
    async fn delivery_time_dns_validation_blocks_mixed_and_rebinding_responses() {
        let resolver = SequenceDnsResolver {
            responses: Mutex::new(vec![
                // 1st resolution: public IP -> allowed
                vec!["93.184.216.34".parse().unwrap()],
                // 2nd resolution (DNS rebinding to private metadata IP) -> blocked!
                vec!["169.254.169.254".parse().unwrap()],
                // 3rd resolution (mixed public + private IPv6 ULA) -> blocked!
                vec![
                    "93.184.216.34".parse().unwrap(),
                    "fd00:ec2::254".parse().unwrap(),
                ],
            ]),
        };

        let first =
            resolve_and_validate_pinned_endpoint("https://rebind.partner.example/hook", &resolver)
                .await;
        assert!(first.is_ok());
        assert_eq!(first.unwrap().1.ip().to_string(), "93.184.216.34");

        let second =
            resolve_and_validate_pinned_endpoint("https://rebind.partner.example/hook", &resolver)
                .await;
        assert!(matches!(second, Err(DomainError::SsrfBlockedIp(_))));

        let third =
            resolve_and_validate_pinned_endpoint("https://rebind.partner.example/hook", &resolver)
                .await;
        assert!(matches!(third, Err(DomainError::SsrfBlockedIp(_))));
    }

    #[test]
    fn webhook_signature_supports_dual_secret_rotation_and_rejects_replay() {
        let body = br#"{"event_id":"550e8400-e29b-41d4-a716-446655440000","event_type":"order.placed.v1"}"#;
        let old_sec = b"whsec_old_secret_1234567890abcdef";
        let new_sec = b"whsec_new_secret_fedcba0987654321";
        let ts = 1_750_000_000_i64;

        let hdr = sign_webhook_payload_header(new_sec, Some(old_sec), ts, 2, body);
        // Receiver with new secret verifies
        assert!(verify_ferqora_webhook_signature(&[new_sec], &hdr, body, ts + 10, 300).is_ok());
        // Receiver still on old secret during rotation grace window ALSO verifies
        assert!(verify_ferqora_webhook_signature(&[old_sec], &hdr, body, ts + 10, 300).is_ok());
        // Tampered body rejected
        assert!(verify_ferqora_webhook_signature(&[new_sec], &hdr, b"{}", ts + 10, 300).is_err());
        // Expired timestamp replay rejected
        assert!(matches!(
            verify_ferqora_webhook_signature(&[new_sec], &hdr, body, ts + 600, 300),
            Err(DomainError::WebhookTimestampExpired)
        ));
    }

    #[test]
    fn app_manifest_validator_enforces_least_privilege_and_semver() {
        let valid = AppManifest {
            app_identifier: "acme.erp-sync".to_string(),
            name: "Acme ERP Sync".to_string(),
            description: "Syncs orders and inventory".to_string(),
            version: "1.2.3".to_string(),
            publisher: "Acme Corp".to_string(),
            sdk_constraint: "^1.0.0".to_string(),
            permissions: vec![
                "orders.read".to_string(),
                "webhooks.read".to_string(),
                "webhooks.write".to_string(),
            ],
            supported_events: vec!["order.placed.v1".to_string()],
            admin_extensions: vec![],
            theme_extensions: vec![],
        };
        assert!(validate_app_manifest(&valid).is_ok());

        // Privileged admin scope rejected
        let mut priv_esc = valid.clone();
        priv_esc.permissions.push("store.manage".to_string());
        assert!(matches!(
            validate_app_manifest(&priv_esc),
            Err(DomainError::Forbidden {
                code: "SCOPE_FORBIDDEN_FOR_EXTENSION_APP",
                ..
            })
        ));

        // Incompatible SDK constraint rejected
        let mut bad_sdk = valid.clone();
        bad_sdk.sdk_constraint = "^2.0.0".to_string();
        assert!(validate_app_manifest(&bad_sdk).is_err());
    }
}
