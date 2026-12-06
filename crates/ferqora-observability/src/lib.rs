//! `ferqora-observability` — Layer 0 (`L0`) audit logging, secret redaction, and background job queue primitives.
//!
//! Ownership (`docs/02-architecture.md`):
//! - Tables: `audit_events`, `jobs`
//! - Allowed internal crate dependencies: `ferqora-foundation`

use std::fmt;

use chrono::{DateTime, Utc};
use ferqora_foundation::{
    AuditEventId, CorrelationId, CursorPage, DomainError, PaginationLimit, RequestId, StoreId,
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

pub mod analytics;
pub mod siem;
pub use analytics::*;
pub use siem::*;

/// Wraps sensitive strings (master keys, session secrets, database passwords, API tokens)
/// so they can NEVER be accidentally printed in `Debug`, `Display`, or JSON logs.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedSecret(String);

impl RedactedSecret {
    pub fn new(raw: impl Into<String>) -> Result<Self, DomainError> {
        let s = raw.into();
        if s.trim().is_empty() {
            return Err(DomainError::Validation {
                code: "EMPTY_SECRET",
                message: "Secret value must not be empty".to_string(),
            });
        }
        Ok(Self(s))
    }

    pub fn new_min_entropy(raw: impl Into<String>, min_len: usize) -> Result<Self, DomainError> {
        let s = raw.into();
        if s.len() < min_len {
            return Err(DomainError::Validation {
                code: "WEAK_SECRET_ENTROPY",
                message: format!("Secret length must be at least {min_len} characters"),
            });
        }
        Ok(Self(s))
    }

    /// Explicitly exposes the raw secret value for cryptographic operations only.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"[REDACTED]\"")
    }
}

impl fmt::Display for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[REDACTED]")
    }
}

impl Serialize for RedactedSecret {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str("[REDACTED]")
    }
}

/// Scrubs known sensitive keys (`password`, `secret`, `token`, `authorization`, `cvv`, `pan`) from JSON metadata before audit persistence.
#[must_use]
pub fn redact_sensitive_json(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if lower.contains("password")
                    || lower.contains("secret")
                    || lower.contains("token")
                    || lower.contains("authorization")
                    || lower.contains("cvv")
                    || lower.contains("card_number")
                    || lower == "pan"
                {
                    out.insert(
                        k.clone(),
                        serde_json::Value::String("[REDACTED]".to_string()),
                    );
                } else {
                    out.insert(k.clone(), redact_sensitive_json(v));
                }
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(redact_sensitive_json).collect())
        }
        other => other.clone(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditActorType {
    Staff,
    Customer,
    App,
    System,
    Webhook,
}

impl AuditActorType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staff => "staff",
            Self::Customer => "customer",
            Self::App => "app",
            Self::System => "system",
            Self::Webhook => "webhook",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventRecord {
    pub id: AuditEventId,
    pub store_id: Option<StoreId>,
    pub actor_type: String,
    pub actor_id: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub request_id: String,
    pub metadata: serde_json::Value,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct NewAuditEvent {
    pub store_id: Option<StoreId>,
    pub actor_type: AuditActorType,
    pub actor_id: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub request_id: RequestId,
    pub ip_hash: Option<String>,
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone)]
pub struct RequestTraceContext {
    pub request_id: RequestId,
    pub correlation_id: CorrelationId,
    pub store_id: Option<StoreId>,
}

impl RequestTraceContext {
    #[must_use]
    pub fn new(
        request_id: Option<RequestId>,
        correlation_id: Option<CorrelationId>,
        store_id: Option<StoreId>,
    ) -> Self {
        Self {
            request_id: request_id.unwrap_or_default(),
            correlation_id: correlation_id.unwrap_or_default(),
            store_id,
        }
    }
}

pub struct PgAuditRepository;

impl PgAuditRepository {
    pub async fn record_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        event: &NewAuditEvent,
    ) -> Result<AuditEventId, DomainError> {
        let id = AuditEventId::new();
        let clean_meta = redact_sensitive_json(&event.metadata);
        sqlx::query(
            r#"
            INSERT INTO audit_events (
                id, store_id, actor_type, actor_id, action,
                target_type, target_id, request_id, ip_hash, metadata
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            "#,
        )
        .bind(id.as_uuid())
        .bind(event.store_id.map(StoreId::as_uuid))
        .bind(event.actor_type.as_str())
        .bind(&event.actor_id)
        .bind(&event.action)
        .bind(&event.target_type)
        .bind(&event.target_id)
        .bind(event.request_id.to_string())
        .bind(&event.ip_hash)
        .bind(&clean_meta)
        .execute(&mut **tx)
        .await?;

        Ok(id)
    }

    pub async fn record(pool: &PgPool, event: &NewAuditEvent) -> Result<AuditEventId, DomainError> {
        let mut tx = pool.begin().await?;
        let id = Self::record_in_tx(&mut tx, event).await?;
        tx.commit().await?;
        Ok(id)
    }

    pub async fn list_for_store(
        pool: &PgPool,
        store_id: StoreId,
        limit: PaginationLimit,
    ) -> Result<CursorPage<AuditEventRecord>, DomainError> {
        type AuditRowTuple = (
            Uuid,
            Option<Uuid>,
            String,
            String,
            String,
            String,
            String,
            String,
            serde_json::Value,
            DateTime<Utc>,
        );
        let rows: Vec<AuditRowTuple> = sqlx::query_as(
            r#"
            SELECT id, store_id, actor_type, actor_id, action,
                   target_type, target_id, request_id, metadata, occurred_at
              FROM audit_events
             WHERE store_id = $1
             ORDER BY occurred_at DESC, id DESC
             LIMIT $2
            "#,
        )
        .bind(store_id.as_uuid())
        .bind(limit.get())
        .fetch_all(pool)
        .await?;

        let items = rows
            .into_iter()
            .map(|r| AuditEventRecord {
                id: AuditEventId::from_uuid(r.0),
                store_id: r.1.map(StoreId::from_uuid),
                actor_type: r.2,
                actor_id: r.3,
                action: r.4,
                target_type: r.5,
                target_id: r.6,
                request_id: r.7,
                metadata: r.8,
                occurred_at: r.9,
            })
            .collect();

        Ok(CursorPage {
            items,
            next_cursor: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacted_secret_never_leaks_in_debug_display_or_json() {
        let secret =
            RedactedSecret::new_min_entropy("super_secret_master_key_32_bytes_minimum!", 32)
                .unwrap();
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(format!("{secret:?}"), "\"[REDACTED]\"");
        assert_eq!(serde_json::to_string(&secret).unwrap(), "\"[REDACTED]\"");
        assert_eq!(
            secret.expose_secret(),
            "super_secret_master_key_32_bytes_minimum!"
        );
    }

    #[test]
    fn sensitive_json_fields_are_scrubbed_recursively() {
        let raw = serde_json::json!({
            "email": "merchant@example.com",
            "password_hash": "argon2id$secret",
            "nested": {
                "api_token": "tok_live_123",
                "safe_count": 42
            }
        });
        let clean = redact_sensitive_json(&raw);
        assert_eq!(clean["email"], "merchant@example.com");
        assert_eq!(clean["password_hash"], "[REDACTED]");
        assert_eq!(clean["nested"]["api_token"], "[REDACTED]");
        assert_eq!(clean["nested"]["safe_count"], 42);
    }
}
