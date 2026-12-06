//! Wave 3 M3.6: Enterprise SIEM Sink Configuration & Audit NDJSON Exporter (`siem.rs`).

use chrono::{DateTime, Utc};
use ferqora_foundation::{DomainError, RequestId, StoreId, UserId};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{redact_sensitive_json, AuditActorType, NewAuditEvent, PgAuditRepository};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiemSinkConfigView {
    pub store_id: StoreId,
    pub sink_kind: String,
    pub endpoint_url: String,
    pub has_token: bool,
    pub token_hint: Option<String>,
    pub enabled: bool,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct UpsertSiemSinkInput<'a> {
    pub sink_kind: &'a str,
    pub endpoint_url: &'a str,
    pub enabled: bool,
    pub token_ciphertext: Option<&'a [u8]>,
    pub token_hint: Option<&'a str>,
}

pub struct PgSiemRepository;

impl PgSiemRepository {
    pub fn validate_sink(
        sink_kind: &str,
        endpoint_url: &str,
    ) -> Result<(String, String), DomainError> {
        let kind = sink_kind.trim().to_ascii_lowercase();
        if !matches!(kind.as_str(), "webhook_ndjson" | "syslog_tls" | "s3_audit") {
            return Err(DomainError::Validation {
                code: "INVALID_SIEM_SINK_KIND",
                message: format!("Unsupported SIEM sink_kind '{kind}'"),
            });
        }
        let ep = endpoint_url.trim();
        if !ep.starts_with("https://") || ep.len() < 12 || ep.contains('\r') || ep.contains('\n') {
            return Err(DomainError::Validation {
                code: "SIEM_HTTPS_REQUIRED",
                message: "SIEM endpoint_url must be a valid https:// URL".to_string(),
            });
        }
        Ok((kind, ep.to_string()))
    }

    pub async fn upsert_sink_config(
        pool: &PgPool,
        store_id: StoreId,
        actor_id: UserId,
        request_id: RequestId,
        input: UpsertSiemSinkInput<'_>,
    ) -> Result<SiemSinkConfigView, DomainError> {
        let (kind, ep) = Self::validate_sink(input.sink_kind, input.endpoint_url)?;
        let enabled = input.enabled;
        let token_ciphertext = input.token_ciphertext;
        let token_hint = input.token_hint;
        let store_uuid = store_id.as_uuid();
        let mut tx = pool.begin().await?;
        let (has_token, ret_hint, updated_at): (bool, Option<String>, DateTime<Utc>) =
            sqlx::query_as(
                r#"
                INSERT INTO siem_sink_configs (
                    id, store_id, sink_kind, endpoint_url, auth_token_ciphertext, token_hint, enabled, updated_by, updated_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
                ON CONFLICT (store_id, sink_kind) DO UPDATE SET
                    endpoint_url = EXCLUDED.endpoint_url,
                    auth_token_ciphertext = COALESCE(EXCLUDED.auth_token_ciphertext, siem_sink_configs.auth_token_ciphertext),
                    token_hint = COALESCE(EXCLUDED.token_hint, siem_sink_configs.token_hint),
                    enabled = EXCLUDED.enabled,
                    updated_by = EXCLUDED.updated_by,
                    updated_at = now()
                RETURNING (auth_token_ciphertext IS NOT NULL), token_hint, updated_at
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(store_uuid)
            .bind(&kind)
            .bind(&ep)
            .bind(token_ciphertext)
            .bind(token_hint)
            .bind(enabled)
            .bind(actor_id.as_uuid())
            .fetch_one(&mut *tx)
            .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(store_id),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "siem.sink.upserted".to_string(),
                target_type: "siem_sink_config".to_string(),
                target_id: kind.clone(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({ "sink_kind": kind, "enabled": enabled }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(SiemSinkConfigView {
            store_id,
            sink_kind: kind,
            endpoint_url: ep,
            has_token,
            token_hint: ret_hint,
            enabled,
            updated_at,
        })
    }

    pub async fn export_audit_ndjson(
        pool: &PgPool,
        store_id: StoreId,
        limit: i64,
    ) -> Result<String, DomainError> {
        let clamped = limit.clamp(1, 1000);
        type Row = (
            Uuid,
            String,
            String,
            String,
            String,
            serde_json::Value,
            DateTime<Utc>,
        );
        let rows: Vec<Row> = sqlx::query_as(
            r#"
            SELECT id, actor_type, actor_id, action, target_type, metadata, occurred_at
              FROM audit_events
             WHERE store_id = $1
             ORDER BY occurred_at DESC
             LIMIT $2
            "#,
        )
        .bind(store_id.as_uuid())
        .bind(clamped)
        .fetch_all(pool)
        .await?;

        let mut ndjson = String::new();
        for (id, actor_type, actor_id, action, target_type, meta, occurred_at) in rows {
            let scrubbed = redact_sensitive_json(&meta);
            let line = serde_json::json!({
                "id": id,
                "store_id": store_id.as_uuid(),
                "actor_type": actor_type,
                "actor_id": actor_id,
                "action": action,
                "target_type": target_type,
                "metadata": scrubbed,
                "occurred_at": occurred_at,
            });
            ndjson.push_str(&line.to_string());
            ndjson.push('\n');
        }
        Ok(ndjson)
    }
}
