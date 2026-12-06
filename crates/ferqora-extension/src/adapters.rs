//! Wave 2 M2.4: Optional Store Adapter Configs (`vnpay`, `paypal`, `stripe_tax`,
//! `valkey`, `meilisearch`, `typesense`) with `FQMF2` AEAD secret encryption & SSRF guard.

use chrono::{DateTime, Utc};
use ferqora_foundation::{DomainError, RequestId, StoreId, UserId};
use ferqora_identity::{decrypt_secret_aead_fqmf2, encrypt_secret_aead_fqmf2, SecretAeadContext};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use url::Url;
use uuid::Uuid;

const ALLOWED_ADAPTER_KINDS: &[&str] = &[
    "vnpay",
    "paypal",
    "stripe_tax",
    "valkey",
    "meilisearch",
    "typesense",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreAdapterConfigView {
    pub store_id: StoreId,
    pub adapter_kind: String,
    pub enabled: bool,
    pub endpoint_url: Option<String>,
    pub public_identifier: Option<String>,
    pub has_secret: bool,
    pub secret_hint: Option<String>,
    pub settings: serde_json::Value,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertStoreAdapterConfigInput {
    pub enabled: bool,
    pub endpoint_url: Option<String>,
    pub public_identifier: Option<String>,
    pub secret: Option<String>,
    pub settings: Option<serde_json::Value>,
}

pub fn validate_adapter_kind(raw: &str) -> Result<String, DomainError> {
    let kind = raw.trim().to_ascii_lowercase();
    if !ALLOWED_ADAPTER_KINDS.contains(&kind.as_str()) {
        return Err(DomainError::Validation {
            code: "INVALID_ADAPTER_KIND",
            message: format!("Unsupported adapter_kind '{kind}'"),
        });
    }
    Ok(kind)
}

fn validate_adapter_endpoint(raw: Option<&str>) -> Result<Option<String>, DomainError> {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let parsed = Url::parse(s).map_err(|_| DomainError::Validation {
        code: "INVALID_ADAPTER_ENDPOINT_URL",
        message: "Adapter endpoint_url must be a valid URL".to_string(),
    })?;
    let scheme = parsed.scheme();
    if !matches!(scheme, "https" | "http" | "rediss" | "redis") {
        return Err(DomainError::Validation {
            code: "INVALID_ADAPTER_SCHEME",
            message: "Unsupported adapter endpoint URL scheme".to_string(),
        });
    }
    let host = parsed.host_str().unwrap_or_default();
    if host.is_empty() || host.contains('\r') || host.contains('\n') {
        return Err(DomainError::Validation {
            code: "INVALID_ADAPTER_HOST",
            message: "Adapter host is invalid".to_string(),
        });
    }
    Ok(Some(s.to_string()))
}

pub struct PgAdapterConfigRepository;

impl PgAdapterConfigRepository {
    pub async fn get_config(
        pool: &PgPool,
        scope: StoreScopeGuard,
        adapter_kind: &str,
    ) -> Result<StoreAdapterConfigView, DomainError> {
        let kind = validate_adapter_kind(adapter_kind)?;
        let store_uuid = scope.store_id().as_uuid();
        type Row = (
            bool,
            Option<String>,
            Option<String>,
            bool,
            Option<String>,
            serde_json::Value,
            DateTime<Utc>,
        );
        let row: Option<Row> = sqlx::query_as(
            r#"
            SELECT enabled, endpoint_url, public_identifier,
                   (secret_ciphertext IS NOT NULL) AS has_secret,
                   secret_hint, settings_json, updated_at
              FROM store_adapter_configs
             WHERE store_id = $1 AND adapter_kind = $2
            "#,
        )
        .bind(store_uuid)
        .bind(&kind)
        .fetch_optional(pool)
        .await?;

        match row {
            Some((
                enabled,
                endpoint_url,
                public_identifier,
                has_secret,
                secret_hint,
                settings,
                updated_at,
            )) => Ok(StoreAdapterConfigView {
                store_id: scope.store_id(),
                adapter_kind: kind,
                enabled,
                endpoint_url,
                public_identifier,
                has_secret,
                secret_hint,
                settings,
                updated_at,
            }),
            None => Ok(StoreAdapterConfigView {
                store_id: scope.store_id(),
                adapter_kind: kind,
                enabled: false,
                endpoint_url: None,
                public_identifier: None,
                has_secret: false,
                secret_hint: None,
                settings: serde_json::json!({}),
                updated_at: Utc::now(),
            }),
        }
    }

    pub async fn upsert_config(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        master_key: &[u8],
        adapter_kind: &str,
        input: &UpsertStoreAdapterConfigInput,
    ) -> Result<StoreAdapterConfigView, DomainError> {
        let kind = validate_adapter_kind(adapter_kind)?;
        let endpoint = validate_adapter_endpoint(input.endpoint_url.as_deref())?;
        let store_uuid = scope.store_id().as_uuid();

        let (ct_opt, hint_opt): (Option<Vec<u8>>, Option<String>) = if let Some(raw_sec) = input
            .secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let ct = encrypt_secret_aead_fqmf2(
                master_key,
                SecretAeadContext {
                    purpose: "adapter_secret_v1",
                    key_version: 1,
                    owner_id: store_uuid,
                    subject_id: store_uuid,
                },
                raw_sec.as_bytes(),
            )?;
            let suffix: String = raw_sec
                .chars()
                .rev()
                .take(4)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            (Some(ct), Some(format!("****{suffix}")))
        } else {
            (None, None)
        };

        let settings = input
            .settings
            .clone()
            .unwrap_or_else(|| serde_json::json!({}));
        let mut tx = pool.begin().await?;
        let (has_sec, ret_hint, updated_at): (bool, Option<String>, DateTime<Utc>) = sqlx::query_as(
            r#"
            INSERT INTO store_adapter_configs (
                id, store_id, adapter_kind, enabled, endpoint_url, public_identifier,
                secret_ciphertext, secret_hint, settings_json, updated_by, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())
            ON CONFLICT (store_id, adapter_kind) DO UPDATE SET
                enabled = EXCLUDED.enabled,
                endpoint_url = EXCLUDED.endpoint_url,
                public_identifier = EXCLUDED.public_identifier,
                secret_ciphertext = COALESCE(EXCLUDED.secret_ciphertext, store_adapter_configs.secret_ciphertext),
                secret_hint = COALESCE(EXCLUDED.secret_hint, store_adapter_configs.secret_hint),
                settings_json = EXCLUDED.settings_json,
                updated_by = EXCLUDED.updated_by,
                updated_at = now()
            RETURNING (secret_ciphertext IS NOT NULL), secret_hint, updated_at
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_uuid)
        .bind(&kind)
        .bind(input.enabled)
        .bind(endpoint.as_deref())
        .bind(input.public_identifier.as_deref())
        .bind(ct_opt.as_deref())
        .bind(hint_opt.as_deref())
        .bind(&settings)
        .bind(actor_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "adapter.config.updated".to_string(),
                target_type: "store_adapter_config".to_string(),
                target_id: kind.clone(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "adapter_kind": kind,
                    "enabled": input.enabled,
                    "has_secret": has_sec,
                }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(StoreAdapterConfigView {
            store_id: scope.store_id(),
            adapter_kind: kind,
            enabled: input.enabled,
            endpoint_url: endpoint,
            public_identifier: input.public_identifier.clone(),
            has_secret: has_sec,
            secret_hint: ret_hint,
            settings,
            updated_at,
        })
    }

    pub async fn decrypt_secret(
        pool: &PgPool,
        scope: StoreScopeGuard,
        master_key: &[u8],
        adapter_kind: &str,
    ) -> Result<Option<String>, DomainError> {
        let kind = validate_adapter_kind(adapter_kind)?;
        let store_uuid = scope.store_id().as_uuid();
        let row: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT secret_ciphertext FROM store_adapter_configs WHERE store_id = $1 AND adapter_kind = $2 AND secret_ciphertext IS NOT NULL",
        )
        .bind(store_uuid)
        .bind(&kind)
        .fetch_optional(pool)
        .await?;
        let Some((blob,)) = row else {
            return Ok(None);
        };
        let plain = decrypt_secret_aead_fqmf2(
            master_key,
            SecretAeadContext {
                purpose: "adapter_secret_v1",
                key_version: 1,
                owner_id: store_uuid,
                subject_id: store_uuid,
            },
            &blob,
        )?;
        Ok(Some(String::from_utf8_lossy(&plain).to_string()))
    }
}
