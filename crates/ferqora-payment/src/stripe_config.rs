//! Secure Merchant-Direct Stripe Configuration (`crates/ferqora-payment/src/stripe_config.rs`).
//!
//! Reuses FERQORA's existing `FQMF2` RFC 8439 ChaCha20-Poly1305 AEAD envelope
//! (`ferqora_identity::encrypt_secret_aead_fqmf2` / `decrypt_secret_aead_fqmf2`) bound to
//! `(store_id, config_id, purpose, key_version)`.
//!
//! Security Guarantees:
//! - Zero plaintext secret keys or webhook secrets in PostgreSQL, logs, or API responses.
//! - Prefers least-privilege Stripe Restricted API Keys (`rk_test_*` / `rk_live_*`) while also
//!   supporting standard secret keys (`sk_test_*` / `sk_live_*`).
//! - Strictly prevents cross-mode key mixing (`pk_live_` vs `sk_test_`, etc.).
//! - Strictly prevents enabling/configuring Stripe Live mode in non-production environments.
//! - Prevents claiming `live_verified` without an explicit non-empty `verification_evidence_ref`.
//! - Supports zero-downtime webhook secret rotation with bounded grace period (`<= 24 hours`).

use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use ferqora_foundation::{DomainError, RequestId, StoreId, UserId};
use ferqora_identity::{decrypt_secret_aead_fqmf2, encrypt_secret_aead_fqmf2, SecretAeadContext};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository, RedactedSecret};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::stripe_client::DEFAULT_STRIPE_API_VERSION;

const AEAD_PURPOSE_STRIPE_SECRET_KEY: &str = "stripe_secret_key";
const AEAD_PURPOSE_STRIPE_WEBHOOK_SECRET: &str = "stripe_webhook_secret";
const MAX_ROTATION_GRACE_HOURS: i64 = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StripeMode {
    Test,
    Live,
}

impl StripeMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Test => "test",
            Self::Live => "live",
        }
    }

    #[must_use]
    pub const fn is_live(self) -> bool {
        matches!(self, Self::Live)
    }
}

impl FromStr for StripeMode {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "test" => Ok(Self::Test),
            "live" => Ok(Self::Live),
            other => Err(DomainError::Validation {
                code: "INVALID_STRIPE_MODE",
                message: format!("Invalid Stripe mode '{other}' (expected 'test' or 'live')"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StripeConfigStatus {
    NotConfigured,
    TestConfigured,
    TestVerified,
    LiveConfigured,
    LiveVerified,
}

impl StripeConfigStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotConfigured => "not_configured",
            Self::TestConfigured => "test_configured",
            Self::TestVerified => "test_verified",
            Self::LiveConfigured => "live_configured",
            Self::LiveVerified => "live_verified",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StripeCaptureMethod {
    Automatic,
    Manual,
}

impl StripeCaptureMethod {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Automatic => "automatic",
            Self::Manual => "manual",
        }
    }
}

impl FromStr for StripeCaptureMethod {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "automatic" => Ok(Self::Automatic),
            "manual" => Ok(Self::Manual),
            other => Err(DomainError::Validation {
                code: "INVALID_CAPTURE_METHOD",
                message: format!(
                    "Invalid capture_method '{other}' (expected 'automatic' or 'manual')"
                ),
            }),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertStoreStripeConfigInput {
    pub mode: StripeMode,
    #[serde(default)]
    pub enabled: bool,
    pub stripe_account_id: String,
    pub publishable_key: String,
    pub secret_key: String,
    pub webhook_secret: String,
    #[serde(default)]
    pub stripe_api_version: Option<String>,
    #[serde(default)]
    pub capture_method: Option<String>,
    /// Optional status promotion (e.g. `test_verified` or `live_verified` with evidence ref)
    #[serde(default)]
    pub verification_evidence_ref: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RotateStripeSecretsInput {
    pub mode: StripeMode,
    pub new_secret_key: Option<String>,
    pub new_webhook_secret: Option<String>,
    #[serde(default = "default_grace_hours")]
    pub webhook_grace_hours: i64,
}

const fn default_grace_hours() -> i64 {
    6
}

/// Redacted Admin API view — NEVER contains plaintext secret keys or webhook secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreStripeConfigView {
    pub id: Uuid,
    pub store_id: StoreId,
    pub mode: StripeMode,
    pub enabled: bool,
    pub status: String,
    pub stripe_account_id: String,
    pub publishable_key: String,
    pub secret_key_hint: String,
    pub has_webhook_secret: bool,
    pub webhook_secret_rotation_active: bool,
    pub stripe_api_version: String,
    pub capture_method: String,
    pub encryption_format: String,
    pub verified_at: Option<DateTime<Utc>>,
    pub verification_evidence_ref: Option<String>,
    pub rotated_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

/// Public Storefront payment configuration — strictly non-secret fields only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorefrontPaymentConfigView {
    pub stripe_enabled: bool,
    pub stripe_mode: Option<StripeMode>,
    pub stripe_publishable_key: Option<String>,
    pub stripe_status: String,
    pub manual_enabled: bool,
}

/// Internal server-side decrypted credentials (NEVER serialized or logged).
#[derive(Debug, Clone)]
pub struct ResolvedStripeCredentials {
    pub config_id: Uuid,
    pub store_id: StoreId,
    pub mode: StripeMode,
    pub stripe_account_id: String,
    pub publishable_key: String,
    pub secret_key: RedactedSecret,
    pub webhook_secret: RedactedSecret,
    pub previous_webhook_secret: Option<RedactedSecret>,
    pub stripe_api_version: String,
    pub capture_method: StripeCaptureMethod,
}

/// Validates key prefixes against `mode` and environment rules, returning a safe redacted hint.
pub fn validate_stripe_key_pair(
    app_env: &str,
    mode: StripeMode,
    publishable_key: &str,
    secret_key: &str,
    webhook_secret: &str,
) -> Result<String, DomainError> {
    let pk = publishable_key.trim();
    let sk = secret_key.trim();
    let wh = webhook_secret.trim();

    if mode.is_live() && !app_env.eq_ignore_ascii_case("production") {
        return Err(DomainError::Forbidden {
            code: "LIVE_STRIPE_FORBIDDEN_IN_NON_PROD",
            message: "Stripe Live Mode credentials cannot be configured or activated in non-production environments".to_string(),
        });
    }

    match mode {
        StripeMode::Test => {
            if !pk.starts_with("pk_test_") || pk.len() < 20 {
                return Err(DomainError::Validation {
                    code: "STRIPE_KEY_MODE_MISMATCH",
                    message: "Stripe Test Mode requires a valid pk_test_ publishable key"
                        .to_string(),
                });
            }
            if !(sk.starts_with("sk_test_") || sk.starts_with("rk_test_")) || sk.len() < 20 {
                return Err(DomainError::Validation {
                    code: "STRIPE_KEY_MODE_MISMATCH",
                    message: "Stripe Test Mode requires a valid rk_test_ (restricted) or sk_test_ server key".to_string(),
                });
            }
        }
        StripeMode::Live => {
            if !pk.starts_with("pk_live_") || pk.len() < 20 {
                return Err(DomainError::Validation {
                    code: "STRIPE_KEY_MODE_MISMATCH",
                    message: "Stripe Live Mode requires a valid pk_live_ publishable key"
                        .to_string(),
                });
            }
            if !(sk.starts_with("sk_live_") || sk.starts_with("rk_live_")) || sk.len() < 20 {
                return Err(DomainError::Validation {
                    code: "STRIPE_KEY_MODE_MISMATCH",
                    message: "Stripe Live Mode requires a valid rk_live_ (restricted) or sk_live_ server key".to_string(),
                });
            }
        }
    }

    if !wh.starts_with("whsec_") || wh.len() < 16 {
        return Err(DomainError::Validation {
            code: "INVALID_STRIPE_WEBHOOK_SECRET",
            message:
                "Stripe webhook signing secret must start with whsec_ and be at least 16 chars"
                    .to_string(),
        });
    }

    Ok(build_redacted_key_hint(sk))
}

#[must_use]
pub fn build_redacted_key_hint(secret_key: &str) -> String {
    let trimmed = secret_key.trim();
    let prefix = if trimmed.len() >= 8 {
        &trimmed[..8]
    } else {
        "stripe_"
    };
    let suffix = if trimmed.len() >= 4 {
        &trimmed[trimmed.len() - 4..]
    } else {
        "****"
    };
    format!("{prefix}...{suffix}")
}

pub struct PgStripeConfigRepository;

impl PgStripeConfigRepository {
    /// Creates or updates a store's encrypted Stripe configuration for `input.mode`.
    /// Live mode is strictly rejected in non-production environments and requires explicit
    /// `verification_evidence_ref` before status can be marked `live_verified`.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_config(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        app_env: &str,
        master_key: &[u8],
        master_key_version: u16,
        input: &UpsertStoreStripeConfigInput,
    ) -> Result<StoreStripeConfigView, DomainError> {
        let account_id = input.stripe_account_id.trim();
        if account_id.is_empty() || account_id.len() > 128 {
            return Err(DomainError::Validation {
                code: "INVALID_STRIPE_ACCOUNT_ID",
                message: "stripe_account_id is required (1..=128 chars)".to_string(),
            });
        }

        let key_hint = validate_stripe_key_pair(
            app_env,
            input.mode,
            &input.publishable_key,
            &input.secret_key,
            &input.webhook_secret,
        )?;

        let capture_method = match input.capture_method.as_deref() {
            Some(s) => StripeCaptureMethod::from_str(s)?,
            None => StripeCaptureMethod::Automatic,
        };
        let api_version = input
            .stripe_api_version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_STRIPE_API_VERSION)
            .to_string();

        let evidence_ref = input
            .verification_evidence_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let (status, verified_at) = match (input.mode, evidence_ref.is_some()) {
            (StripeMode::Test, false) => (StripeConfigStatus::TestConfigured, None),
            (StripeMode::Test, true) => (StripeConfigStatus::TestVerified, Some(Utc::now())),
            (StripeMode::Live, false) => (StripeConfigStatus::LiveConfigured, None),
            (StripeMode::Live, true) => (StripeConfigStatus::LiveVerified, Some(Utc::now())),
        };

        // Live mode cannot be enabled unless explicitly verified with evidence_ref
        if input.mode.is_live() && input.enabled && status != StripeConfigStatus::LiveVerified {
            return Err(DomainError::Forbidden {
                code: "LIVE_STRIPE_VERIFICATION_REQUIRED",
                message: "Stripe Live Mode remains disabled by default until authorized verification_evidence_ref is recorded".to_string(),
            });
        }

        let store_id = scope.store_id();
        let store_uuid = store_id.as_uuid();
        let mut tx = pool.begin().await?;

        let existing_id: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM store_stripe_configs WHERE store_id = $1 AND mode = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(input.mode.as_str())
        .fetch_optional(&mut *tx)
        .await?;

        let config_id = existing_id.map_or_else(Uuid::new_v4, |(id,)| id);

        let sk_ciphertext = encrypt_secret_aead_fqmf2(
            master_key,
            SecretAeadContext {
                purpose: AEAD_PURPOSE_STRIPE_SECRET_KEY,
                key_version: master_key_version,
                owner_id: store_uuid,
                subject_id: config_id,
            },
            input.secret_key.trim().as_bytes(),
        )?;

        let wh_ciphertext = encrypt_secret_aead_fqmf2(
            master_key,
            SecretAeadContext {
                purpose: AEAD_PURPOSE_STRIPE_WEBHOOK_SECRET,
                key_version: master_key_version,
                owner_id: store_uuid,
                subject_id: config_id,
            },
            input.webhook_secret.trim().as_bytes(),
        )?;

        // Only one mode may be enabled per store at a time
        if input.enabled {
            sqlx::query(
                "UPDATE store_stripe_configs SET enabled = false, updated_at = now() WHERE store_id = $1 AND mode <> $2",
            )
            .bind(store_uuid)
            .bind(input.mode.as_str())
            .execute(&mut *tx)
            .await?;
        }

        let now = Utc::now();
        if existing_id.is_some() {
            sqlx::query(
                r#"
                UPDATE store_stripe_configs
                   SET enabled = $1,
                       status = $2,
                       stripe_account_id = $3,
                       publishable_key = $4,
                       secret_key_ciphertext = $5,
                       secret_key_hint = $6,
                       webhook_secret_ciphertext = $7,
                       secret_key_version = $8,
                       encryption_format = 'FQMF2',
                       stripe_api_version = $9,
                       capture_method = $10,
                       verified_at = COALESCE($11, verified_at),
                       verification_evidence_ref = COALESCE($12, verification_evidence_ref),
                       updated_at = $13
                 WHERE id = $14 AND store_id = $15
                "#,
            )
            .bind(input.enabled)
            .bind(status.as_str())
            .bind(account_id)
            .bind(input.publishable_key.trim())
            .bind(&sk_ciphertext)
            .bind(&key_hint)
            .bind(&wh_ciphertext)
            .bind(i16::try_from(master_key_version).unwrap_or(1))
            .bind(&api_version)
            .bind(capture_method.as_str())
            .bind(verified_at)
            .bind(&evidence_ref)
            .bind(now)
            .bind(config_id)
            .bind(store_uuid)
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query(
                r#"
                INSERT INTO store_stripe_configs (
                    id, store_id, mode, enabled, status, stripe_account_id,
                    publishable_key, secret_key_ciphertext, secret_key_hint,
                    webhook_secret_ciphertext, secret_key_version, encryption_format,
                    stripe_api_version, capture_method, verified_at,
                    verification_evidence_ref, created_at, updated_at
                ) VALUES (
                    $1, $2, $3, $4, $5, $6,
                    $7, $8, $9,
                    $10, $11, 'FQMF2',
                    $12, $13, $14,
                    $15, $16, $16
                )
                "#,
            )
            .bind(config_id)
            .bind(store_uuid)
            .bind(input.mode.as_str())
            .bind(input.enabled)
            .bind(status.as_str())
            .bind(account_id)
            .bind(input.publishable_key.trim())
            .bind(&sk_ciphertext)
            .bind(&key_hint)
            .bind(&wh_ciphertext)
            .bind(i16::try_from(master_key_version).unwrap_or(1))
            .bind(&api_version)
            .bind(capture_method.as_str())
            .bind(verified_at)
            .bind(&evidence_ref)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        }

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(store_id),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "payment.stripe_config_upserted".to_string(),
                target_type: "store_stripe_config".to_string(),
                target_id: config_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "mode": input.mode.as_str(),
                    "enabled": input.enabled,
                    "status": status.as_str(),
                    "stripe_account_id": account_id,
                    "secret_key_hint": key_hint,
                    "encryption_format": "FQMF2",
                    "capture_method": capture_method.as_str(),
                    "stripe_api_version": api_version
                }),
            },
        )
        .await?;

        tx.commit().await?;

        Self::get_admin_config_view_for_mode(pool, scope, input.mode)
            .await?
            .ok_or_else(|| {
                DomainError::Database("Stripe config disappeared after upsert".to_string())
            })
    }

    /// Rotates Stripe API secret key and/or webhook signing secret while preserving the previous
    /// `FQMF2`-encrypted webhook secret for up to `webhook_grace_hours` (`<= 24h`).
    #[allow(clippy::too_many_arguments)]
    pub async fn rotate_secrets(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        app_env: &str,
        master_key: &[u8],
        master_key_version: u16,
        input: &RotateStripeSecretsInput,
    ) -> Result<StoreStripeConfigView, DomainError> {
        if input.new_secret_key.is_none() && input.new_webhook_secret.is_none() {
            return Err(DomainError::Validation {
                code: "STRIPE_ROTATION_EMPTY",
                message: "Specify new_secret_key and/or new_webhook_secret to rotate".to_string(),
            });
        }
        if input.mode.is_live() && !app_env.eq_ignore_ascii_case("production") {
            return Err(DomainError::Forbidden {
                code: "LIVE_STRIPE_FORBIDDEN_IN_NON_PROD",
                message: "Cannot rotate Stripe Live credentials outside production".to_string(),
            });
        }

        let grace_hours = input.webhook_grace_hours.clamp(1, MAX_ROTATION_GRACE_HOURS);
        let store_id = scope.store_id();
        let store_uuid = store_id.as_uuid();
        let mut tx = pool.begin().await?;

        type RotRow = (Uuid, String, Vec<u8>, String, Vec<u8>);
        let row: RotRow = sqlx::query_as(
            r#"
            SELECT id, publishable_key, secret_key_ciphertext, secret_key_hint, webhook_secret_ciphertext
              FROM store_stripe_configs
             WHERE store_id = $1 AND mode = $2
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(input.mode.as_str())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| DomainError::NotFound {
            code: "STRIPE_CONFIG_NOT_FOUND",
            message: "No Stripe configuration exists for this store and mode".to_string(),
        })?;

        let (config_id, publishable_key, mut sk_ct, mut key_hint, cur_wh_ct) = row;
        let mut new_wh_ct = cur_wh_ct.clone();
        let mut prev_wh_ct: Option<Vec<u8>> = None;
        let mut prev_wh_exp: Option<DateTime<Utc>> = None;

        if let Some(ref sk) = input.new_secret_key {
            let trimmed = sk.trim();
            // Reuse exact mode validation using a valid dummy webhook secret
            key_hint = validate_stripe_key_pair(
                app_env,
                input.mode,
                &publishable_key,
                trimmed,
                "whsec_rotation_placeholder_000",
            )?;
            sk_ct = encrypt_secret_aead_fqmf2(
                master_key,
                SecretAeadContext {
                    purpose: AEAD_PURPOSE_STRIPE_SECRET_KEY,
                    key_version: master_key_version,
                    owner_id: store_uuid,
                    subject_id: config_id,
                },
                trimmed.as_bytes(),
            )?;
        }

        if let Some(ref wh) = input.new_webhook_secret {
            let trimmed = wh.trim();
            if !trimmed.starts_with("whsec_") || trimmed.len() < 16 {
                return Err(DomainError::Validation {
                    code: "INVALID_STRIPE_WEBHOOK_SECRET",
                    message: "New webhook secret must start with whsec_ and be at least 16 chars"
                        .to_string(),
                });
            }
            new_wh_ct = encrypt_secret_aead_fqmf2(
                master_key,
                SecretAeadContext {
                    purpose: AEAD_PURPOSE_STRIPE_WEBHOOK_SECRET,
                    key_version: master_key_version,
                    owner_id: store_uuid,
                    subject_id: config_id,
                },
                trimmed.as_bytes(),
            )?;
            prev_wh_ct = Some(cur_wh_ct);
            prev_wh_exp = Some(Utc::now() + Duration::hours(grace_hours));
        }

        let now = Utc::now();
        sqlx::query(
            r#"
            UPDATE store_stripe_configs
               SET secret_key_ciphertext = $1,
                   secret_key_hint = $2,
                   webhook_secret_ciphertext = $3,
                   previous_webhook_secret_ciphertext = COALESCE($4, previous_webhook_secret_ciphertext),
                   previous_webhook_secret_expires_at = COALESCE($5, previous_webhook_secret_expires_at),
                   secret_key_version = $6,
                   rotated_at = $7,
                   updated_at = $7
             WHERE id = $8 AND store_id = $9
            "#,
        )
        .bind(&sk_ct)
        .bind(&key_hint)
        .bind(&new_wh_ct)
        .bind(&prev_wh_ct)
        .bind(prev_wh_exp)
        .bind(i16::try_from(master_key_version).unwrap_or(1))
        .bind(now)
        .bind(config_id)
        .bind(store_uuid)
        .execute(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(store_id),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "payment.stripe_secrets_rotated".to_string(),
                target_type: "store_stripe_config".to_string(),
                target_id: config_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "mode": input.mode.as_str(),
                    "rotated_api_key": input.new_secret_key.is_some(),
                    "rotated_webhook_secret": input.new_webhook_secret.is_some(),
                    "secret_key_hint": key_hint,
                    "webhook_grace_hours": grace_hours
                }),
            },
        )
        .await?;

        tx.commit().await?;

        Self::get_admin_config_view_for_mode(pool, scope, input.mode)
            .await?
            .ok_or_else(|| {
                DomainError::Database("Stripe config disappeared after rotation".to_string())
            })
    }

    /// Revokes/deletes a store's Stripe configuration for `mode`.
    pub async fn revoke_config(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        mode: StripeMode,
    ) -> Result<(), DomainError> {
        let store_id = scope.store_id();
        let store_uuid = store_id.as_uuid();
        let mut tx = pool.begin().await?;

        let deleted: Option<(Uuid,)> = sqlx::query_as(
            "DELETE FROM store_stripe_configs WHERE store_id = $1 AND mode = $2 RETURNING id",
        )
        .bind(store_uuid)
        .bind(mode.as_str())
        .fetch_optional(&mut *tx)
        .await?;

        let (config_id,) = deleted.ok_or_else(|| DomainError::NotFound {
            code: "STRIPE_CONFIG_NOT_FOUND",
            message: "No Stripe configuration exists for this store and mode".to_string(),
        })?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(store_id),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "payment.stripe_config_revoked".to_string(),
                target_type: "store_stripe_config".to_string(),
                target_id: config_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({ "mode": mode.as_str() }),
            },
        )
        .await?;

        tx.commit().await?;
        Ok(())
    }

    pub async fn list_admin_config_views(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<Vec<StoreStripeConfigView>, DomainError> {
        type Row = (
            Uuid,
            String,
            bool,
            String,
            String,
            String,
            String,
            Option<DateTime<Utc>>,
            String,
            String,
            String,
            Option<DateTime<Utc>>,
            Option<String>,
            Option<DateTime<Utc>>,
            DateTime<Utc>,
        );
        let rows: Vec<Row> = sqlx::query_as(
            r#"
            SELECT id, mode, enabled, status, stripe_account_id, publishable_key,
                   secret_key_hint, previous_webhook_secret_expires_at,
                   stripe_api_version, capture_method, encryption_format,
                   verified_at, verification_evidence_ref, rotated_at, updated_at
              FROM store_stripe_configs
             WHERE store_id = $1
             ORDER BY mode ASC
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .fetch_all(pool)
        .await?;

        let now = Utc::now();
        rows.into_iter()
            .map(|r| {
                let mode = StripeMode::from_str(&r.1)?;
                Ok(StoreStripeConfigView {
                    id: r.0,
                    store_id: scope.store_id(),
                    mode,
                    enabled: r.2,
                    status: r.3,
                    stripe_account_id: r.4,
                    publishable_key: r.5,
                    secret_key_hint: r.6,
                    has_webhook_secret: true,
                    webhook_secret_rotation_active: r.7.is_some_and(|exp| exp > now),
                    stripe_api_version: r.8,
                    capture_method: r.9,
                    encryption_format: r.10,
                    verified_at: r.11,
                    verification_evidence_ref: r.12,
                    rotated_at: r.13,
                    updated_at: r.14,
                })
            })
            .collect()
    }

    pub async fn get_admin_config_view_for_mode(
        pool: &PgPool,
        scope: StoreScopeGuard,
        mode: StripeMode,
    ) -> Result<Option<StoreStripeConfigView>, DomainError> {
        let views = Self::list_admin_config_views(pool, scope).await?;
        Ok(views.into_iter().find(|v| v.mode == mode))
    }

    /// Public Storefront payment configuration — strictly non-secret fields only.
    pub async fn get_storefront_public_config(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<StorefrontPaymentConfigView, DomainError> {
        let active: Option<(String, String, String)> = sqlx::query_as(
            r#"
            SELECT mode, publishable_key, status
              FROM store_stripe_configs
             WHERE store_id = $1 AND enabled = true
             LIMIT 1
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .fetch_optional(pool)
        .await?;

        if let Some((mode_str, pk, status)) = active {
            let mode = StripeMode::from_str(&mode_str)?;
            return Ok(StorefrontPaymentConfigView {
                stripe_enabled: true,
                stripe_mode: Some(mode),
                stripe_publishable_key: Some(pk),
                stripe_status: status,
                manual_enabled: true,
            });
        }

        Ok(StorefrontPaymentConfigView {
            stripe_enabled: false,
            stripe_mode: None,
            stripe_publishable_key: None,
            stripe_status: StripeConfigStatus::NotConfigured.as_str().to_string(),
            manual_enabled: true,
        })
    }

    /// Decrypts a store's active Stripe credentials for server-side outbound API calls.
    /// Returns `Ok(None)` when the store has no enabled `store_stripe_configs` row.
    pub async fn resolve_active_credentials(
        pool: &PgPool,
        store_id: StoreId,
        app_env: &str,
        master_key: &[u8],
    ) -> Result<Option<ResolvedStripeCredentials>, DomainError> {
        type CredRow = (
            Uuid,
            String,
            String,
            String,
            Vec<u8>,
            Vec<u8>,
            Option<Vec<u8>>,
            Option<DateTime<Utc>>,
            i16,
            String,
            String,
        );
        let row: Option<CredRow> = sqlx::query_as(
            r#"
            SELECT id, mode, stripe_account_id, publishable_key,
                   secret_key_ciphertext, webhook_secret_ciphertext,
                   previous_webhook_secret_ciphertext, previous_webhook_secret_expires_at,
                   secret_key_version, stripe_api_version, capture_method
              FROM store_stripe_configs
             WHERE store_id = $1 AND enabled = true
             LIMIT 1
            "#,
        )
        .bind(store_id.as_uuid())
        .fetch_optional(pool)
        .await?;

        let Some(r) = row else {
            return Ok(None);
        };

        let mode = StripeMode::from_str(&r.1)?;
        if mode.is_live() && !app_env.eq_ignore_ascii_case("production") {
            return Err(DomainError::Forbidden {
                code: "LIVE_STRIPE_FORBIDDEN_IN_NON_PROD",
                message: "Refusing to decrypt or use Stripe Live credentials outside production"
                    .to_string(),
            });
        }

        let key_ver = u16::try_from(r.8).unwrap_or(1);
        let sk_bytes = decrypt_secret_aead_fqmf2(
            master_key,
            SecretAeadContext {
                purpose: AEAD_PURPOSE_STRIPE_SECRET_KEY,
                key_version: key_ver,
                owner_id: store_id.as_uuid(),
                subject_id: r.0,
            },
            &r.4,
        )?;
        let wh_bytes = decrypt_secret_aead_fqmf2(
            master_key,
            SecretAeadContext {
                purpose: AEAD_PURPOSE_STRIPE_WEBHOOK_SECRET,
                key_version: key_ver,
                owner_id: store_id.as_uuid(),
                subject_id: r.0,
            },
            &r.5,
        )?;

        let prev_wh = if let (Some(prev_ct), Some(exp)) = (r.6, r.7) {
            if exp > Utc::now() {
                let bytes = decrypt_secret_aead_fqmf2(
                    master_key,
                    SecretAeadContext {
                        purpose: AEAD_PURPOSE_STRIPE_WEBHOOK_SECRET,
                        key_version: key_ver,
                        owner_id: store_id.as_uuid(),
                        subject_id: r.0,
                    },
                    &prev_ct,
                )?;
                Some(RedactedSecret::new(String::from_utf8(bytes).map_err(
                    |_| DomainError::Database("Corrupt Stripe previous webhook secret".to_string()),
                )?)?)
            } else {
                None
            }
        } else {
            None
        };

        let sk_str = String::from_utf8(sk_bytes).map_err(|_| {
            DomainError::Database("Corrupt Stripe secret key plaintext".to_string())
        })?;
        let wh_str = String::from_utf8(wh_bytes).map_err(|_| {
            DomainError::Database("Corrupt Stripe webhook secret plaintext".to_string())
        })?;

        Ok(Some(ResolvedStripeCredentials {
            config_id: r.0,
            store_id,
            mode,
            stripe_account_id: r.2,
            publishable_key: r.3,
            secret_key: RedactedSecret::new(sk_str)?,
            webhook_secret: RedactedSecret::new(wh_str)?,
            previous_webhook_secret: prev_wh,
            stripe_api_version: r.9,
            capture_method: StripeCaptureMethod::from_str(&r.10)?,
        }))
    }

    /// Resolves decrypted credentials for a specific `(store_id, mode)` (used for inbound Stripe
    /// webhook verification where `livemode` selects `test` vs `live` strictly).
    pub async fn resolve_credentials_for_mode(
        pool: &PgPool,
        store_id: StoreId,
        mode: StripeMode,
        app_env: &str,
        master_key: &[u8],
    ) -> Result<Option<ResolvedStripeCredentials>, DomainError> {
        if mode.is_live() && !app_env.eq_ignore_ascii_case("production") {
            return Err(DomainError::Forbidden {
                code: "LIVE_STRIPE_FORBIDDEN_IN_NON_PROD",
                message: "Refusing to process Stripe Live webhook outside production".to_string(),
            });
        }

        type CredRow = (
            Uuid,
            String,
            String,
            Vec<u8>,
            Vec<u8>,
            Option<Vec<u8>>,
            Option<DateTime<Utc>>,
            i16,
            String,
            String,
        );
        let row: Option<CredRow> = sqlx::query_as(
            r#"
            SELECT id, stripe_account_id, publishable_key,
                   secret_key_ciphertext, webhook_secret_ciphertext,
                   previous_webhook_secret_ciphertext, previous_webhook_secret_expires_at,
                   secret_key_version, stripe_api_version, capture_method
              FROM store_stripe_configs
             WHERE store_id = $1 AND mode = $2
             LIMIT 1
            "#,
        )
        .bind(store_id.as_uuid())
        .bind(mode.as_str())
        .fetch_optional(pool)
        .await?;

        let Some(r) = row else {
            return Ok(None);
        };

        let key_ver = u16::try_from(r.7).unwrap_or(1);
        let sk_bytes = decrypt_secret_aead_fqmf2(
            master_key,
            SecretAeadContext {
                purpose: AEAD_PURPOSE_STRIPE_SECRET_KEY,
                key_version: key_ver,
                owner_id: store_id.as_uuid(),
                subject_id: r.0,
            },
            &r.3,
        )?;
        let wh_bytes = decrypt_secret_aead_fqmf2(
            master_key,
            SecretAeadContext {
                purpose: AEAD_PURPOSE_STRIPE_WEBHOOK_SECRET,
                key_version: key_ver,
                owner_id: store_id.as_uuid(),
                subject_id: r.0,
            },
            &r.4,
        )?;

        let prev_wh = if let (Some(prev_ct), Some(exp)) = (r.5, r.6) {
            if exp > Utc::now() {
                let bytes = decrypt_secret_aead_fqmf2(
                    master_key,
                    SecretAeadContext {
                        purpose: AEAD_PURPOSE_STRIPE_WEBHOOK_SECRET,
                        key_version: key_ver,
                        owner_id: store_id.as_uuid(),
                        subject_id: r.0,
                    },
                    &prev_ct,
                )?;
                Some(RedactedSecret::new(String::from_utf8(bytes).map_err(
                    |_| DomainError::Database("Corrupt Stripe previous webhook secret".to_string()),
                )?)?)
            } else {
                None
            }
        } else {
            None
        };

        Ok(Some(ResolvedStripeCredentials {
            config_id: r.0,
            store_id,
            mode,
            stripe_account_id: r.1,
            publishable_key: r.2,
            secret_key: RedactedSecret::new(String::from_utf8(sk_bytes).map_err(|_| {
                DomainError::Database("Corrupt Stripe secret key plaintext".to_string())
            })?)?,
            webhook_secret: RedactedSecret::new(String::from_utf8(wh_bytes).map_err(|_| {
                DomainError::Database("Corrupt Stripe webhook secret plaintext".to_string())
            })?)?,
            previous_webhook_secret: prev_wh,
            stripe_api_version: r.8,
            capture_method: StripeCaptureMethod::from_str(&r.9)?,
        }))
    }
}
