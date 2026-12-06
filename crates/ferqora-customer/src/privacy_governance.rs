//! PostgreSQL 16 Global Privacy & Data Governance Repository (`ferqora-customer`).
//!
//! Implements P5-12D core engineering controls:
//! - Auditable DSAR intake, anti-enumeration verification, idempotency, and strict state transitions.
//! - Structured JSON & CSV data export encrypted at rest (`FQMF2` AEAD) with SHA-256 manifest,
//!   short-lived download tokens, expiry enforcement, and strict secret/cross-tenant exclusion.
//! - Rectification of mutable customer profile/address records while preserving immutable order snapshots.
//! - Controlled erasure & anonymization across all customer PII tables (`customers`, `customer_addresses`,
//!   `checkout_sessions`, `orders.customer_email`, `order_addresses`, `order_shipping_lines.destination_snapshot`,
//!   `coupon_redemptions.customer_email`, `tax_exemptions.customer_email`), preserving immutable financial
//!   totals/tax snapshots, enforcing active legal holds (`LEGAL_HOLD_ACTIVE`), recording durable erasure
//!   tombstones (`privacy_erasure_tombstones`), and supporting idempotent post-restore tombstone re-application.
//! - Policy-driven retention registry (zero destructive defaults; fail-closed unknown policies) and legal holds.
//! - Versioned customer consent & communication preferences (withdrawing optional marketing never blocks
//!   required service communications).
//! - Cross-border data transfer & residency governance (`0` approved regions by default; fail-closed).

use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use ferqora_foundation::{
    can_send_communication, evaluate_retention_policy, validate_region_transfer_approval,
    CommunicationClass, ConsentStatus, CustomerId, DataSubjectType, DataTransferStatus,
    DomainError, DsarRequestType, DsarStatus, LawfulBasis, PrivacyDataCategory,
    ResidencyConstraint, RetentionAction, RetentionEvaluationResult, RetentionPolicyRule,
    TenantOwnership, UserId, PRIVACY_POLICY_VERSION,
};
use ferqora_identity::{
    decrypt_secret_aead_fqmf2, encrypt_secret_aead_fqmf2, sha256_token_hex, SecretAeadContext,
};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

const AEAD_PURPOSE_PRIVACY_EXPORT: &str = "privacy_export_artifact";
const EXPORT_KEY_VERSION: u16 = 1;

#[must_use]
pub fn normalize_and_hash_email(email: &str) -> String {
    let normalized = email.trim().to_ascii_lowercase();
    hex::encode(Sha256::digest(normalized.as_bytes()))
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn csv_escape(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

// =============================================================================
// DTOs
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsarRequestRecord {
    pub id: Uuid,
    pub store_id: Uuid,
    pub request_type: DsarRequestType,
    pub status: DsarStatus,
    pub subject_type: DataSubjectType,
    pub subject_customer_id: Option<Uuid>,
    pub subject_email_sha256: String,
    pub requester_channel: String,
    pub verification_method: String,
    pub verification_status: String,
    pub verified_at: Option<DateTime<Utc>>,
    pub idempotency_key: String,
    pub correlation_id: Uuid,
    pub policy_version: String,
    pub per_system_status_json: serde_json::Value,
    pub external_dependencies_json: serde_json::Value,
    pub resolution_summary: Option<String>,
    pub reason_code: Option<String>,
    pub requested_by_actor_type: String,
    pub requested_by_actor_id: Option<String>,
    pub processed_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub completed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
pub struct CreateDsarRequestInput {
    pub request_type: DsarRequestType,
    pub subject_type: DataSubjectType,
    pub subject_email: String,
    pub subject_customer_id: Option<CustomerId>,
    pub requester_channel: String,
    pub pre_verified_by_authenticated_session: bool,
    pub idempotency_key: String,
    pub correlation_id: Uuid,
    pub requested_by_actor_type: String,
    pub requested_by_actor_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateDsarRequestResult {
    pub dsar: DsarRequestRecord,
    pub replayed: bool,
    /// Returned only on fresh creation when verification is required; never persisted in plaintext.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_challenge_token: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrivacyExportFormat {
    Json,
    Csv,
}

impl PrivacyExportFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
        }
    }
}

impl FromStr for PrivacyExportFormat {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "csv" => Ok(Self::Csv),
            other => Err(DomainError::Validation {
                code: "INVALID_EXPORT_FORMAT",
                message: format!("Export format must be 'json' or 'csv' (got '{other}')"),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyExportArtifactSummary {
    pub id: Uuid,
    pub store_id: Uuid,
    pub dsar_request_id: Uuid,
    pub subject_customer_id: Option<Uuid>,
    pub format: PrivacyExportFormat,
    pub status: String,
    pub manifest_json: serde_json::Value,
    pub payload_sha256: String,
    pub byte_size: i32,
    pub download_count: i32,
    pub expires_at: DateTime<Utc>,
    pub last_downloaded_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedPrivacyExport {
    pub artifact: PrivacyExportArtifactSummary,
    /// Short-lived raw download token; only its SHA-256 hash is stored in PostgreSQL.
    pub download_token: String,
    pub dsar: DsarRequestRecord,
}

#[derive(Debug, Clone)]
pub struct DownloadedPrivacyExport {
    pub artifact: PrivacyExportArtifactSummary,
    pub content_type: &'static str,
    pub payload_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RectifyCustomerInput {
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub phone: Option<String>,
    pub locale: Option<String>,
    pub address_id: Option<Uuid>,
    pub address_line1: Option<String>,
    pub address_city: Option<String>,
    pub address_postal_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErasureExecutionResult {
    pub dsar: DsarRequestRecord,
    pub tombstone_id: Uuid,
    pub scrubbed_tables: Vec<String>,
    pub retained_financial_orders_count: usize,
    pub external_dependencies: serde_json::Value,
    pub external_dsar_actions_executed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TombstoneReapplySummary {
    pub tombstones_checked: usize,
    pub rows_rescrubbed: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertRetentionPolicyInput {
    pub platform_wide: bool,
    pub data_category: PrivacyDataCategory,
    pub record_type: String,
    pub purpose: String,
    pub ownership: TenantOwnership,
    pub policy_reference: String,
    pub start_event: String,
    pub retention_days: Option<i32>,
    pub action: RetentionAction,
    pub active: bool,
    pub effective_from: Option<DateTime<Utc>>,
    pub effective_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyLegalHoldRecord {
    pub id: Uuid,
    pub store_id: Uuid,
    pub subject_customer_id: Option<Uuid>,
    pub order_id: Option<Uuid>,
    pub scope_type: String,
    pub reason_code: String,
    pub authority_reference: String,
    pub status: String,
    pub placed_by: Option<Uuid>,
    pub placed_at: DateTime<Utc>,
    pub released_by: Option<Uuid>,
    pub released_at: Option<DateTime<Utc>>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateLegalHoldInput {
    pub scope_type: String,
    pub subject_customer_id: Option<Uuid>,
    pub order_id: Option<Uuid>,
    pub reason_code: String,
    pub authority_reference: String,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomerConsentRecord {
    pub id: Uuid,
    pub store_id: Uuid,
    pub customer_id: Uuid,
    pub consent_type: String,
    pub granted: bool,
    pub lawful_basis: LawfulBasis,
    pub communication_class: CommunicationClass,
    pub status: ConsentStatus,
    pub policy_version: String,
    pub source: String,
    pub collection_context_json: serde_json::Value,
    pub recorded_at: DateTime<Utc>,
    pub withdrawn_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordConsentInput {
    pub customer_id: CustomerId,
    pub consent_type: String,
    pub granted: bool,
    pub lawful_basis: LawfulBasis,
    pub communication_class: CommunicationClass,
    pub policy_version: String,
    pub source: String,
    pub ip_hash: Option<String>,
    pub collection_context_json: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EffectiveCommunicationPermissions {
    pub customer_id: Uuid,
    pub required_service_comm_allowed: bool,
    pub optional_marketing_allowed: bool,
    pub analytics_cookies_allowed: bool,
    pub history: Vec<CustomerConsentRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyDataRegionPolicyRecord {
    pub id: Uuid,
    pub store_id: Option<Uuid>,
    pub region_code: String,
    pub country_code: Option<String>,
    pub data_location: String,
    pub processing_location: String,
    pub residency_constraint: ResidencyConstraint,
    pub transfer_status: DataTransferStatus,
    pub subprocessor_category: Option<String>,
    pub legal_basis_ref: Option<String>,
    pub owner_authorization_ref: Option<String>,
    pub specialist_clearance_ref: Option<String>,
    pub policy_version: i32,
    pub updated_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertDataRegionPolicyInput {
    pub platform_wide: bool,
    pub region_code: String,
    pub country_code: Option<String>,
    pub data_location: String,
    pub processing_location: String,
    pub residency_constraint: ResidencyConstraint,
    pub transfer_status: DataTransferStatus,
    pub subprocessor_category: Option<String>,
    pub legal_basis_ref: Option<String>,
    pub owner_authorization_ref: Option<String>,
    pub specialist_clearance_ref: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyAuditEventRecord {
    pub id: Uuid,
    pub store_id: Option<Uuid>,
    pub dsar_request_id: Option<Uuid>,
    pub event_kind: String,
    pub actor_type: String,
    pub actor_id: Option<String>,
    pub target_type: String,
    pub target_id: Option<String>,
    pub outcome: String,
    pub reason_code: Option<String>,
    pub policy_version: Option<String>,
    pub correlation_id: Uuid,
    pub metadata_json: serde_json::Value,
    pub occurred_at: DateTime<Utc>,
}

// =============================================================================
// REPOSITORY IMPLEMENTATION
// =============================================================================

pub struct PgPrivacyGovernanceRepository;

impl PgPrivacyGovernanceRepository {
    fn map_dsar_row(row: &sqlx::postgres::PgRow) -> Result<DsarRequestRecord, DomainError> {
        let req_type_s: String = row.try_get("request_type")?;
        let status_s: String = row.try_get("status")?;
        let subject_type_s: String = row.try_get("subject_type")?;
        Ok(DsarRequestRecord {
            id: row.try_get("id")?,
            store_id: row.try_get("store_id")?,
            request_type: DsarRequestType::from_str(&req_type_s)?,
            status: DsarStatus::from_str(&status_s)?,
            subject_type: DataSubjectType::from_str(&subject_type_s)?,
            subject_customer_id: row.try_get("subject_customer_id")?,
            subject_email_sha256: row.try_get("subject_email_sha256")?,
            requester_channel: row.try_get("requester_channel")?,
            verification_method: row.try_get("verification_method")?,
            verification_status: row.try_get("verification_status")?,
            verified_at: row.try_get("verified_at")?,
            idempotency_key: row.try_get("idempotency_key")?,
            correlation_id: row.try_get("correlation_id")?,
            policy_version: row.try_get("policy_version")?,
            per_system_status_json: row.try_get("per_system_status_json")?,
            external_dependencies_json: row.try_get("external_dependencies_json")?,
            resolution_summary: row.try_get("resolution_summary")?,
            reason_code: row.try_get("reason_code")?,
            requested_by_actor_type: row.try_get("requested_by_actor_type")?,
            requested_by_actor_id: row.try_get("requested_by_actor_id")?,
            processed_by: row.try_get("processed_by")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
            completed_at: row.try_get("completed_at")?,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn insert_privacy_audit_tx(
        tx: &mut Transaction<'_, Postgres>,
        store_id: Option<Uuid>,
        dsar_request_id: Option<Uuid>,
        event_kind: &str,
        actor_type: &str,
        actor_id: Option<&str>,
        target_type: &str,
        target_id: Option<&str>,
        outcome: &str,
        reason_code: Option<&str>,
        correlation_id: Uuid,
        metadata_json: serde_json::Value,
    ) -> Result<(), DomainError> {
        sqlx::query(
            r#"
            INSERT INTO privacy_events_audit (
                id, store_id, dsar_request_id, event_kind, actor_type, actor_id,
                target_type, target_id, outcome, reason_code, policy_version,
                correlation_id, metadata_json
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_id)
        .bind(dsar_request_id)
        .bind(event_kind)
        .bind(actor_type)
        .bind(actor_id)
        .bind(target_type)
        .bind(target_id)
        .bind(outcome)
        .bind(reason_code)
        .bind(PRIVACY_POLICY_VERSION)
        .bind(correlation_id)
        .bind(metadata_json)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Creates an auditable DSAR request with store+idempotency_key deduplication,
    /// hashed verification challenge, durable outbox event, and zero raw PII in audit logs.
    pub async fn create_dsar_request(
        pool: &PgPool,
        scope: StoreScopeGuard,
        input: CreateDsarRequestInput,
    ) -> Result<CreateDsarRequestResult, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let trimmed_email = input.subject_email.trim();
        if trimmed_email.is_empty() || !trimmed_email.contains('@') {
            return Err(DomainError::Validation {
                code: "INVALID_SUBJECT_EMAIL",
                message: "A valid subject_email is required for DSAR intake".to_string(),
            });
        }
        if input.idempotency_key.trim().is_empty() {
            return Err(DomainError::Validation {
                code: "MISSING_IDEMPOTENCY_KEY",
                message: "idempotency_key is required for DSAR intake".to_string(),
            });
        }

        let mut tx = pool.begin().await?;

        // Check existing idempotency key in store scope
        if let Some(existing_row) = sqlx::query(
            "SELECT * FROM privacy_dsar_requests WHERE store_id = $1 AND idempotency_key = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(input.idempotency_key.trim())
        .fetch_optional(&mut *tx)
        .await?
        {
            let existing = Self::map_dsar_row(&existing_row)?;
            tx.commit().await?;
            return Ok(CreateDsarRequestResult {
                dsar: existing,
                replayed: true,
                verification_challenge_token: None,
            });
        }

        let email_sha = normalize_and_hash_email(trimmed_email);

        // Resolve subject customer internally within store scope (never leaked in unauthenticated responses)
        let resolved_customer_id: Option<Uuid> = if let Some(cid) = input.subject_customer_id {
            let exists: Option<(Uuid,)> =
                sqlx::query_as("SELECT id FROM customers WHERE store_id = $1 AND id = $2")
                    .bind(store_uuid)
                    .bind(cid.as_uuid())
                    .fetch_optional(&mut *tx)
                    .await?;
            exists.map(|r| r.0)
        } else {
            let found: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM customers WHERE store_id = $1 AND lower(trim(email)) = lower(trim($2)) LIMIT 1",
            )
            .bind(store_uuid)
            .bind(trimmed_email)
            .fetch_optional(&mut *tx)
            .await?;
            found.map(|r| r.0)
        };

        let dsar_id = Uuid::new_v4();
        let (status, ver_method, ver_status, ver_token_plain, ver_token_hash, verified_at) =
            if input.pre_verified_by_authenticated_session {
                (
                    DsarStatus::Verified,
                    "authenticated_session",
                    "verified",
                    None,
                    None,
                    Some(Utc::now()),
                )
            } else {
                let raw_token = format!(
                    "fqdsar_{}_{}",
                    Uuid::new_v4().simple(),
                    Uuid::new_v4().simple()
                );
                let token_hash = sha256_token_hex(&raw_token);
                (
                    DsarStatus::IdentityVerificationRequired,
                    "email_challenge_token",
                    "pending",
                    Some(raw_token),
                    Some(token_hash),
                    None,
                )
            };

        let initial_per_system = serde_json::json!({
            "ferqora_postgres_core": {
                "status": "pending",
                "updated_at": Utc::now().to_rfc3339()
            }
        });

        let row = sqlx::query(
            r#"
            INSERT INTO privacy_dsar_requests (
                id, store_id, request_type, status, subject_type, subject_customer_id,
                subject_email_sha256, requester_channel, verification_method, verification_status,
                verification_token_sha256, verified_at, idempotency_key, correlation_id,
                policy_version, per_system_status_json, external_dependencies_json,
                requested_by_actor_type, requested_by_actor_id
            ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, $10,
                $11, $12, $13, $14,
                $15, $16, '[]'::jsonb,
                $17, $18
            )
            RETURNING *
            "#,
        )
        .bind(dsar_id)
        .bind(store_uuid)
        .bind(input.request_type.as_str())
        .bind(status.as_str())
        .bind(input.subject_type.as_str())
        .bind(resolved_customer_id)
        .bind(&email_sha)
        .bind(input.requester_channel.trim())
        .bind(ver_method)
        .bind(ver_status)
        .bind(ver_token_hash.as_deref())
        .bind(verified_at)
        .bind(input.idempotency_key.trim())
        .bind(input.correlation_id)
        .bind(PRIVACY_POLICY_VERSION)
        .bind(&initial_per_system)
        .bind(input.requested_by_actor_type.trim())
        .bind(input.requested_by_actor_id.as_deref())
        .fetch_one(&mut *tx)
        .await?;

        let dsar = Self::map_dsar_row(&row)?;

        // Enqueue durable outbox event (zero raw PII in payload!)
        let outbox_payload = serde_json::json!({
            "dsar_request_id": dsar.id,
            "request_type": dsar.request_type.as_str(),
            "status": dsar.status.as_str(),
            "subject_email_sha256": dsar.subject_email_sha256,
            "policy_version": PRIVACY_POLICY_VERSION,
        });
        sqlx::query(
            r#"
            INSERT INTO outbox_events (
                id, store_id, event_type, aggregate_type, aggregate_id,
                schema_version, correlation_id, payload
            ) VALUES ($1, $2, 'privacy.dsar.requested.v1', 'privacy_dsar', $3, 1, $4, $5)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_uuid)
        .bind(dsar.id)
        .bind(input.correlation_id)
        .bind(&outbox_payload)
        .execute(&mut *tx)
        .await?;

        // Enqueue durable job in privacy queue
        sqlx::query(
            r#"
            INSERT INTO jobs (id, store_id, queue_name, job_type, payload, status)
            VALUES ($1, $2, 'privacy', 'privacy.dsar.intake.v1', $3, 'queued')
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_uuid)
        .bind(&outbox_payload)
        .execute(&mut *tx)
        .await?;

        Self::insert_privacy_audit_tx(
            &mut tx,
            Some(store_uuid),
            Some(dsar.id),
            "dsar_created",
            &input.requested_by_actor_type,
            input.requested_by_actor_id.as_deref(),
            "privacy_dsar",
            Some(&dsar.id.to_string()),
            dsar.status.as_str(),
            None,
            input.correlation_id,
            serde_json::json!({
                "request_type": dsar.request_type.as_str(),
                "requester_channel": dsar.requester_channel,
                "verification_method": dsar.verification_method
            }),
        )
        .await?;

        tx.commit().await?;

        Ok(CreateDsarRequestResult {
            dsar,
            replayed: false,
            verification_challenge_token: ver_token_plain,
        })
    }

    pub async fn list_dsar_requests(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: i64,
    ) -> Result<Vec<DsarRequestRecord>, DomainError> {
        let bounded = limit.clamp(1, 200);
        let rows = sqlx::query(
            r#"
            SELECT * FROM privacy_dsar_requests
             WHERE store_id = $1
             ORDER BY created_at DESC
             LIMIT $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(bounded)
        .fetch_all(pool)
        .await?;
        rows.iter().map(Self::map_dsar_row).collect()
    }

    pub async fn get_dsar_request(
        pool: &PgPool,
        scope: StoreScopeGuard,
        dsar_id: Uuid,
    ) -> Result<DsarRequestRecord, DomainError> {
        let row =
            sqlx::query("SELECT * FROM privacy_dsar_requests WHERE store_id = $1 AND id = $2")
                .bind(scope.store_id().as_uuid())
                .bind(dsar_id)
                .fetch_optional(pool)
                .await?
                .ok_or_else(|| DomainError::NotFound {
                    code: "DSAR_NOT_FOUND",
                    message: format!("DSAR request {dsar_id} not found in store scope"),
                })?;
        Self::map_dsar_row(&row)
    }

    /// Verifies DSAR requester identity via challenge token OR authorized staff verification
    /// (without storing sensitive identity documents).
    pub async fn verify_dsar_identity(
        pool: &PgPool,
        scope: StoreScopeGuard,
        dsar_id: Uuid,
        challenge_token: Option<&str>,
        verified_by_staff: Option<UserId>,
        correlation_id: Uuid,
    ) -> Result<DsarRequestRecord, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;

        let row = sqlx::query(
            "SELECT * FROM privacy_dsar_requests WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(dsar_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| DomainError::NotFound {
            code: "DSAR_NOT_FOUND",
            message: format!("DSAR request {dsar_id} not found in store scope"),
        })?;

        let current = Self::map_dsar_row(&row)?;
        let stored_hash: Option<String> = row.try_get("verification_token_sha256")?;

        if current.verification_status == "verified" && current.status == DsarStatus::Verified {
            tx.commit().await?;
            return Ok(current);
        }

        let next_status = current.status.transition_to(DsarStatus::Verified)?;

        let verification_method = if let Some(raw_token) = challenge_token {
            let expected = stored_hash
                .as_deref()
                .ok_or_else(|| DomainError::Unauthorized {
                    code: "DSAR_VERIFICATION_FAILED",
                    message: "Challenge token verification is not available for this DSAR"
                        .to_string(),
                })?;
            let provided_hash = sha256_token_hex(raw_token.trim());
            if provided_hash != expected {
                return Err(DomainError::Unauthorized {
                    code: "DSAR_VERIFICATION_FAILED",
                    message: "Invalid DSAR identity verification challenge token".to_string(),
                });
            }
            "email_challenge_token"
        } else if verified_by_staff.is_some() {
            "staff_verified"
        } else {
            return Err(DomainError::Unauthorized {
                code: "DSAR_VERIFICATION_REQUIRED",
                message:
                    "Either a valid challenge token or authorized staff verification is required"
                        .to_string(),
            });
        };

        let updated_row = sqlx::query(
            r#"
            UPDATE privacy_dsar_requests
               SET status = $1,
                   verification_method = $2,
                   verification_status = 'verified',
                   verification_token_sha256 = NULL,
                   verified_at = now(),
                   processed_by = COALESCE($3, processed_by),
                   updated_at = now()
             WHERE store_id = $4 AND id = $5
            RETURNING *
            "#,
        )
        .bind(next_status.as_str())
        .bind(verification_method)
        .bind(verified_by_staff.map(UserId::as_uuid))
        .bind(store_uuid)
        .bind(dsar_id)
        .fetch_one(&mut *tx)
        .await?;

        let updated = Self::map_dsar_row(&updated_row)?;
        Self::insert_privacy_audit_tx(
            &mut tx,
            Some(store_uuid),
            Some(dsar_id),
            "dsar_verified",
            if verified_by_staff.is_some() {
                "staff"
            } else {
                "subject"
            },
            verified_by_staff.map(|u| u.to_string()).as_deref(),
            "privacy_dsar",
            Some(&dsar_id.to_string()),
            "verified",
            None,
            correlation_id,
            serde_json::json!({ "verification_method": verification_method }),
        )
        .await?;

        tx.commit().await?;
        Ok(updated)
    }

    /// Generates an entitled-only, encrypted-at-rest JSON or CSV export package with a SHA-256
    /// manifest and short-lived download token. Strictly excludes password hashes, session tokens,
    /// MFA secrets, payment/tax provider credentials, and other users' or tenants' records.
    #[allow(clippy::too_many_arguments)]
    pub async fn generate_privacy_export(
        pool: &PgPool,
        scope: StoreScopeGuard,
        dsar_id: Uuid,
        format: PrivacyExportFormat,
        ttl_seconds: i64,
        master_key: &[u8],
        actor_id: Option<UserId>,
        correlation_id: Uuid,
    ) -> Result<GeneratedPrivacyExport, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;

        let dsar_row = sqlx::query(
            "SELECT * FROM privacy_dsar_requests WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(dsar_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| DomainError::NotFound {
            code: "DSAR_NOT_FOUND",
            message: format!("DSAR request {dsar_id} not found in store scope"),
        })?;
        let dsar = Self::map_dsar_row(&dsar_row)?;

        if dsar.verification_status != "verified" {
            return Err(DomainError::Forbidden {
                code: "DSAR_IDENTITY_NOT_VERIFIED",
                message: "DSAR identity must be verified before generating a data export"
                    .to_string(),
            });
        }

        // Gather entitled customer profile (EXCLUDING password_hash!)
        let customer_opt = if let Some(cid) = dsar.subject_customer_id {
            sqlx::query(
                r#"
                SELECT id, email, first_name, last_name, phone, locale, status, anonymized_at, created_at
                  FROM customers
                 WHERE store_id = $1 AND id = $2
                "#,
            )
            .bind(store_uuid)
            .bind(cid)
            .fetch_optional(&mut *tx)
            .await?
        } else {
            None
        };

        let profile_json = if let Some(ref c) = customer_opt {
            serde_json::json!({
                "id": c.try_get::<Uuid, _>("id")?,
                "email": c.try_get::<String, _>("email")?,
                "first_name": c.try_get::<Option<String>, _>("first_name")?,
                "last_name": c.try_get::<Option<String>, _>("last_name")?,
                "phone": c.try_get::<Option<String>, _>("phone")?,
                "locale": c.try_get::<String, _>("locale")?,
                "status": c.try_get::<String, _>("status")?,
                "anonymized_at": c.try_get::<Option<DateTime<Utc>>, _>("anonymized_at")?,
                "created_at": c.try_get::<DateTime<Utc>, _>("created_at")?,
            })
        } else {
            serde_json::Value::Null
        };

        // Gather addresses
        let mut addresses_json = Vec::new();
        let mut consents_json = Vec::new();
        if let Some(cid) = dsar.subject_customer_id {
            let addr_rows = sqlx::query(
                r#"
                SELECT id, label, recipient_name, company, line1, line2, dependent_locality,
                       city, region_code, subdivision_code, postal_code, trim(country_code) AS country_code,
                       phone, delivery_instructions, is_default_shipping, is_default_billing, created_at
                  FROM customer_addresses
                 WHERE store_id = $1 AND customer_id = $2
                 ORDER BY created_at ASC
                "#,
            )
            .bind(store_uuid)
            .bind(cid)
            .fetch_all(&mut *tx)
            .await?;
            for a in addr_rows {
                addresses_json.push(serde_json::json!({
                    "id": a.try_get::<Uuid, _>("id")?,
                    "label": a.try_get::<Option<String>, _>("label")?,
                    "recipient_name": a.try_get::<String, _>("recipient_name")?,
                    "company": a.try_get::<Option<String>, _>("company")?,
                    "line1": a.try_get::<String, _>("line1")?,
                    "line2": a.try_get::<Option<String>, _>("line2")?,
                    "dependent_locality": a.try_get::<Option<String>, _>("dependent_locality")?,
                    "city": a.try_get::<String, _>("city")?,
                    "region_code": a.try_get::<Option<String>, _>("region_code")?,
                    "subdivision_code": a.try_get::<Option<String>, _>("subdivision_code")?,
                    "postal_code": a.try_get::<Option<String>, _>("postal_code")?,
                    "country_code": a.try_get::<String, _>("country_code")?,
                    "phone": a.try_get::<Option<String>, _>("phone")?,
                    "delivery_instructions": a.try_get::<Option<String>, _>("delivery_instructions")?,
                    "is_default_shipping": a.try_get::<bool, _>("is_default_shipping")?,
                    "is_default_billing": a.try_get::<bool, _>("is_default_billing")?,
                    "created_at": a.try_get::<DateTime<Utc>, _>("created_at")?,
                }));
            }

            let consent_rows = sqlx::query(
                r#"
                SELECT id, consent_type, granted, lawful_basis, communication_class, status,
                       policy_version, source, recorded_at, withdrawn_at
                  FROM customer_consents
                 WHERE store_id = $1 AND customer_id = $2
                 ORDER BY recorded_at ASC
                "#,
            )
            .bind(store_uuid)
            .bind(cid)
            .fetch_all(&mut *tx)
            .await?;
            for c in consent_rows {
                consents_json.push(serde_json::json!({
                    "id": c.try_get::<Uuid, _>("id")?,
                    "consent_type": c.try_get::<String, _>("consent_type")?,
                    "granted": c.try_get::<bool, _>("granted")?,
                    "lawful_basis": c.try_get::<String, _>("lawful_basis")?,
                    "communication_class": c.try_get::<String, _>("communication_class")?,
                    "status": c.try_get::<String, _>("status")?,
                    "policy_version": c.try_get::<String, _>("policy_version")?,
                    "source": c.try_get::<String, _>("source")?,
                    "recorded_at": c.try_get::<DateTime<Utc>, _>("recorded_at")?,
                    "withdrawn_at": c.try_get::<Option<DateTime<Utc>>, _>("withdrawn_at")?,
                }));
            }
        }

        // Gather entitled orders & historical snapshots (matching subject_customer_id OR subject_email_sha256)
        let order_rows = sqlx::query(
            r#"
            SELECT id, order_number, customer_email, trim(currency) AS currency,
                   trim(presentment_currency) AS presentment_currency,
                   trim(settlement_currency) AS settlement_currency,
                   subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor,
                   order_status, payment_status, fulfillment_status, placed_at, tax_snapshot_json
              FROM orders
             WHERE store_id = $1
               AND (
                    ($2::uuid IS NOT NULL AND customer_id = $2)
                    OR encode(digest(lower(trim(customer_email)), 'sha256'), 'hex') = $3
               )
             ORDER BY placed_at ASC
            "#,
        )
        .bind(store_uuid)
        .bind(dsar.subject_customer_id)
        .bind(&dsar.subject_email_sha256)
        .fetch_all(&mut *tx)
        .await?;

        let mut orders_json = Vec::new();
        let mut order_ids = Vec::new();
        for o in order_rows {
            let oid: Uuid = o.try_get("id")?;
            order_ids.push(oid);
            orders_json.push(serde_json::json!({
                "id": oid,
                "order_number": o.try_get::<String, _>("order_number")?,
                "customer_email": o.try_get::<String, _>("customer_email")?,
                "currency": o.try_get::<String, _>("currency")?,
                "presentment_currency": o.try_get::<Option<String>, _>("presentment_currency")?,
                "settlement_currency": o.try_get::<Option<String>, _>("settlement_currency")?,
                "subtotal_minor": o.try_get::<i64, _>("subtotal_minor")?,
                "discount_minor": o.try_get::<i64, _>("discount_minor")?,
                "shipping_minor": o.try_get::<i64, _>("shipping_minor")?,
                "tax_minor": o.try_get::<i64, _>("tax_minor")?,
                "total_minor": o.try_get::<i64, _>("total_minor")?,
                "order_status": o.try_get::<String, _>("order_status")?,
                "payment_status": o.try_get::<String, _>("payment_status")?,
                "fulfillment_status": o.try_get::<String, _>("fulfillment_status")?,
                "placed_at": o.try_get::<DateTime<Utc>, _>("placed_at")?,
                "tax_snapshot_json": o.try_get::<Option<serde_json::Value>, _>("tax_snapshot_json")?,
            }));
        }

        let mut payments_json = Vec::new();
        let mut external_providers = Vec::new();
        if !order_ids.is_empty() {
            let pay_rows = sqlx::query(
                r#"
                SELECT id, order_id, provider, trim(currency) AS currency,
                       amount_minor, status, created_at
                  FROM payment_intents
                 WHERE store_id = $1 AND order_id = ANY($2)
                 ORDER BY created_at ASC
                "#,
            )
            .bind(store_uuid)
            .bind(&order_ids)
            .fetch_all(&mut *tx)
            .await?;
            for p in pay_rows {
                let provider: String = p.try_get("provider")?;
                if provider != "manual"
                    && provider != "manual_offline"
                    && !external_providers.contains(&provider)
                {
                    external_providers.push(provider.clone());
                }
                payments_json.push(serde_json::json!({
                    "id": p.try_get::<Uuid, _>("id")?,
                    "order_id": p.try_get::<Uuid, _>("order_id")?,
                    "provider": provider,
                    "currency": p.try_get::<String, _>("currency")?,
                    "amount_minor": p.try_get::<i64, _>("amount_minor")?,
                    "status": p.try_get::<String, _>("status")?,
                    "created_at": p.try_get::<DateTime<Utc>, _>("created_at")?,
                }));
            }
        }

        let generated_at = Utc::now();
        let export_doc = serde_json::json!({
            "export_schema_version": "ferqora-dsar-export-v1",
            "policy_version": PRIVACY_POLICY_VERSION,
            "generated_at": generated_at.to_rfc3339(),
            "store_id": store_uuid,
            "dsar_request_id": dsar.id,
            "excluded_secret_and_internal_categories": [
                "customers.password_hash",
                "carts.access_token_sha256",
                "orders.guest_lookup_token_sha256",
                "users.password_hash",
                "sessions",
                "mfa_factors",
                "mfa_recovery_codes",
                "store_stripe_configs",
                "tax_provider_configs",
                "payment_provider_configs",
                "other_users_and_tenants"
            ],
            "customer_profile": profile_json,
            "addresses": addresses_json,
            "consents": consents_json,
            "orders": orders_json,
            "payments_summary": payments_json,
        });

        let payload_bytes: Vec<u8> = match format {
            PrivacyExportFormat::Json => {
                serde_json::to_vec_pretty(&export_doc).map_err(|e| DomainError::Validation {
                    code: "EXPORT_SERIALIZATION_FAILED",
                    message: e.to_string(),
                })?
            }
            PrivacyExportFormat::Csv => {
                let mut lines = vec![
                    "record_type,record_id,primary_field,secondary_field,status,timestamp"
                        .to_string(),
                ];
                if let Some(obj) = profile_json.as_object() {
                    lines.push(format!(
                        "customer_profile,{},{},{},{},{}",
                        csv_escape(obj["id"].as_str().unwrap_or("")),
                        csv_escape(obj["email"].as_str().unwrap_or("")),
                        csv_escape(&format!(
                            "{} {}",
                            obj["first_name"].as_str().unwrap_or(""),
                            obj["last_name"].as_str().unwrap_or("")
                        )),
                        csv_escape(obj["status"].as_str().unwrap_or("")),
                        csv_escape(obj["created_at"].as_str().unwrap_or("")),
                    ));
                }
                for a in &addresses_json {
                    lines.push(format!(
                        "customer_address,{},{},{},{},{}",
                        csv_escape(a["id"].as_str().unwrap_or("")),
                        csv_escape(a["recipient_name"].as_str().unwrap_or("")),
                        csv_escape(&format!(
                            "{}, {} {}",
                            a["line1"].as_str().unwrap_or(""),
                            a["city"].as_str().unwrap_or(""),
                            a["country_code"].as_str().unwrap_or("")
                        )),
                        "active",
                        csv_escape(a["created_at"].as_str().unwrap_or("")),
                    ));
                }
                for o in &orders_json {
                    lines.push(format!(
                        "order,{},{},{} {},{},{}",
                        csv_escape(o["id"].as_str().unwrap_or("")),
                        csv_escape(o["order_number"].as_str().unwrap_or("")),
                        o["total_minor"].as_i64().unwrap_or(0),
                        csv_escape(o["currency"].as_str().unwrap_or("")),
                        csv_escape(o["order_status"].as_str().unwrap_or("")),
                        csv_escape(o["placed_at"].as_str().unwrap_or("")),
                    ));
                }
                for c in &consents_json {
                    lines.push(format!(
                        "consent,{},{},{},{},{}",
                        csv_escape(c["id"].as_str().unwrap_or("")),
                        csv_escape(c["consent_type"].as_str().unwrap_or("")),
                        csv_escape(c["communication_class"].as_str().unwrap_or("")),
                        csv_escape(c["status"].as_str().unwrap_or("")),
                        csv_escape(c["recorded_at"].as_str().unwrap_or("")),
                    ));
                }
                lines.join("\n").into_bytes()
            }
        };

        let payload_sha256 = sha256_bytes_hex(&payload_bytes);
        let export_id = Uuid::new_v4();
        let ciphertext = encrypt_secret_aead_fqmf2(
            master_key,
            SecretAeadContext {
                purpose: AEAD_PURPOSE_PRIVACY_EXPORT,
                key_version: EXPORT_KEY_VERSION,
                owner_id: store_uuid,
                subject_id: export_id,
            },
            &payload_bytes,
        )?;

        let raw_download_token = format!(
            "fqexp_{}_{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        );
        let download_token_sha = sha256_token_hex(&raw_download_token);
        let expires_at = generated_at + Duration::seconds(ttl_seconds.clamp(1, 7 * 86_400));

        let manifest_json = serde_json::json!({
            "export_id": export_id,
            "format": format.as_str(),
            "generated_at": generated_at.to_rfc3339(),
            "expires_at": expires_at.to_rfc3339(),
            "payload_sha256": payload_sha256,
            "record_counts": {
                "customer_profile": usize::from(!profile_json.is_null()),
                "addresses": addresses_json.len(),
                "consents": consents_json.len(),
                "orders": orders_json.len(),
                "payments_summary": payments_json.len(),
            },
            "external_dsar_actions_executed": 0,
            "excluded_secret_categories": [
                "password_hashes", "session_tokens", "mfa_secrets", "provider_credentials"
            ]
        });

        let byte_size = i32::try_from(payload_bytes.len()).unwrap_or(i32::MAX);
        let art_row = sqlx::query(
            r#"
            INSERT INTO privacy_export_artifacts (
                id, store_id, dsar_request_id, subject_customer_id, format, status,
                manifest_json, payload_sha256, payload_ciphertext, encryption_format,
                encryption_key_version, byte_size, download_token_sha256, expires_at
            ) VALUES (
                $1, $2, $3, $4, $5, 'ready',
                $6, $7, $8, 'fqmf2_aead',
                $9, $10, $11, $12
            )
            RETURNING id, store_id, dsar_request_id, subject_customer_id, format, status,
                      manifest_json, payload_sha256, byte_size, download_count, expires_at,
                      last_downloaded_at, created_at
            "#,
        )
        .bind(export_id)
        .bind(store_uuid)
        .bind(dsar.id)
        .bind(dsar.subject_customer_id)
        .bind(format.as_str())
        .bind(&manifest_json)
        .bind(&payload_sha256)
        .bind(&ciphertext)
        .bind(i16::try_from(EXPORT_KEY_VERSION).unwrap_or(1))
        .bind(byte_size)
        .bind(&download_token_sha)
        .bind(expires_at)
        .fetch_one(&mut *tx)
        .await?;

        let external_deps: Vec<serde_json::Value> = external_providers
            .iter()
            .map(|p| {
                serde_json::json!({
                    "provider": p,
                    "status": "external_manual_followup_required",
                    "external_actions_executed": 0,
                    "note": "FERQORA does not automatically dispatch DSAR export requests to external payment/tax providers"
                })
            })
            .collect();

        let final_dsar_status = if external_deps.is_empty() {
            DsarStatus::Completed
        } else {
            DsarStatus::PartiallyCompleted
        };
        let per_system = serde_json::json!({
            "ferqora_postgres_core": {
                "status": "completed",
                "export_artifact_id": export_id,
                "payload_sha256": payload_sha256,
                "completed_at": Utc::now().to_rfc3339()
            },
            "external_providers": {
                "status": if external_deps.is_empty() { "not_applicable" } else { "manual_followup_required" },
                "external_dsar_actions_executed": 0
            }
        });

        let updated_dsar_row = sqlx::query(
            r#"
            UPDATE privacy_dsar_requests
               SET status = $1,
                   per_system_status_json = $2,
                   external_dependencies_json = $3,
                   resolution_summary = $4,
                   processed_by = COALESCE($5, processed_by),
                   completed_at = CASE WHEN $1 = 'completed' THEN now() ELSE completed_at END,
                   updated_at = now()
             WHERE store_id = $6 AND id = $7
            RETURNING *
            "#,
        )
        .bind(final_dsar_status.as_str())
        .bind(&per_system)
        .bind(serde_json::Value::Array(external_deps))
        .bind(format!(
            "Export artifact {export_id} generated ({} bytes, sha256={payload_sha256})",
            byte_size
        ))
        .bind(actor_id.map(UserId::as_uuid))
        .bind(store_uuid)
        .bind(dsar.id)
        .fetch_one(&mut *tx)
        .await?;

        let updated_dsar = Self::map_dsar_row(&updated_dsar_row)?;

        Self::insert_privacy_audit_tx(
            &mut tx,
            Some(store_uuid),
            Some(dsar.id),
            "dsar_export_generated",
            if actor_id.is_some() {
                "staff"
            } else {
                "system"
            },
            actor_id.map(|u| u.to_string()).as_deref(),
            "privacy_export_artifact",
            Some(&export_id.to_string()),
            final_dsar_status.as_str(),
            None,
            correlation_id,
            serde_json::json!({
                "format": format.as_str(),
                "payload_sha256": payload_sha256,
                "byte_size": byte_size,
                "external_dsar_actions_executed": 0
            }),
        )
        .await?;

        tx.commit().await?;

        let artifact = PrivacyExportArtifactSummary {
            id: art_row.try_get("id")?,
            store_id: art_row.try_get("store_id")?,
            dsar_request_id: art_row.try_get("dsar_request_id")?,
            subject_customer_id: art_row.try_get("subject_customer_id")?,
            format: PrivacyExportFormat::from_str(&art_row.try_get::<String, _>("format")?)?,
            status: art_row.try_get("status")?,
            manifest_json: art_row.try_get("manifest_json")?,
            payload_sha256: art_row.try_get("payload_sha256")?,
            byte_size: art_row.try_get("byte_size")?,
            download_count: art_row.try_get("download_count")?,
            expires_at: art_row.try_get("expires_at")?,
            last_downloaded_at: art_row.try_get("last_downloaded_at")?,
            created_at: art_row.try_get("created_at")?,
        };

        Ok(GeneratedPrivacyExport {
            artifact,
            download_token: raw_download_token,
            dsar: updated_dsar,
        })
    }

    /// Downloads an encrypted DSAR export artifact after verifying store scope, download token
    /// hash, active status, and non-expiry, logging an audit event.
    #[allow(clippy::too_many_arguments)]
    pub async fn download_privacy_export(
        pool: &PgPool,
        scope: StoreScopeGuard,
        export_id: Uuid,
        download_token: &str,
        master_key: &[u8],
        actor_type: &str,
        actor_id: Option<&str>,
        correlation_id: Uuid,
    ) -> Result<DownloadedPrivacyExport, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;

        let row = sqlx::query(
            r#"
            SELECT id, store_id, dsar_request_id, subject_customer_id, format, status,
                   manifest_json, payload_sha256, payload_ciphertext, encryption_key_version,
                   byte_size, download_token_sha256, download_count, expires_at,
                   last_downloaded_at, created_at
              FROM privacy_export_artifacts
             WHERE store_id = $1 AND id = $2
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(export_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| DomainError::NotFound {
            code: "EXPORT_NOT_FOUND",
            message: format!("Export artifact {export_id} not found in store scope"),
        })?;

        let stored_hash: String = row.try_get("download_token_sha256")?;
        let provided_hash = sha256_token_hex(download_token.trim());
        if provided_hash != stored_hash {
            return Err(DomainError::Unauthorized {
                code: "INVALID_EXPORT_DOWNLOAD_TOKEN",
                message: "Export download token is invalid".to_string(),
            });
        }

        let status: String = row.try_get("status")?;
        let expires_at: DateTime<Utc> = row.try_get("expires_at")?;
        if status == "revoked" {
            return Err(DomainError::Forbidden {
                code: "EXPORT_REVOKED",
                message: "Export artifact has been revoked".to_string(),
            });
        }
        if status != "ready" || Utc::now() >= expires_at {
            sqlx::query(
                "UPDATE privacy_export_artifacts SET status = 'expired' WHERE store_id = $1 AND id = $2",
            )
            .bind(store_uuid)
            .bind(export_id)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            return Err(DomainError::Conflict {
                code: "EXPORT_EXPIRED",
                message: "Export artifact download window has expired".to_string(),
            });
        }

        let ciphertext: Vec<u8> = row.try_get("payload_ciphertext")?;
        let key_ver_i16: i16 = row.try_get("encryption_key_version")?;
        let key_ver = u16::try_from(key_ver_i16).unwrap_or(EXPORT_KEY_VERSION);
        let payload_bytes = decrypt_secret_aead_fqmf2(
            master_key,
            SecretAeadContext {
                purpose: AEAD_PURPOSE_PRIVACY_EXPORT,
                key_version: key_ver,
                owner_id: store_uuid,
                subject_id: export_id,
            },
            &ciphertext,
        )?;

        let updated_row = sqlx::query(
            r#"
            UPDATE privacy_export_artifacts
               SET download_count = download_count + 1,
                   last_downloaded_at = now()
             WHERE store_id = $1 AND id = $2
            RETURNING id, store_id, dsar_request_id, subject_customer_id, format, status,
                      manifest_json, payload_sha256, byte_size, download_count, expires_at,
                      last_downloaded_at, created_at
            "#,
        )
        .bind(store_uuid)
        .bind(export_id)
        .fetch_one(&mut *tx)
        .await?;

        let dsar_request_id: Uuid = updated_row.try_get("dsar_request_id")?;
        Self::insert_privacy_audit_tx(
            &mut tx,
            Some(store_uuid),
            Some(dsar_request_id),
            "dsar_export_downloaded",
            actor_type,
            actor_id,
            "privacy_export_artifact",
            Some(&export_id.to_string()),
            "downloaded",
            None,
            correlation_id,
            serde_json::json!({
                "download_count": updated_row.try_get::<i32, _>("download_count")?
            }),
        )
        .await?;

        tx.commit().await?;

        let format = PrivacyExportFormat::from_str(&updated_row.try_get::<String, _>("format")?)?;
        let content_type = match format {
            PrivacyExportFormat::Json => "application/json; charset=utf-8",
            PrivacyExportFormat::Csv => "text/csv; charset=utf-8",
        };
        let artifact = PrivacyExportArtifactSummary {
            id: updated_row.try_get("id")?,
            store_id: updated_row.try_get("store_id")?,
            dsar_request_id,
            subject_customer_id: updated_row.try_get("subject_customer_id")?,
            format,
            status: updated_row.try_get("status")?,
            manifest_json: updated_row.try_get("manifest_json")?,
            payload_sha256: updated_row.try_get("payload_sha256")?,
            byte_size: updated_row.try_get("byte_size")?,
            download_count: updated_row.try_get("download_count")?,
            expires_at: updated_row.try_get("expires_at")?,
            last_downloaded_at: updated_row.try_get("last_downloaded_at")?,
            created_at: updated_row.try_get("created_at")?,
        };

        Ok(DownloadedPrivacyExport {
            artifact,
            content_type,
            payload_bytes,
        })
    }

    /// Executes a DSAR rectification on mutable customer profile/address records while preserving
    /// historical order and tax snapshots immutable.
    pub async fn execute_dsar_rectification(
        pool: &PgPool,
        scope: StoreScopeGuard,
        dsar_id: Uuid,
        input: RectifyCustomerInput,
        actor_id: UserId,
        correlation_id: Uuid,
    ) -> Result<DsarRequestRecord, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;

        let dsar_row = sqlx::query(
            "SELECT * FROM privacy_dsar_requests WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(dsar_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| DomainError::NotFound {
            code: "DSAR_NOT_FOUND",
            message: format!("DSAR request {dsar_id} not found in store scope"),
        })?;
        let dsar = Self::map_dsar_row(&dsar_row)?;

        if dsar.verification_status != "verified" {
            return Err(DomainError::Forbidden {
                code: "DSAR_IDENTITY_NOT_VERIFIED",
                message: "DSAR identity must be verified before rectification".to_string(),
            });
        }

        let cust_id = dsar
            .subject_customer_id
            .ok_or_else(|| DomainError::NotFound {
                code: "CUSTOMER_NOT_FOUND",
                message: "No mutable customer record associated with this DSAR".to_string(),
            })?;

        sqlx::query(
            r#"
            UPDATE customers
               SET first_name = COALESCE($1, first_name),
                   last_name = COALESCE($2, last_name),
                   phone = COALESCE($3, phone),
                   locale = COALESCE($4, locale),
                   updated_at = now()
             WHERE store_id = $5 AND id = $6 AND status <> 'anonymized'
            "#,
        )
        .bind(input.first_name.as_deref())
        .bind(input.last_name.as_deref())
        .bind(input.phone.as_deref())
        .bind(input.locale.as_deref())
        .bind(store_uuid)
        .bind(cust_id)
        .execute(&mut *tx)
        .await?;

        if let Some(addr_id) = input.address_id {
            sqlx::query(
                r#"
                UPDATE customer_addresses
                   SET line1 = COALESCE($1, line1),
                       city = COALESCE($2, city),
                       postal_code = COALESCE($3, postal_code)
                 WHERE store_id = $4 AND customer_id = $5 AND id = $6
                "#,
            )
            .bind(input.address_line1.as_deref())
            .bind(input.address_city.as_deref())
            .bind(input.address_postal_code.as_deref())
            .bind(store_uuid)
            .bind(cust_id)
            .bind(addr_id)
            .execute(&mut *tx)
            .await?;
        }

        let per_system = serde_json::json!({
            "ferqora_postgres_core": {
                "status": "completed",
                "historical_order_snapshots_preserved": true,
                "completed_at": Utc::now().to_rfc3339()
            }
        });

        let updated_row = sqlx::query(
            r#"
            UPDATE privacy_dsar_requests
               SET status = 'completed',
                   per_system_status_json = $1,
                   resolution_summary = 'Mutable customer profile/address rectified; historical order snapshots preserved immutable',
                   processed_by = $2,
                   completed_at = now(),
                   updated_at = now()
             WHERE store_id = $3 AND id = $4
            RETURNING *
            "#,
        )
        .bind(&per_system)
        .bind(actor_id.as_uuid())
        .bind(store_uuid)
        .bind(dsar_id)
        .fetch_one(&mut *tx)
        .await?;
        let updated = Self::map_dsar_row(&updated_row)?;

        Self::insert_privacy_audit_tx(
            &mut tx,
            Some(store_uuid),
            Some(dsar_id),
            "dsar_rectification_completed",
            "staff",
            Some(&actor_id.to_string()),
            "customer",
            Some(&cust_id.to_string()),
            "completed",
            None,
            correlation_id,
            serde_json::json!({
                "updated_fields_mask": {
                    "first_name": input.first_name.is_some(),
                    "last_name": input.last_name.is_some(),
                    "phone": input.phone.is_some(),
                    "locale": input.locale.is_some(),
                    "address": input.address_id.is_some(),
                }
            }),
        )
        .await?;

        tx.commit().await?;
        Ok(updated)
    }

    /// Checks whether any active legal hold blocks erasure for a customer or email hash in `store_uuid`.
    async fn find_active_legal_hold_tx(
        tx: &mut Transaction<'_, Postgres>,
        store_uuid: Uuid,
        customer_id: Option<Uuid>,
        order_ids: &[Uuid],
    ) -> Result<Option<(Uuid, String)>, DomainError> {
        let row: Option<(Uuid, String)> = sqlx::query_as(
            r#"
            SELECT id, reason_code
              FROM privacy_legal_holds
             WHERE store_id = $1
               AND status = 'active'
               AND (
                    scope_type = 'store'
                    OR ($2::uuid IS NOT NULL AND subject_customer_id = $2)
                    OR (cardinality($3::uuid[]) > 0 AND order_id = ANY($3))
               )
             ORDER BY placed_at ASC
             LIMIT 1
            "#,
        )
        .bind(store_uuid)
        .bind(customer_id)
        .bind(order_ids)
        .fetch_optional(&mut **tx)
        .await?;
        Ok(row)
    }

    /// Scrubs all customer PII tables in `store_uuid` while preserving immutable financial/tax
    /// ledger totals and country/subdivision tax jurisdiction codes.
    async fn scrub_subject_pii_tx(
        tx: &mut Transaction<'_, Postgres>,
        store_uuid: Uuid,
        customer_id: Option<Uuid>,
        subject_email_sha256: &str,
        order_ids: &[Uuid],
    ) -> Result<(Vec<String>, u64), DomainError> {
        let short_tag = &subject_email_sha256[..16.min(subject_email_sha256.len())];
        let redacted_email = format!("redacted-{short_tag}@anonymized.invalid");
        let mut scrubbed_tables = Vec::new();
        let mut total_rows = 0u64;

        if let Some(cid) = customer_id {
            let r1 = sqlx::query(
                "DELETE FROM customer_addresses WHERE store_id = $1 AND customer_id = $2",
            )
            .bind(store_uuid)
            .bind(cid)
            .execute(&mut **tx)
            .await?
            .rows_affected();
            total_rows += r1;
            scrubbed_tables.push("customer_addresses".to_string());

            let r2 = sqlx::query(
                r#"
                UPDATE customers
                   SET email = $1,
                       password_hash = NULL,
                       first_name = 'REDACTED',
                       last_name = 'REDACTED',
                       phone = NULL,
                       status = 'anonymized',
                       anonymized_at = COALESCE(anonymized_at, now()),
                       updated_at = now()
                 WHERE store_id = $2 AND id = $3
                   AND (status <> 'anonymized' OR email <> $1 OR first_name <> 'REDACTED')
                "#,
            )
            .bind(&redacted_email)
            .bind(store_uuid)
            .bind(cid)
            .execute(&mut **tx)
            .await?
            .rows_affected();
            total_rows += r2;
            scrubbed_tables.push("customers".to_string());

            // Revoke active exports for this customer
            let r_exp = sqlx::query(
                "UPDATE privacy_export_artifacts SET status = 'revoked' WHERE store_id = $1 AND subject_customer_id = $2 AND status = 'ready'",
            )
            .bind(store_uuid)
            .bind(cid)
            .execute(&mut **tx)
            .await?
            .rows_affected();
            total_rows += r_exp;
        }

        let r3 = sqlx::query(
            r#"
            UPDATE checkout_sessions
               SET customer_email = $1,
                   shipping_address_json = '{"redacted":true}'::jsonb,
                   billing_address_json = '{"redacted":true}'::jsonb,
                   updated_at = now()
             WHERE store_id = $2
               AND (
                    ($3::uuid IS NOT NULL AND customer_id = $3)
                    OR encode(digest(lower(trim(COALESCE(customer_email, ''))), 'sha256'), 'hex') = $4
               )
               AND COALESCE(customer_email, '') <> $1
            "#,
        )
        .bind(&redacted_email)
        .bind(store_uuid)
        .bind(customer_id)
        .bind(subject_email_sha256)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        total_rows += r3;
        scrubbed_tables.push("checkout_sessions".to_string());

        let r4 = sqlx::query(
            r#"
            UPDATE orders
               SET customer_email = $1,
                   guest_lookup_token_sha256 = NULL,
                   updated_at = now()
             WHERE store_id = $2
               AND (
                    ($3::uuid IS NOT NULL AND customer_id = $3)
                    OR encode(digest(lower(trim(customer_email)), 'sha256'), 'hex') = $4
                    OR (cardinality($5::uuid[]) > 0 AND id = ANY($5))
               )
               AND customer_email <> $1
            "#,
        )
        .bind(&redacted_email)
        .bind(store_uuid)
        .bind(customer_id)
        .bind(subject_email_sha256)
        .bind(order_ids)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        total_rows += r4;
        scrubbed_tables.push("orders.customer_email".to_string());

        if !order_ids.is_empty() {
            let r5 = sqlx::query(
                r#"
                UPDATE order_addresses
                   SET recipient_name = 'REDACTED',
                       company = NULL,
                       line1 = 'REDACTED',
                       line2 = NULL,
                       dependent_locality = NULL,
                       phone = NULL,
                       phone_normalized = NULL,
                       delivery_instructions = NULL,
                       raw_address_json = '{"redacted":true}'::jsonb
                 WHERE store_id = $1 AND order_id = ANY($2)
                   AND recipient_name <> 'REDACTED'
                "#,
            )
            .bind(store_uuid)
            .bind(order_ids)
            .execute(&mut **tx)
            .await?
            .rows_affected();
            total_rows += r5;
            scrubbed_tables.push("order_addresses".to_string());

            let r6 = sqlx::query(
                r#"
                UPDATE order_shipping_lines
                   SET destination_snapshot = jsonb_build_object(
                       'redacted', true,
                       'country_code', destination_snapshot->>'country_code'
                   )
                 WHERE store_id = $1 AND order_id = ANY($2)
                   AND destination_snapshot IS NOT NULL
                   AND COALESCE((destination_snapshot->>'redacted')::boolean, false) = false
                "#,
            )
            .bind(store_uuid)
            .bind(order_ids)
            .execute(&mut **tx)
            .await?
            .rows_affected();
            total_rows += r6;
            scrubbed_tables.push("order_shipping_lines.destination_snapshot".to_string());
        }

        let r7 = sqlx::query(
            r#"
            UPDATE coupon_redemptions
               SET customer_email = $1,
                   updated_at = now()
             WHERE store_id = $2
               AND (
                    ($3::uuid IS NOT NULL AND customer_id = $3)
                    OR encode(digest(lower(trim(COALESCE(customer_email, ''))), 'sha256'), 'hex') = $4
               )
               AND COALESCE(customer_email, '') <> $1
            "#,
        )
        .bind(&redacted_email)
        .bind(store_uuid)
        .bind(customer_id)
        .bind(subject_email_sha256)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        total_rows += r7;
        scrubbed_tables.push("coupon_redemptions.customer_email".to_string());

        let r8 = sqlx::query(
            r#"
            UPDATE tax_exemptions
               SET customer_email = $1,
                   certificate_reference = 'REDACTED',
                   updated_at = now()
             WHERE store_id = $2
               AND (
                    ($3::uuid IS NOT NULL AND customer_id = $3)
                    OR encode(digest(lower(trim(COALESCE(customer_email, ''))), 'sha256'), 'hex') = $4
               )
               AND COALESCE(customer_email, '') <> $1
            "#,
        )
        .bind(&redacted_email)
        .bind(store_uuid)
        .bind(customer_id)
        .bind(subject_email_sha256)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        total_rows += r8;
        scrubbed_tables.push("tax_exemptions.customer_email".to_string());

        Ok((scrubbed_tables, total_rows))
    }

    /// Executes controlled erasure & anonymization for a verified DSAR request.
    /// - Blocks immediately (`BLOCKED_LEGAL_HOLD` / `LEGAL_HOLD_ACTIVE`) if an active legal hold exists.
    /// - Preserves immutable financial totals, tax snapshots, and order referential integrity.
    /// - Persists a durable `privacy_erasure_tombstones` record for post-restore anti-resurrection.
    /// - Marks external provider dependencies explicitly (`PARTIALLY_COMPLETED`, `EXTERNAL_DSAR_ACTIONS = 0`).
    pub async fn execute_dsar_erasure(
        pool: &PgPool,
        scope: StoreScopeGuard,
        dsar_id: Uuid,
        actor_id: UserId,
        correlation_id: Uuid,
    ) -> Result<ErasureExecutionResult, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;

        let dsar_row = sqlx::query(
            "SELECT * FROM privacy_dsar_requests WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(dsar_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| DomainError::NotFound {
            code: "DSAR_NOT_FOUND",
            message: format!("DSAR request {dsar_id} not found in store scope"),
        })?;
        let dsar = Self::map_dsar_row(&dsar_row)?;

        if dsar.verification_status != "verified" {
            return Err(DomainError::Forbidden {
                code: "DSAR_IDENTITY_NOT_VERIFIED",
                message: "DSAR identity must be verified before executing erasure".to_string(),
            });
        }

        // Collect all related orders in store scope
        let order_rows = sqlx::query(
            r#"
            SELECT id, order_number, trim(currency) AS currency, total_minor, tax_minor
              FROM orders
             WHERE store_id = $1
               AND (
                    ($2::uuid IS NOT NULL AND customer_id = $2)
                    OR encode(digest(lower(trim(customer_email)), 'sha256'), 'hex') = $3
               )
            "#,
        )
        .bind(store_uuid)
        .bind(dsar.subject_customer_id)
        .bind(&dsar.subject_email_sha256)
        .fetch_all(&mut *tx)
        .await?;

        let mut order_ids = Vec::with_capacity(order_rows.len());
        let mut retained_financial_refs = Vec::with_capacity(order_rows.len());
        for o in &order_rows {
            let oid: Uuid = o.try_get("id")?;
            order_ids.push(oid);
            retained_financial_refs.push(serde_json::json!({
                "order_id": oid,
                "order_number": o.try_get::<String, _>("order_number")?,
                "currency": o.try_get::<String, _>("currency")?,
                "total_minor": o.try_get::<i64, _>("total_minor")?,
                "tax_minor": o.try_get::<i64, _>("tax_minor")?,
                "preserved_reason": "immutable_financial_and_tax_ledger"
            }));
        }

        // Enforce legal holds BEFORE any destructive or anonymizing mutation!
        if let Some((hold_id, hold_reason)) = Self::find_active_legal_hold_tx(
            &mut tx,
            store_uuid,
            dsar.subject_customer_id,
            &order_ids,
        )
        .await?
        {
            sqlx::query(
                r#"
                UPDATE privacy_dsar_requests
                   SET status = 'blocked_legal_hold',
                       reason_code = 'LEGAL_HOLD_ACTIVE',
                       resolution_summary = $1,
                       processed_by = $2,
                       updated_at = now()
                 WHERE store_id = $3 AND id = $4
                "#,
            )
            .bind(format!(
                "Erasure blocked by active legal hold {hold_id} ({hold_reason})"
            ))
            .bind(actor_id.as_uuid())
            .bind(store_uuid)
            .bind(dsar_id)
            .execute(&mut *tx)
            .await?;

            Self::insert_privacy_audit_tx(
                &mut tx,
                Some(store_uuid),
                Some(dsar_id),
                "dsar_erasure_blocked_legal_hold",
                "staff",
                Some(&actor_id.to_string()),
                "privacy_dsar",
                Some(&dsar_id.to_string()),
                "blocked_legal_hold",
                Some("LEGAL_HOLD_ACTIVE"),
                correlation_id,
                serde_json::json!({ "legal_hold_id": hold_id, "hold_reason_code": hold_reason }),
            )
            .await?;

            tx.commit().await?;
            return Err(DomainError::Conflict {
                code: "LEGAL_HOLD_ACTIVE",
                message: format!(
                    "Erasure blocked by active legal hold {hold_id} ({hold_reason}); no personal data was erased"
                ),
            });
        }

        // Detect external providers referenced by payment_intents (zero external DSAR calls!)
        let mut external_providers = Vec::new();
        if !order_ids.is_empty() {
            let prov_rows: Vec<(String,)> = sqlx::query_as(
                "SELECT DISTINCT provider FROM payment_intents WHERE store_id = $1 AND order_id = ANY($2)",
            )
            .bind(store_uuid)
            .bind(&order_ids)
            .fetch_all(&mut *tx)
            .await?;
            for (p,) in prov_rows {
                if p != "manual" && p != "manual_offline" {
                    external_providers.push(p);
                }
            }
        }

        // Execute multi-table PII scrub
        let (scrubbed_tables, _rows_scrubbed) = Self::scrub_subject_pii_tx(
            &mut tx,
            store_uuid,
            dsar.subject_customer_id,
            &dsar.subject_email_sha256,
            &order_ids,
        )
        .await?;

        // Persist durable erasure tombstone (for post-restore anti-resurrection!)
        let tombstone_subject_type = match dsar.subject_type {
            DataSubjectType::GuestOrderSubject => "guest_order_subject",
            _ => "customer",
        };
        let tombstone_sha = sha256_bytes_hex(
            format!(
                "{store_uuid}|{tombstone_subject_type}|{}|{}",
                dsar.subject_email_sha256,
                scrubbed_tables.join(",")
            )
            .as_bytes(),
        );
        let retained_json = serde_json::Value::Array(retained_financial_refs);
        let scope_json = serde_json::json!({
            "order_ids": order_ids,
            "preserve_financial_ledger": true,
            "not_cryptographic_erasure_claim": true
        });

        let (tombstone_id,): (Uuid,) = sqlx::query_as(
            r#"
            INSERT INTO privacy_erasure_tombstones (
                id, store_id, dsar_request_id, subject_type, subject_id,
                subject_email_sha256, erasure_scope_json, scrubbed_tables,
                retained_financial_refs_json, policy_version, reason_code, tombstone_sha256
            ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8,
                $9, $10, 'DSAR_ERASURE_EXECUTED', $11
            )
            ON CONFLICT (store_id, subject_type, subject_email_sha256)
            DO UPDATE SET
                dsar_request_id = EXCLUDED.dsar_request_id,
                subject_id = COALESCE(EXCLUDED.subject_id, privacy_erasure_tombstones.subject_id),
                erasure_scope_json = EXCLUDED.erasure_scope_json,
                scrubbed_tables = EXCLUDED.scrubbed_tables,
                retained_financial_refs_json = EXCLUDED.retained_financial_refs_json,
                last_reapplied_at = now()
            RETURNING id
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_uuid)
        .bind(dsar_id)
        .bind(tombstone_subject_type)
        .bind(dsar.subject_customer_id)
        .bind(&dsar.subject_email_sha256)
        .bind(&scope_json)
        .bind(&scrubbed_tables)
        .bind(&retained_json)
        .bind(PRIVACY_POLICY_VERSION)
        .bind(&tombstone_sha)
        .fetch_one(&mut *tx)
        .await?;

        let external_deps = serde_json::Value::Array(
            external_providers
                .iter()
                .map(|p| {
                    serde_json::json!({
                        "provider": p,
                        "status": "external_manual_followup_required",
                        "external_actions_executed": 0,
                        "note": "External provider holds independent payment/financial records; merchant/controller must coordinate directly under applicable law"
                    })
                })
                .collect(),
        );

        let final_status = if external_providers.is_empty() {
            DsarStatus::Completed
        } else {
            DsarStatus::PartiallyCompleted
        };
        let per_system = serde_json::json!({
            "ferqora_postgres_core": {
                "status": "completed",
                "tombstone_id": tombstone_id,
                "scrubbed_tables": scrubbed_tables,
                "retained_financial_orders_count": order_ids.len(),
                "completed_at": Utc::now().to_rfc3339()
            },
            "external_providers": {
                "status": if external_providers.is_empty() { "not_applicable" } else { "manual_followup_required" },
                "providers": external_providers,
                "external_dsar_actions_executed": 0
            }
        });

        let updated_dsar_row = sqlx::query(
            r#"
            UPDATE privacy_dsar_requests
               SET status = $1,
                   per_system_status_json = $2,
                   external_dependencies_json = $3,
                   resolution_summary = $4,
                   reason_code = $5,
                   processed_by = $6,
                   completed_at = CASE WHEN $1 = 'completed' THEN now() ELSE completed_at END,
                   updated_at = now()
             WHERE store_id = $7 AND id = $8
            RETURNING *
            "#,
        )
        .bind(final_status.as_str())
        .bind(&per_system)
        .bind(&external_deps)
        .bind(if external_providers.is_empty() {
            "Customer PII scrubbed across FERQORA tables; immutable financial totals preserved; erasure tombstone recorded"
        } else {
            "Customer PII scrubbed across FERQORA tables; external payment provider dependencies require manual controller follow-up (EXTERNAL_DSAR_ACTIONS=0)"
        })
        .bind(if external_providers.is_empty() {
            "ERASURE_COMPLETED"
        } else {
            "EXTERNAL_PROVIDER_MANUAL_FOLLOWUP_REQUIRED"
        })
        .bind(actor_id.as_uuid())
        .bind(store_uuid)
        .bind(dsar_id)
        .fetch_one(&mut *tx)
        .await?;
        let updated_dsar = Self::map_dsar_row(&updated_dsar_row)?;

        // Emit zero-PII erasure outbox event for worker cache/projection invalidation
        let outbox_payload = serde_json::json!({
            "dsar_request_id": dsar_id,
            "tombstone_id": tombstone_id,
            "subject_id": dsar.subject_customer_id,
            "subject_email_sha256": dsar.subject_email_sha256,
            "scrubbed_tables": scrubbed_tables,
        });
        sqlx::query(
            r#"
            INSERT INTO outbox_events (
                id, store_id, event_type, aggregate_type, aggregate_id,
                schema_version, correlation_id, payload
            ) VALUES ($1, $2, 'privacy.erasure.applied.v1', 'privacy_tombstone', $3, 1, $4, $5)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_uuid)
        .bind(tombstone_id)
        .bind(correlation_id)
        .bind(&outbox_payload)
        .execute(&mut *tx)
        .await?;

        Self::insert_privacy_audit_tx(
            &mut tx,
            Some(store_uuid),
            Some(dsar_id),
            "dsar_erasure_executed",
            "staff",
            Some(&actor_id.to_string()),
            "privacy_erasure_tombstone",
            Some(&tombstone_id.to_string()),
            final_status.as_str(),
            updated_dsar.reason_code.as_deref(),
            correlation_id,
            serde_json::json!({
                "scrubbed_tables_count": scrubbed_tables.len(),
                "retained_financial_orders_count": order_ids.len(),
                "external_dsar_actions_executed": 0
            }),
        )
        .await?;

        tx.commit().await?;

        Ok(ErasureExecutionResult {
            dsar: updated_dsar,
            tombstone_id,
            scrubbed_tables,
            retained_financial_orders_count: order_ids.len(),
            external_dependencies: external_deps,
            external_dsar_actions_executed: 0,
        })
    }

    /// Re-applies all durable `privacy_erasure_tombstones` in `scope` idempotently so that
    /// restoring a database backup or replaying stale events can NEVER resurrect erased PII.
    pub async fn reapply_erasure_tombstones(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: Option<UserId>,
        correlation_id: Uuid,
    ) -> Result<TombstoneReapplySummary, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;

        let rows = sqlx::query(
            r#"
            SELECT id, subject_id, subject_email_sha256, erasure_scope_json
              FROM privacy_erasure_tombstones
             WHERE store_id = $1
             ORDER BY applied_at ASC
            "#,
        )
        .bind(store_uuid)
        .fetch_all(&mut *tx)
        .await?;

        let mut total_rescrubbed = 0u64;
        for row in &rows {
            let tid: Uuid = row.try_get("id")?;
            let subject_id: Option<Uuid> = row.try_get("subject_id")?;
            let email_sha: String = row.try_get("subject_email_sha256")?;
            let scope_json: serde_json::Value = row.try_get("erasure_scope_json")?;
            let mut order_ids: Vec<Uuid> = scope_json
                .get("order_ids")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().and_then(|s| Uuid::parse_str(s).ok()))
                        .collect()
                })
                .unwrap_or_default();

            // Also discover any restored orders matching email_sha or subject_id
            let extra_orders: Vec<(Uuid,)> = sqlx::query_as(
                r#"
                SELECT id FROM orders
                 WHERE store_id = $1
                   AND (
                        ($2::uuid IS NOT NULL AND customer_id = $2)
                        OR encode(digest(lower(trim(customer_email)), 'sha256'), 'hex') = $3
                   )
                "#,
            )
            .bind(store_uuid)
            .bind(subject_id)
            .bind(&email_sha)
            .fetch_all(&mut *tx)
            .await?;
            for (oid,) in extra_orders {
                if !order_ids.contains(&oid) {
                    order_ids.push(oid);
                }
            }

            let (_tables, rescrubbed) =
                Self::scrub_subject_pii_tx(&mut tx, store_uuid, subject_id, &email_sha, &order_ids)
                    .await?;
            total_rescrubbed += rescrubbed;

            sqlx::query(
                "UPDATE privacy_erasure_tombstones SET last_reapplied_at = now() WHERE id = $1",
            )
            .bind(tid)
            .execute(&mut *tx)
            .await?;
        }

        Self::insert_privacy_audit_tx(
            &mut tx,
            Some(store_uuid),
            None,
            "erasure_tombstones_reapplied",
            if actor_id.is_some() {
                "staff"
            } else {
                "system"
            },
            actor_id.map(|u| u.to_string()).as_deref(),
            "privacy_erasure_tombstone",
            None,
            "completed",
            None,
            correlation_id,
            serde_json::json!({
                "tombstones_checked": rows.len(),
                "rows_rescrubbed": total_rescrubbed
            }),
        )
        .await?;

        tx.commit().await?;

        Ok(TombstoneReapplySummary {
            tombstones_checked: rows.len(),
            rows_rescrubbed: total_rescrubbed,
        })
    }

    // =========================================================================
    // RETENTION POLICIES & LEGAL HOLDS
    // =========================================================================

    pub async fn list_retention_policies(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<Vec<RetentionPolicyRule>, DomainError> {
        let rows = sqlx::query(
            r#"
            SELECT * FROM privacy_retention_policies
             WHERE store_id = $1 OR store_id IS NULL
             ORDER BY store_id NULLS LAST, data_category ASC, record_type ASC
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .fetch_all(pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(RetentionPolicyRule {
                id: r.try_get("id")?,
                store_id: r.try_get("store_id")?,
                data_category: PrivacyDataCategory::from_str(
                    &r.try_get::<String, _>("data_category")?,
                )?,
                record_type: r.try_get("record_type")?,
                purpose: r.try_get("purpose")?,
                ownership: TenantOwnership::from_str(&r.try_get::<String, _>("ownership")?)?,
                policy_reference: r.try_get("policy_reference")?,
                start_event: r.try_get("start_event")?,
                retention_days: r.try_get("retention_days")?,
                action: RetentionAction::from_str(&r.try_get::<String, _>("action")?)?,
                active: r.try_get("active")?,
                policy_version: r.try_get("policy_version")?,
                effective_from: r.try_get("effective_from")?,
                effective_until: r.try_get("effective_until")?,
            });
        }
        Ok(out)
    }

    pub async fn upsert_retention_policy(
        pool: &PgPool,
        scope: StoreScopeGuard,
        input: UpsertRetentionPolicyInput,
        actor_id: UserId,
        correlation_id: Uuid,
    ) -> Result<RetentionPolicyRule, DomainError> {
        if input.record_type.trim().is_empty()
            || input.purpose.trim().is_empty()
            || input.policy_reference.trim().is_empty()
        {
            return Err(DomainError::Validation {
                code: "INVALID_RETENTION_POLICY",
                message: "record_type, purpose, and policy_reference are required".to_string(),
            });
        }
        if let Some(days) = input.retention_days {
            if days <= 0 {
                return Err(DomainError::Validation {
                    code: "INVALID_RETENTION_DAYS",
                    message: "retention_days must be positive when provided".to_string(),
                });
            }
        }

        let target_store: Option<Uuid> = if input.platform_wide {
            None
        } else {
            Some(scope.store_id().as_uuid())
        };
        let mut tx = pool.begin().await?;

        let existing: Option<(Uuid, i32)> = sqlx::query_as(
            r#"
            SELECT id, policy_version
              FROM privacy_retention_policies
             WHERE COALESCE(store_id, '00000000-0000-0000-0000-000000000000'::uuid)
                 = COALESCE($1, '00000000-0000-0000-0000-000000000000'::uuid)
               AND data_category = $2
               AND record_type = $3
               AND purpose = $4
             FOR UPDATE
            "#,
        )
        .bind(target_store)
        .bind(input.data_category.as_str())
        .bind(input.record_type.trim())
        .bind(input.purpose.trim())
        .fetch_optional(&mut *tx)
        .await?;

        let row = if let Some((id, ver)) = existing {
            sqlx::query(
                r#"
                UPDATE privacy_retention_policies
                   SET ownership = $1,
                       policy_reference = $2,
                       start_event = $3,
                       retention_days = $4,
                       action = $5,
                       active = $6,
                       policy_version = $7,
                       effective_from = $8,
                       effective_until = $9,
                       updated_by = $10,
                       updated_at = now()
                 WHERE id = $11
                RETURNING *
                "#,
            )
            .bind(input.ownership.as_str())
            .bind(input.policy_reference.trim())
            .bind(input.start_event.trim())
            .bind(input.retention_days)
            .bind(input.action.as_str())
            .bind(input.active)
            .bind(ver + 1)
            .bind(input.effective_from)
            .bind(input.effective_until)
            .bind(actor_id.as_uuid())
            .bind(id)
            .fetch_one(&mut *tx)
            .await?
        } else {
            sqlx::query(
                r#"
                INSERT INTO privacy_retention_policies (
                    id, store_id, data_category, record_type, purpose, ownership,
                    policy_reference, start_event, retention_days, action, active,
                    policy_version, effective_from, effective_until, updated_by
                ) VALUES (
                    $1, $2, $3, $4, $5, $6,
                    $7, $8, $9, $10, $11,
                    1, $12, $13, $14
                )
                RETURNING *
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(target_store)
            .bind(input.data_category.as_str())
            .bind(input.record_type.trim())
            .bind(input.purpose.trim())
            .bind(input.ownership.as_str())
            .bind(input.policy_reference.trim())
            .bind(input.start_event.trim())
            .bind(input.retention_days)
            .bind(input.action.as_str())
            .bind(input.active)
            .bind(input.effective_from)
            .bind(input.effective_until)
            .bind(actor_id.as_uuid())
            .fetch_one(&mut *tx)
            .await?
        };

        let policy_id: Uuid = row.try_get("id")?;
        let policy_version: i32 = row.try_get("policy_version")?;
        Self::insert_privacy_audit_tx(
            &mut tx,
            Some(scope.store_id().as_uuid()),
            None,
            "retention_policy_upserted",
            "staff",
            Some(&actor_id.to_string()),
            "privacy_retention_policy",
            Some(&policy_id.to_string()),
            "saved",
            None,
            correlation_id,
            serde_json::json!({
                "data_category": input.data_category.as_str(),
                "record_type": input.record_type,
                "action": input.action.as_str(),
                "active": input.active,
                "policy_version": policy_version
            }),
        )
        .await?;

        tx.commit().await?;

        Ok(RetentionPolicyRule {
            id: policy_id,
            store_id: row.try_get("store_id")?,
            data_category: input.data_category,
            record_type: row.try_get("record_type")?,
            purpose: row.try_get("purpose")?,
            ownership: input.ownership,
            policy_reference: row.try_get("policy_reference")?,
            start_event: row.try_get("start_event")?,
            retention_days: row.try_get("retention_days")?,
            action: input.action,
            active: row.try_get("active")?,
            policy_version,
            effective_from: row.try_get("effective_from")?,
            effective_until: row.try_get("effective_until")?,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn evaluate_store_retention(
        pool: &PgPool,
        scope: StoreScopeGuard,
        category: PrivacyDataCategory,
        record_type: &str,
        purpose: &str,
        event_occurred_at: DateTime<Utc>,
        subject_customer_id: Option<Uuid>,
        order_id: Option<Uuid>,
    ) -> Result<RetentionEvaluationResult, DomainError> {
        let policies = Self::list_retention_policies(pool, scope).await?;
        let mut tx = pool.begin().await?;
        let order_ids = order_id.into_iter().collect::<Vec<_>>();
        let has_hold = Self::find_active_legal_hold_tx(
            &mut tx,
            scope.store_id().as_uuid(),
            subject_customer_id,
            &order_ids,
        )
        .await?
        .is_some();
        tx.commit().await?;

        Ok(evaluate_retention_policy(
            &policies,
            scope.store_id().as_uuid(),
            category,
            record_type,
            purpose,
            event_occurred_at,
            Utc::now(),
            has_hold,
        ))
    }

    pub async fn create_legal_hold(
        pool: &PgPool,
        scope: StoreScopeGuard,
        input: CreateLegalHoldInput,
        actor_id: UserId,
        correlation_id: Uuid,
    ) -> Result<PrivacyLegalHoldRecord, DomainError> {
        if !matches!(input.scope_type.as_str(), "customer" | "order" | "store") {
            return Err(DomainError::Validation {
                code: "INVALID_LEGAL_HOLD_SCOPE",
                message: "scope_type must be 'customer', 'order', or 'store'".to_string(),
            });
        }
        if input.reason_code.trim().is_empty() || input.authority_reference.trim().is_empty() {
            return Err(DomainError::Validation {
                code: "INVALID_LEGAL_HOLD_INPUT",
                message: "reason_code and authority_reference are required".to_string(),
            });
        }
        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;
        let hold_id = Uuid::new_v4();

        let row = sqlx::query(
            r#"
            INSERT INTO privacy_legal_holds (
                id, store_id, subject_customer_id, order_id, scope_type,
                reason_code, authority_reference, status, placed_by, notes
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, $9)
            RETURNING *
            "#,
        )
        .bind(hold_id)
        .bind(store_uuid)
        .bind(input.subject_customer_id)
        .bind(input.order_id)
        .bind(input.scope_type.as_str())
        .bind(input.reason_code.trim())
        .bind(input.authority_reference.trim())
        .bind(actor_id.as_uuid())
        .bind(input.notes.as_deref())
        .fetch_one(&mut *tx)
        .await?;

        Self::insert_privacy_audit_tx(
            &mut tx,
            Some(store_uuid),
            None,
            "legal_hold_placed",
            "staff",
            Some(&actor_id.to_string()),
            "privacy_legal_hold",
            Some(&hold_id.to_string()),
            "active",
            Some(input.reason_code.trim()),
            correlation_id,
            serde_json::json!({ "scope_type": input.scope_type }),
        )
        .await?;

        tx.commit().await?;
        Self::map_legal_hold_row(&row)
    }

    pub async fn release_legal_hold(
        pool: &PgPool,
        scope: StoreScopeGuard,
        hold_id: Uuid,
        actor_id: UserId,
        correlation_id: Uuid,
    ) -> Result<PrivacyLegalHoldRecord, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;

        let row = sqlx::query(
            r#"
            UPDATE privacy_legal_holds
               SET status = 'released',
                   released_by = $1,
                   released_at = now()
             WHERE store_id = $2 AND id = $3
            RETURNING *
            "#,
        )
        .bind(actor_id.as_uuid())
        .bind(store_uuid)
        .bind(hold_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| DomainError::NotFound {
            code: "LEGAL_HOLD_NOT_FOUND",
            message: format!("Legal hold {hold_id} not found in store scope"),
        })?;

        Self::insert_privacy_audit_tx(
            &mut tx,
            Some(store_uuid),
            None,
            "legal_hold_released",
            "staff",
            Some(&actor_id.to_string()),
            "privacy_legal_hold",
            Some(&hold_id.to_string()),
            "released",
            None,
            correlation_id,
            serde_json::json!({}),
        )
        .await?;

        tx.commit().await?;
        Self::map_legal_hold_row(&row)
    }

    pub async fn list_legal_holds(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<Vec<PrivacyLegalHoldRecord>, DomainError> {
        let rows = sqlx::query(
            "SELECT * FROM privacy_legal_holds WHERE store_id = $1 ORDER BY placed_at DESC",
        )
        .bind(scope.store_id().as_uuid())
        .fetch_all(pool)
        .await?;
        rows.iter().map(Self::map_legal_hold_row).collect()
    }

    fn map_legal_hold_row(
        row: &sqlx::postgres::PgRow,
    ) -> Result<PrivacyLegalHoldRecord, DomainError> {
        Ok(PrivacyLegalHoldRecord {
            id: row.try_get("id")?,
            store_id: row.try_get("store_id")?,
            subject_customer_id: row.try_get("subject_customer_id")?,
            order_id: row.try_get("order_id")?,
            scope_type: row.try_get("scope_type")?,
            reason_code: row.try_get("reason_code")?,
            authority_reference: row.try_get("authority_reference")?,
            status: row.try_get("status")?,
            placed_by: row.try_get("placed_by")?,
            placed_at: row.try_get("placed_at")?,
            released_by: row.try_get("released_by")?,
            released_at: row.try_get("released_at")?,
            notes: row.try_get("notes")?,
        })
    }

    // =========================================================================
    // CONSENT & PREFERENCE LEDGER
    // =========================================================================

    pub async fn record_customer_consent(
        pool: &PgPool,
        scope: StoreScopeGuard,
        input: RecordConsentInput,
        correlation_id: Uuid,
    ) -> Result<CustomerConsentRecord, DomainError> {
        if input.consent_type.trim().is_empty() || input.policy_version.trim().is_empty() {
            return Err(DomainError::Validation {
                code: "INVALID_CONSENT_INPUT",
                message: "consent_type and policy_version are required".to_string(),
            });
        }
        let store_uuid = scope.store_id().as_uuid();
        let cust_uuid = input.customer_id.as_uuid();
        let mut tx = pool.begin().await?;

        let exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM customers WHERE store_id = $1 AND id = $2")
                .bind(store_uuid)
                .bind(cust_uuid)
                .fetch_optional(&mut *tx)
                .await?;
        if exists.is_none() {
            return Err(DomainError::NotFound {
                code: "CUSTOMER_NOT_FOUND",
                message: format!("Customer {cust_uuid} not found in store scope"),
            });
        }

        let status = if input.granted {
            ConsentStatus::Granted
        } else {
            ConsentStatus::Withdrawn
        };
        let withdrawn_at = if input.granted {
            None
        } else {
            Some(Utc::now())
        };
        let id = Uuid::new_v4();

        let row = sqlx::query(
            r#"
            INSERT INTO customer_consents (
                id, store_id, customer_id, consent_type, granted, policy_version,
                ip_hash, lawful_basis, communication_class, status, source,
                collection_context_json, withdrawn_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            RETURNING *
            "#,
        )
        .bind(id)
        .bind(store_uuid)
        .bind(cust_uuid)
        .bind(input.consent_type.trim())
        .bind(input.granted)
        .bind(input.policy_version.trim())
        .bind(input.ip_hash.as_deref())
        .bind(input.lawful_basis.as_str())
        .bind(input.communication_class.as_str())
        .bind(status.as_str())
        .bind(input.source.trim())
        .bind(&input.collection_context_json)
        .bind(withdrawn_at)
        .fetch_one(&mut *tx)
        .await?;

        Self::insert_privacy_audit_tx(
            &mut tx,
            Some(store_uuid),
            None,
            if input.granted {
                "consent_granted"
            } else {
                "consent_withdrawn"
            },
            "customer",
            Some(&cust_uuid.to_string()),
            "customer_consent",
            Some(&id.to_string()),
            status.as_str(),
            None,
            correlation_id,
            serde_json::json!({
                "consent_type": input.consent_type,
                "communication_class": input.communication_class.as_str(),
                "lawful_basis": input.lawful_basis.as_str(),
                "policy_version": input.policy_version
            }),
        )
        .await?;

        tx.commit().await?;
        Self::map_consent_row(&row)
    }

    pub async fn effective_customer_preferences(
        pool: &PgPool,
        scope: StoreScopeGuard,
        customer_id: CustomerId,
    ) -> Result<EffectiveCommunicationPermissions, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let cust_uuid = customer_id.as_uuid();

        let exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM customers WHERE store_id = $1 AND id = $2")
                .bind(store_uuid)
                .bind(cust_uuid)
                .fetch_optional(pool)
                .await?;
        if exists.is_none() {
            return Err(DomainError::NotFound {
                code: "CUSTOMER_NOT_FOUND",
                message: format!("Customer {cust_uuid} not found in store scope"),
            });
        }

        let rows = sqlx::query(
            r#"
            SELECT * FROM customer_consents
             WHERE store_id = $1 AND customer_id = $2
             ORDER BY recorded_at DESC
            "#,
        )
        .bind(store_uuid)
        .bind(cust_uuid)
        .fetch_all(pool)
        .await?;

        let history: Vec<CustomerConsentRecord> = rows
            .iter()
            .map(Self::map_consent_row)
            .collect::<Result<_, _>>()?;

        let latest_marketing = history
            .iter()
            .find(|c| c.communication_class == CommunicationClass::OptionalMarketing)
            .map(|c| c.status);
        let latest_analytics = history
            .iter()
            .find(|c| c.communication_class == CommunicationClass::AnalyticsCookies)
            .map(|c| c.status);

        Ok(EffectiveCommunicationPermissions {
            customer_id: cust_uuid,
            required_service_comm_allowed: can_send_communication(
                CommunicationClass::RequiredServiceComm,
                None,
            ),
            optional_marketing_allowed: can_send_communication(
                CommunicationClass::OptionalMarketing,
                latest_marketing,
            ),
            analytics_cookies_allowed: can_send_communication(
                CommunicationClass::AnalyticsCookies,
                latest_analytics,
            ),
            history,
        })
    }

    fn map_consent_row(row: &sqlx::postgres::PgRow) -> Result<CustomerConsentRecord, DomainError> {
        let status_s: String = row.try_get("status")?;
        let status = if status_s == "granted" {
            ConsentStatus::Granted
        } else {
            ConsentStatus::Withdrawn
        };
        Ok(CustomerConsentRecord {
            id: row.try_get("id")?,
            store_id: row.try_get("store_id")?,
            customer_id: row.try_get("customer_id")?,
            consent_type: row.try_get("consent_type")?,
            granted: row.try_get("granted")?,
            lawful_basis: LawfulBasis::from_str(&row.try_get::<String, _>("lawful_basis")?)?,
            communication_class: CommunicationClass::from_str(
                &row.try_get::<String, _>("communication_class")?,
            )?,
            status,
            policy_version: row.try_get("policy_version")?,
            source: row.try_get("source")?,
            collection_context_json: row.try_get("collection_context_json")?,
            recorded_at: row.try_get("recorded_at")?,
            withdrawn_at: row.try_get("withdrawn_at")?,
        })
    }

    // =========================================================================
    // CROSS-BORDER DATA TRANSFER & RESIDENCY POLICIES
    // =========================================================================

    pub async fn list_data_region_policies(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<Vec<PrivacyDataRegionPolicyRecord>, DomainError> {
        let rows = sqlx::query(
            r#"
            SELECT id, store_id, region_code, trim(country_code) AS country_code,
                   data_location, processing_location, residency_constraint, transfer_status,
                   subprocessor_category, legal_basis_ref, owner_authorization_ref,
                   specialist_clearance_ref, policy_version, updated_by, created_at, updated_at
              FROM privacy_data_region_policies
             WHERE store_id = $1 OR store_id IS NULL
             ORDER BY region_code ASC
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .fetch_all(pool)
        .await?;
        rows.iter().map(Self::map_region_row).collect()
    }

    pub async fn upsert_data_region_policy(
        pool: &PgPool,
        scope: StoreScopeGuard,
        input: UpsertDataRegionPolicyInput,
        actor_id: UserId,
        correlation_id: Uuid,
    ) -> Result<PrivacyDataRegionPolicyRecord, DomainError> {
        let region_code = input.region_code.trim().to_ascii_uppercase();
        if region_code.is_empty()
            || input.data_location.trim().is_empty()
            || input.processing_location.trim().is_empty()
        {
            return Err(DomainError::Validation {
                code: "INVALID_DATA_REGION_POLICY",
                message: "region_code, data_location, and processing_location are required"
                    .to_string(),
            });
        }

        // Fail-closed authorization guard BEFORE DB write!
        validate_region_transfer_approval(
            input.transfer_status,
            input.owner_authorization_ref.as_deref(),
            input.specialist_clearance_ref.as_deref(),
        )?;

        let normalized_country = input
            .country_code
            .as_deref()
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| !c.is_empty());

        let target_store = if input.platform_wide {
            None
        } else {
            Some(scope.store_id().as_uuid())
        };

        let mut tx = pool.begin().await?;
        let existing: Option<(Uuid, i32)> = sqlx::query_as(
            r#"
            SELECT id, policy_version
              FROM privacy_data_region_policies
             WHERE COALESCE(store_id, '00000000-0000-0000-0000-000000000000'::uuid)
                 = COALESCE($1, '00000000-0000-0000-0000-000000000000'::uuid)
               AND region_code = $2
             FOR UPDATE
            "#,
        )
        .bind(target_store)
        .bind(&region_code)
        .fetch_optional(&mut *tx)
        .await?;

        let row = if let Some((id, ver)) = existing {
            sqlx::query(
                r#"
                UPDATE privacy_data_region_policies
                   SET country_code = $1,
                       data_location = $2,
                       processing_location = $3,
                       residency_constraint = $4,
                       transfer_status = $5,
                       subprocessor_category = $6,
                       legal_basis_ref = $7,
                       owner_authorization_ref = $8,
                       specialist_clearance_ref = $9,
                       policy_version = $10,
                       updated_by = $11,
                       updated_at = now()
                 WHERE id = $12
                RETURNING id, store_id, region_code, trim(country_code) AS country_code,
                          data_location, processing_location, residency_constraint, transfer_status,
                          subprocessor_category, legal_basis_ref, owner_authorization_ref,
                          specialist_clearance_ref, policy_version, updated_by, created_at, updated_at
                "#,
            )
            .bind(normalized_country.as_deref())
            .bind(input.data_location.trim())
            .bind(input.processing_location.trim())
            .bind(input.residency_constraint.as_str())
            .bind(input.transfer_status.as_str())
            .bind(input.subprocessor_category.as_deref())
            .bind(input.legal_basis_ref.as_deref())
            .bind(input.owner_authorization_ref.as_deref())
            .bind(input.specialist_clearance_ref.as_deref())
            .bind(ver + 1)
            .bind(actor_id.as_uuid())
            .bind(id)
            .fetch_one(&mut *tx)
            .await?
        } else {
            sqlx::query(
                r#"
                INSERT INTO privacy_data_region_policies (
                    id, store_id, region_code, country_code, data_location, processing_location,
                    residency_constraint, transfer_status, subprocessor_category, legal_basis_ref,
                    owner_authorization_ref, specialist_clearance_ref, policy_version, updated_by
                ) VALUES (
                    $1, $2, $3, $4, $5, $6,
                    $7, $8, $9, $10,
                    $11, $12, 1, $13
                )
                RETURNING id, store_id, region_code, trim(country_code) AS country_code,
                          data_location, processing_location, residency_constraint, transfer_status,
                          subprocessor_category, legal_basis_ref, owner_authorization_ref,
                          specialist_clearance_ref, policy_version, updated_by, created_at, updated_at
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(target_store)
            .bind(&region_code)
            .bind(normalized_country.as_deref())
            .bind(input.data_location.trim())
            .bind(input.processing_location.trim())
            .bind(input.residency_constraint.as_str())
            .bind(input.transfer_status.as_str())
            .bind(input.subprocessor_category.as_deref())
            .bind(input.legal_basis_ref.as_deref())
            .bind(input.owner_authorization_ref.as_deref())
            .bind(input.specialist_clearance_ref.as_deref())
            .bind(actor_id.as_uuid())
            .fetch_one(&mut *tx)
            .await?
        };

        let record = Self::map_region_row(&row)?;
        Self::insert_privacy_audit_tx(
            &mut tx,
            Some(scope.store_id().as_uuid()),
            None,
            "data_region_policy_upserted",
            "staff",
            Some(&actor_id.to_string()),
            "privacy_data_region_policy",
            Some(&record.id.to_string()),
            record.transfer_status.as_str(),
            None,
            correlation_id,
            serde_json::json!({
                "region_code": record.region_code,
                "residency_constraint": record.residency_constraint.as_str(),
                "policy_version": record.policy_version
            }),
        )
        .await?;

        tx.commit().await?;
        Ok(record)
    }

    fn map_region_row(
        row: &sqlx::postgres::PgRow,
    ) -> Result<PrivacyDataRegionPolicyRecord, DomainError> {
        Ok(PrivacyDataRegionPolicyRecord {
            id: row.try_get("id")?,
            store_id: row.try_get("store_id")?,
            region_code: row.try_get("region_code")?,
            country_code: row.try_get("country_code")?,
            data_location: row.try_get("data_location")?,
            processing_location: row.try_get("processing_location")?,
            residency_constraint: ResidencyConstraint::from_str(
                &row.try_get::<String, _>("residency_constraint")?,
            )?,
            transfer_status: DataTransferStatus::from_str(
                &row.try_get::<String, _>("transfer_status")?,
            )?,
            subprocessor_category: row.try_get("subprocessor_category")?,
            legal_basis_ref: row.try_get("legal_basis_ref")?,
            owner_authorization_ref: row.try_get("owner_authorization_ref")?,
            specialist_clearance_ref: row.try_get("specialist_clearance_ref")?,
            policy_version: row.try_get("policy_version")?,
            updated_by: row.try_get("updated_by")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }

    // =========================================================================
    // PRIVACY AUDIT LEDGER
    // =========================================================================

    pub async fn list_privacy_audits(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: i64,
    ) -> Result<Vec<PrivacyAuditEventRecord>, DomainError> {
        let bounded = limit.clamp(1, 200);
        let rows = sqlx::query(
            r#"
            SELECT * FROM privacy_events_audit
             WHERE store_id = $1
             ORDER BY occurred_at DESC
             LIMIT $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(bounded)
        .fetch_all(pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(PrivacyAuditEventRecord {
                id: r.try_get("id")?,
                store_id: r.try_get("store_id")?,
                dsar_request_id: r.try_get("dsar_request_id")?,
                event_kind: r.try_get("event_kind")?,
                actor_type: r.try_get("actor_type")?,
                actor_id: r.try_get("actor_id")?,
                target_type: r.try_get("target_type")?,
                target_id: r.try_get("target_id")?,
                outcome: r.try_get("outcome")?,
                reason_code: r.try_get("reason_code")?,
                policy_version: r.try_get("policy_version")?,
                correlation_id: r.try_get("correlation_id")?,
                metadata_json: r.try_get("metadata_json")?,
                occurred_at: r.try_get("occurred_at")?,
            });
        }
        Ok(out)
    }

    /// Used by legacy `PgCustomerRepository::anonymize_customer` so the existing endpoint also
    /// enforces active legal holds, scrubs all customer PII tables, and records a tombstone.
    pub async fn anonymize_customer_with_governance(
        pool: &PgPool,
        scope: StoreScopeGuard,
        customer_id: CustomerId,
    ) -> Result<DateTime<Utc>, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let cust_uuid = customer_id.as_uuid();
        let mut tx = pool.begin().await?;

        let cust_email_opt: Option<(String,)> = sqlx::query_as(
            "SELECT email FROM customers WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(cust_uuid)
        .fetch_optional(&mut *tx)
        .await?;
        let (email,) = cust_email_opt.ok_or_else(|| DomainError::NotFound {
            code: "CUSTOMER_NOT_FOUND",
            message: format!("Customer {customer_id} not found in store scope"),
        })?;

        let email_sha = normalize_and_hash_email(&email);
        let order_rows: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM orders WHERE store_id = $1 AND (customer_id = $2 OR encode(digest(lower(trim(customer_email)), 'sha256'), 'hex') = $3)",
        )
        .bind(store_uuid)
        .bind(cust_uuid)
        .bind(&email_sha)
        .fetch_all(&mut *tx)
        .await?;
        let order_ids: Vec<Uuid> = order_rows.into_iter().map(|r| r.0).collect();

        if let Some((hold_id, hold_reason)) =
            Self::find_active_legal_hold_tx(&mut tx, store_uuid, Some(cust_uuid), &order_ids)
                .await?
        {
            return Err(DomainError::Conflict {
                code: "LEGAL_HOLD_ACTIVE",
                message: format!(
                    "Customer anonymization blocked by active legal hold {hold_id} ({hold_reason})"
                ),
            });
        }

        let (scrubbed_tables, _) = Self::scrub_subject_pii_tx(
            &mut tx,
            store_uuid,
            Some(cust_uuid),
            &email_sha,
            &order_ids,
        )
        .await?;

        let (anonymized_at,): (DateTime<Utc>,) = sqlx::query_as(
            "SELECT COALESCE(anonymized_at, now()) FROM customers WHERE store_id = $1 AND id = $2",
        )
        .bind(store_uuid)
        .bind(cust_uuid)
        .fetch_one(&mut *tx)
        .await?;

        let tombstone_sha = sha256_bytes_hex(
            format!(
                "{store_uuid}|customer|{email_sha}|{}",
                scrubbed_tables.join(",")
            )
            .as_bytes(),
        );
        sqlx::query(
            r#"
            INSERT INTO privacy_erasure_tombstones (
                id, store_id, subject_type, subject_id, subject_email_sha256,
                erasure_scope_json, scrubbed_tables, retained_financial_refs_json,
                policy_version, reason_code, tombstone_sha256
            ) VALUES (
                $1, $2, 'customer', $3, $4,
                $5, $6, '[]'::jsonb,
                $7, 'ADMIN_CUSTOMER_ANONYMIZE', $8
            )
            ON CONFLICT (store_id, subject_type, subject_email_sha256)
            DO UPDATE SET last_reapplied_at = now()
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_uuid)
        .bind(cust_uuid)
        .bind(&email_sha)
        .bind(serde_json::json!({ "order_ids": order_ids }))
        .bind(&scrubbed_tables)
        .bind(PRIVACY_POLICY_VERSION)
        .bind(&tombstone_sha)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(anonymized_at)
    }
}
