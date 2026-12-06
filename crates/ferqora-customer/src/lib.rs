//! `ferqora-customer` — Layer 2 (`L2`) customer profiles, addresses, consents,
//! global privacy governance, auditable DSAR workflows, encrypted exports, and erasure tombstones.
//!
//! Ownership (`docs/02-architecture.md`):
//! - Tables: `customers`, `customer_addresses`, `customer_consents`, `privacy_*`
//! - Allowed internal crate dependencies: `L0`, `ferqora-store`, `ferqora-identity`

pub mod b2b;
pub mod privacy_governance;
pub mod store_credit;

pub use b2b::*;
pub use store_credit::*;

pub use privacy_governance::{
    normalize_and_hash_email, CreateDsarRequestInput, CreateDsarRequestResult,
    CreateLegalHoldInput, CustomerConsentRecord, DownloadedPrivacyExport, DsarRequestRecord,
    EffectiveCommunicationPermissions, ErasureExecutionResult, GeneratedPrivacyExport,
    PgPrivacyGovernanceRepository, PrivacyAuditEventRecord, PrivacyDataRegionPolicyRecord,
    PrivacyExportArtifactSummary, PrivacyExportFormat, PrivacyLegalHoldRecord, RecordConsentInput,
    RectifyCustomerInput, TombstoneReapplySummary, UpsertDataRegionPolicyInput,
    UpsertRetentionPolicyInput,
};

use chrono::{DateTime, Utc};
use ferqora_foundation::{CustomerId, DomainError};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AnonymizedCustomerResult {
    pub customer_id: CustomerId,
    pub status: String,
    pub anonymized_at: DateTime<Utc>,
}

pub struct PgCustomerRepository;

impl PgCustomerRepository {
    /// Scrubs customer PII across all customer/order/checkout PII surfaces while enforcing active
    /// legal holds, preserving immutable financial/tax order snapshots, and recording a durable
    /// erasure tombstone (`privacy_erasure_tombstones`) (`ADR-011`, `OWASP ASVS V8`, `P5-12D`).
    pub async fn anonymize_customer(
        pool: &PgPool,
        scope: StoreScopeGuard,
        customer_id: CustomerId,
    ) -> Result<AnonymizedCustomerResult, DomainError> {
        let anonymized_at = PgPrivacyGovernanceRepository::anonymize_customer_with_governance(
            pool,
            scope,
            customer_id,
        )
        .await?;

        Ok(AnonymizedCustomerResult {
            customer_id,
            status: "anonymized".to_string(),
            anonymized_at,
        })
    }
}
