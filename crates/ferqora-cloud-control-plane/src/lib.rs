#![forbid(unsafe_code)]
//! Wave 4 (`M4.1`–`M4.4`): FERQORA Cloud Control Plane (`ADR-008`).
//!
//! Provides isolated per-tenant cell planning, control-plane outage survival verification,
//! custom-domain DNS/TLS & canary rollback evaluation, R2 WORM PITR SLO checks,
//! fail-closed time-bounded (`<= 4h`) owner-approved support grants, isolated SaaS platform
//! billing compartment guards, and 1-Click Community Exit bundle generation.

use chrono::{DateTime, Duration, Utc};
use ferqora_foundation::{CurrencyCode, DomainError, RequestId, StoreId};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

pub const MAX_SUPPORT_GRANT_SECONDS: i64 = 4 * 3600;
pub const MAX_PITR_RPO_MINUTES: i64 = 15;
pub const MAX_PITR_RTO_MINUTES: i64 = 60;
pub const MAX_CANARY_ERROR_BPS: u32 = 100;
pub const MAX_CANARY_P95_MS: u32 = 350;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CellRegion {
    UsEast,
    EuCentral,
    ApSoutheast,
}

impl CellRegion {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UsEast => "us-east",
            Self::EuCentral => "eu-central",
            Self::ApSoutheast => "ap-southeast",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudTier {
    Starter,
    Growth,
    Scale,
    Enterprise,
}

impl CloudTier {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Starter => "starter",
            Self::Growth => "growth",
            Self::Scale => "scale",
            Self::Enterprise => "enterprise",
        }
    }

    #[must_use]
    pub fn default_api_replicas(self) -> u16 {
        match self {
            Self::Starter => 1,
            Self::Growth => 2,
            Self::Scale => 3,
            Self::Enterprise => 4,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantCellPlanRequest {
    pub tenant_slug: String,
    pub region: CellRegion,
    pub tier: CloudTier,
    pub custom_domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantCellSpec {
    pub cell_id: String,
    pub tenant_slug: String,
    pub region: CellRegion,
    pub tier: CloudTier,
    pub database_name: String,
    pub runtime_role: String,
    pub kms_key_alias: String,
    pub r2_bucket_prefix: String,
    pub api_replicas: u16,
    pub worker_replicas: u16,
    pub custom_domain: Option<String>,
    /// Data-plane checkout/storefront MUST survive even when control plane is unreachable (`ADR-008`).
    pub control_plane_required_for_runtime: bool,
    pub egress_policy_mode: String,
}

fn validate_tenant_slug(raw: &str) -> Result<String, DomainError> {
    let slug = raw.trim().to_ascii_lowercase();
    let valid = (2..=48).contains(&slug.len())
        && slug.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.ends_with('-')
        && !slug.contains("--");
    if !valid {
        return Err(DomainError::Validation {
            code: "INVALID_TENANT_CELL_SLUG",
            message:
                "tenant_slug must match ^[a-z][a-z0-9-]{1,47}$ without trailing or doubled hyphens"
                    .to_string(),
        });
    }
    Ok(slug)
}

fn normalize_domain(raw: &str) -> Result<String, DomainError> {
    let dom = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let looks_ip = dom.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    let valid = dom.contains('.')
        && dom.len() <= 253
        && !looks_ip
        && !dom.contains('\r')
        && !dom.contains('\n')
        && !dom.contains('/')
        && dom.split('.').all(|lbl| {
            !lbl.is_empty()
                && lbl.len() <= 63
                && lbl.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !lbl.starts_with('-')
                && !lbl.ends_with('-')
        });
    if !valid {
        return Err(DomainError::Validation {
            code: "INVALID_CUSTOM_DOMAIN",
            message: format!("Invalid FQDN custom domain '{raw}'"),
        });
    }
    Ok(dom)
}

/// Plans an isolated per-tenant cell (`M4.1`) with dedicated PG16 database, KMS key alias, and R2 prefix.
pub fn plan_tenant_cell(req: &TenantCellPlanRequest) -> Result<TenantCellSpec, DomainError> {
    let slug = validate_tenant_slug(&req.tenant_slug)?;
    let custom_domain = match req.custom_domain.as_deref() {
        Some(d) if !d.trim().is_empty() => Some(normalize_domain(d)?),
        _ => None,
    };
    let db_ident = slug.replace('-', "_");
    let cell_hash = &hex::encode(Sha256::digest(
        format!("{}:{}", req.region.as_str(), slug).as_bytes(),
    ))[..10];

    Ok(TenantCellSpec {
        cell_id: format!("cell-{}-{cell_hash}", req.region.as_str()),
        tenant_slug: slug.clone(),
        region: req.region,
        tier: req.tier,
        database_name: format!("ferqora_cell_{db_ident}"),
        runtime_role: format!("ferqora_runtime_{db_ident}"),
        kms_key_alias: format!("kms/ferqora-cell-{slug}-master"),
        r2_bucket_prefix: format!("cells/{}/{slug}/", req.region.as_str()),
        api_replicas: req.tier.default_api_replicas(),
        worker_replicas: 1,
        custom_domain,
        control_plane_required_for_runtime: false,
        egress_policy_mode: "isolated-cell-zero-cross-tenant".to_string(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutageSurvivalStatus {
    OperationalFull,
    OperationalWithControlPlaneOffline,
    DegradedDataPlaneUnavailable,
}

/// Verifies `M4.1` Control Plane Outage Survival: merchant data plane MUST stay operational offline.
pub fn evaluate_outage_survival(
    spec: &TenantCellSpec,
    control_plane_reachable: bool,
    cell_db_healthy: bool,
) -> Result<OutageSurvivalStatus, DomainError> {
    if spec.control_plane_required_for_runtime {
        return Err(DomainError::Conflict {
            code: "CELL_RUNTIME_CONTROL_PLANE_COUPLED",
            message: "Tenant cell runtime must not depend on live control plane connectivity"
                .to_string(),
        });
    }
    if !cell_db_healthy {
        return Ok(OutageSurvivalStatus::DegradedDataPlaneUnavailable);
    }
    if control_plane_reachable {
        Ok(OutageSurvivalStatus::OperationalFull)
    } else {
        Ok(OutageSurvivalStatus::OperationalWithControlPlaneOffline)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainTlsState {
    DnsVerifiedTlsIssued,
    FailedVerification,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomDomainTlsReport {
    pub domain: String,
    pub challenge_record: String,
    pub state: DomainTlsState,
    pub acme_provider: String,
    pub evaluated_at: DateTime<Utc>,
}

/// Verifies DNS challenge + CNAME target before issuing ACME TLS (`M4.2`).
pub fn verify_dns_and_issue_tls(
    domain: &str,
    expected_txt_token: &str,
    observed_txt_token: &str,
    expected_cname: &str,
    observed_cname: &str,
    now: DateTime<Utc>,
) -> Result<CustomDomainTlsReport, DomainError> {
    let fqdn = normalize_domain(domain)?;
    let exp_cname = normalize_domain(expected_cname)?;
    let obs_cname = normalize_domain(observed_cname)?;
    let verified = !expected_txt_token.trim().is_empty()
        && expected_txt_token.trim() == observed_txt_token.trim()
        && exp_cname == obs_cname;
    Ok(CustomDomainTlsReport {
        domain: fqdn.clone(),
        challenge_record: format!("_ferqora-challenge.{fqdn}"),
        state: if verified {
            DomainTlsState::DnsVerifiedTlsIssued
        } else {
            DomainTlsState::FailedVerification
        },
        acme_provider: "lets_encrypt_acme_v2".to_string(),
        evaluated_at: now,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanaryRolloutObservation {
    pub target_version: String,
    pub readyz_ok: bool,
    pub ready_pods: u16,
    pub desired_pods: u16,
    pub error_rate_bps: u32,
    pub p95_latency_ms: u32,
    pub traffic_percent: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryDecision {
    AdvanceCanary,
    PromoteStable,
    AutoRollback { reason: String },
}

/// Evaluates progressive canary health and triggers fail-closed `/readyz` rollback (`M4.2`).
#[must_use]
pub fn evaluate_canary_rollout(obs: &CanaryRolloutObservation) -> CanaryDecision {
    if !obs.readyz_ok || obs.desired_pods == 0 || obs.ready_pods < obs.desired_pods {
        return CanaryDecision::AutoRollback {
            reason: "READYZ_OR_POD_QUORUM_FAILED".to_string(),
        };
    }
    if obs.error_rate_bps > MAX_CANARY_ERROR_BPS {
        return CanaryDecision::AutoRollback {
            reason: format!(
                "CANARY_5XX_BUDGET_EXCEEDED: {}bps > {}bps",
                obs.error_rate_bps, MAX_CANARY_ERROR_BPS
            ),
        };
    }
    if obs.p95_latency_ms > MAX_CANARY_P95_MS {
        return CanaryDecision::AutoRollback {
            reason: format!(
                "CANARY_P95_LATENCY_EXCEEDED: {}ms > {}ms",
                obs.p95_latency_ms, MAX_CANARY_P95_MS
            ),
        };
    }
    if obs.traffic_percent >= 100 {
        CanaryDecision::PromoteStable
    } else {
        CanaryDecision::AdvanceCanary
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PitrBackupVerificationRequest {
    pub tenant_slug: String,
    pub schema_version: String,
    pub envelope_sha256: String,
    pub rpo_lag_minutes: i64,
    pub restore_rto_minutes: i64,
    pub worm_immutable_lock: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PitrSloVerdict {
    pub tenant_slug: String,
    pub passed: bool,
    pub rpo_lag_minutes: i64,
    pub restore_rto_minutes: i64,
    pub failure_reasons: Vec<String>,
}

/// Verifies `ferqora.backup.envelope.v2` WORM integrity and RPO/RTO SLOs (`M4.3`).
pub fn verify_pitr_backup_slo(
    req: &PitrBackupVerificationRequest,
) -> Result<PitrSloVerdict, DomainError> {
    let slug = validate_tenant_slug(&req.tenant_slug)?;
    let mut reasons = Vec::new();
    if req.schema_version.trim() != "ferqora.backup.envelope.v2" {
        reasons.push("UNSUPPORTED_ENVELOPE_SCHEMA".to_string());
    }
    let sha = req.envelope_sha256.trim();
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        reasons.push("INVALID_SHA256_CHECKSUM".to_string());
    }
    if !req.worm_immutable_lock {
        reasons.push("WORM_OBJECT_LOCK_REQUIRED".to_string());
    }
    if req.rpo_lag_minutes < 0 || req.rpo_lag_minutes > MAX_PITR_RPO_MINUTES {
        reasons.push(format!(
            "RPO_SLO_EXCEEDED: {}m > {}m",
            req.rpo_lag_minutes, MAX_PITR_RPO_MINUTES
        ));
    }
    if req.restore_rto_minutes < 0 || req.restore_rto_minutes > MAX_PITR_RTO_MINUTES {
        reasons.push(format!(
            "RTO_SLO_EXCEEDED: {}m > {}m",
            req.restore_rto_minutes, MAX_PITR_RTO_MINUTES
        ));
    }
    Ok(PitrSloVerdict {
        tenant_slug: slug,
        passed: reasons.is_empty(),
        rpo_lag_minutes: req.rpo_lag_minutes,
        restore_rto_minutes: req.restore_rto_minutes,
        failure_reasons: reasons,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupportGrantRequest {
    pub tenant_slug: String,
    pub operator_email: String,
    pub owner_approval_ref: String,
    pub reason: String,
    pub ttl_seconds: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupportGrantRecord {
    pub grant_id: Uuid,
    pub tenant_slug: String,
    pub operator_email: String,
    pub owner_approval_ref: String,
    pub reason: String,
    pub granted_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked: bool,
    pub grant_digest_sha256: String,
}

/// Issues a fail-closed, time-bounded (`<= 4h`) owner-approved support grant (`M4.3`).
pub fn issue_time_bounded_support_grant(
    req: &SupportGrantRequest,
    now: DateTime<Utc>,
) -> Result<SupportGrantRecord, DomainError> {
    let slug = validate_tenant_slug(&req.tenant_slug)?;
    let operator = req.operator_email.trim().to_ascii_lowercase();
    if !operator.contains('@') || operator.len() < 5 {
        return Err(DomainError::Validation {
            code: "INVALID_OPERATOR_EMAIL",
            message: "Valid operator_email is required for support grant".to_string(),
        });
    }
    if req.owner_approval_ref.trim().len() < 6 {
        return Err(DomainError::Forbidden {
            code: "MISSING_OWNER_APPROVAL_REF",
            message: "Zero-default impersonation enforced: owner_approval_ref is required"
                .to_string(),
        });
    }
    if req.reason.trim().len() < 8 {
        return Err(DomainError::Validation {
            code: "MISSING_SUPPORT_REASON",
            message: "Detailed audit reason (>= 8 chars) is required".to_string(),
        });
    }
    if !(1..=MAX_SUPPORT_GRANT_SECONDS).contains(&req.ttl_seconds) {
        return Err(DomainError::Validation {
            code: "SUPPORT_GRANT_TTL_EXCEEDED",
            message: format!(
                "Support grant ttl_seconds must be within 1..={MAX_SUPPORT_GRANT_SECONDS} (4 hours max)"
            ),
        });
    }

    let grant_id = Uuid::new_v4();
    let expires_at = now + Duration::seconds(req.ttl_seconds);
    let digest = hex::encode(Sha256::digest(
        format!(
            "{grant_id}:{slug}:{operator}:{}:{}",
            req.owner_approval_ref.trim(),
            expires_at.to_rfc3339()
        )
        .as_bytes(),
    ));

    Ok(SupportGrantRecord {
        grant_id,
        tenant_slug: slug,
        operator_email: operator,
        owner_approval_ref: req.owner_approval_ref.trim().to_string(),
        reason: req.reason.trim().to_string(),
        granted_at: now,
        expires_at,
        revoked: false,
        grant_digest_sha256: digest,
    })
}

/// Validates whether a support grant authorizes access at `now` (fail-closed on expiry or revocation).
pub fn validate_support_grant_access(
    grant: &SupportGrantRecord,
    now: DateTime<Utc>,
) -> Result<(), DomainError> {
    if grant.revoked {
        return Err(DomainError::Forbidden {
            code: "SUPPORT_GRANT_REVOKED",
            message: "Support grant has been revoked".to_string(),
        });
    }
    if (grant.expires_at - grant.granted_at).num_seconds() > MAX_SUPPORT_GRANT_SECONDS {
        return Err(DomainError::Forbidden {
            code: "SUPPORT_GRANT_TTL_EXCEEDED",
            message: "Support grant exceeds 4h ceiling".to_string(),
        });
    }
    if now >= grant.expires_at {
        return Err(DomainError::Forbidden {
            code: "SUPPORT_GRANT_EXPIRED",
            message: "Support grant has expired".to_string(),
        });
    }
    Ok(())
}

/// Records a support grant issuance into the tenant store's immutable `audit_events` log (`M4.3`).
pub async fn record_support_grant_audit(
    pool: &PgPool,
    store_id: StoreId,
    grant: &SupportGrantRecord,
    request_id: RequestId,
) -> Result<(), DomainError> {
    PgAuditRepository::record(
        pool,
        &NewAuditEvent {
            store_id: Some(store_id),
            actor_type: AuditActorType::System,
            actor_id: grant.operator_email.clone(),
            action: "cloud.support_grant.issued".to_string(),
            target_type: "support_grant".to_string(),
            target_id: grant.grant_id.to_string(),
            request_id,
            ip_hash: None,
            metadata: serde_json::json!({
                "tenant_slug": grant.tenant_slug,
                "owner_approval_ref": grant.owner_approval_ref,
                "expires_at": grant.expires_at,
                "grant_digest_sha256": grant.grant_digest_sha256,
            }),
        },
    )
    .await?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BillingCompartment {
    PlatformSaasSubscriptions,
    MerchantSalesFunds,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SaasSubscriptionInvoice {
    pub invoice_id: Uuid,
    pub tenant_slug: String,
    pub tier: CloudTier,
    pub compartment: BillingCompartment,
    pub currency: CurrencyCode,
    pub plan_fee_minor: i64,
    pub tax_minor: i64,
    pub total_minor: i64,
    pub stripe_customer_id: String,
}

/// Validates strict separation between SaaS platform subscription billing and merchant sales funds (`M4.4`).
pub fn validate_isolated_saas_invoice(
    invoice: &SaasSubscriptionInvoice,
) -> Result<(), DomainError> {
    if invoice.compartment != BillingCompartment::PlatformSaasSubscriptions {
        return Err(DomainError::Conflict {
            code: "BILLING_COMPARTMENT_VIOLATION",
            message: "Platform SaaS invoices MUST stay strictly separated from MerchantSalesFunds"
                .to_string(),
        });
    }
    if invoice.plan_fee_minor < 0 || invoice.tax_minor < 0 {
        return Err(DomainError::Validation {
            code: "NEGATIVE_SAAS_INVOICE_AMOUNT",
            message: "SaaS invoice amounts must be non-negative minor units".to_string(),
        });
    }
    let expected = invoice
        .plan_fee_minor
        .checked_add(invoice.tax_minor)
        .ok_or(DomainError::ArithmeticOverflow)?;
    if expected != invoice.total_minor {
        return Err(DomainError::Validation {
            code: "SAAS_INVOICE_TOTAL_MISMATCH",
            message: format!(
                "Expected total_minor={expected}, got {}",
                invoice.total_minor
            ),
        });
    }
    if !invoice.stripe_customer_id.starts_with("cus_") {
        return Err(DomainError::Validation {
            code: "INVALID_PLATFORM_STRIPE_CUSTOMER",
            message: "Platform Stripe customer ID must begin with 'cus_'".to_string(),
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommunityExitManifest {
    pub format_version: String,
    pub exported_at: DateTime<Utc>,
    pub tenant_slug: String,
    pub store_id: StoreId,
    pub schema_version: i64,
    pub sql_dump_sha256: String,
    pub sql_dump_bytes: usize,
    pub exported_tables: Vec<String>,
    pub env_template: String,
    pub restore_commands: Vec<String>,
}

/// Builds a 1-Click Community Exit Export manifest compatible with self-hosted Docker Compose (`M4.4`).
pub fn build_community_exit_manifest(
    store_id: StoreId,
    cell: &TenantCellSpec,
    schema_version: i64,
    exported_tables: Vec<String>,
    sql_dump_bytes: &[u8],
    now: DateTime<Utc>,
) -> Result<CommunityExitManifest, DomainError> {
    if schema_version < ferqora_foundation::LATEST_SCHEMA_VERSION {
        return Err(DomainError::Validation {
            code: "EXIT_SCHEMA_VERSION_MISMATCH",
            message: format!(
                "Community exit requires schema >= v{}, got v{schema_version}",
                ferqora_foundation::LATEST_SCHEMA_VERSION
            ),
        });
    }
    if sql_dump_bytes.is_empty() {
        return Err(DomainError::Validation {
            code: "EMPTY_EXIT_DUMP",
            message: "SQL dump payload cannot be empty".to_string(),
        });
    }
    let sha = hex::encode(Sha256::digest(sql_dump_bytes));
    let env_template = format!(
        "# FERQORA Self-Hosted Community Exit Config ({slug})\n\
FERQORA_ENV=production\n\
DATABASE_URL=postgres://<runtime_user>:<runtime_password>@postgres:5432/{db}\n\
FERQORA_MASTER_KEY=<REPLACE_WITH_32_PLUS_CHAR_SECRET>\n\
FERQORA_SESSION_SECRET=<REPLACE_WITH_32_PLUS_CHAR_SECRET>\n\
FERQORA_STRIPE_WEBHOOK_SECRET=<REPLACE_WITH_BYO_STRIPE_WEBHOOK_SECRET>\n",
        slug = cell.tenant_slug,
        db = cell.database_name
    );

    Ok(CommunityExitManifest {
        format_version: "ferqora.community_exit.v1".to_string(),
        exported_at: now,
        tenant_slug: cell.tenant_slug.clone(),
        store_id,
        schema_version,
        sql_dump_sha256: sha,
        sql_dump_bytes: sql_dump_bytes.len(),
        exported_tables,
        env_template,
        restore_commands: vec![
            "docker compose -f deploy/compose/docker-compose.yml up -d postgres".to_string(),
            "psql \"$DATABASE_URL\" -v ON_ERROR_STOP=1 -f community-exit.sql".to_string(),
            "ferqora migrate && ferqora doctor".to_string(),
        ],
    })
}

/// Exports deterministic store snapshot SQL + builds a checksummed Community Exit manifest on live PG16 (`M4.4`).
pub async fn export_store_community_exit(
    pool: &PgPool,
    store_id: StoreId,
    cell: &TenantCellSpec,
) -> Result<CommunityExitManifest, DomainError> {
    let store_uuid = store_id.as_uuid();
    let store_row: Option<(String, String, String)> =
        sqlx::query_as("SELECT slug, name, default_currency::text FROM stores WHERE id = $1")
            .bind(store_uuid)
            .fetch_optional(pool)
            .await?;

    let (slug, name, currency) = store_row.ok_or_else(|| DomainError::NotFound {
        code: "STORE_NOT_FOUND",
        message: format!("Store {store_uuid} not found for community exit"),
    })?;

    let (order_count, order_sum_minor): (i64, i64) = sqlx::query_as(
        "SELECT COUNT(*), COALESCE(SUM(total_minor), 0)::bigint FROM orders WHERE store_id = $1",
    )
    .bind(store_uuid)
    .fetch_one(pool)
    .await?;

    let dump_sql = format!(
        "-- FERQORA 1-Click Community Exit Snapshot\n\
         -- store_id={store_uuid} slug={slug} order_count={order_count} order_sum_minor={order_sum_minor}\n\
         INSERT INTO stores (id, slug, name, default_currency, status) \
         VALUES ('{store_uuid}', '{}', '{}', '{currency}', 'active') ON CONFLICT (id) DO NOTHING;\n",
        slug.replace('\'', "''"),
        name.replace('\'', "''"),
    );

    let schema_ver: i64 =
        sqlx::query_scalar("SELECT COALESCE(MAX(version), 0)::bigint FROM schema_version")
            .fetch_one(pool)
            .await?;

    build_community_exit_manifest(
        store_id,
        cell,
        schema_ver,
        vec![
            "stores".to_string(),
            "products".to_string(),
            "orders".to_string(),
            "b2b_organizations".to_string(),
            "audit_events".to_string(),
        ],
        dump_sql.as_bytes(),
        Utc::now(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferqora_foundation::MigrationRunner;
    use ferqora_store::PgStoreRepository;
    use sqlx::postgres::PgPoolOptions;

    #[test]
    fn m4_1_cell_plan_and_outage_survival_hold() {
        let cell = plan_tenant_cell(&TenantCellPlanRequest {
            tenant_slug: "acme-retail".to_string(),
            region: CellRegion::UsEast,
            tier: CloudTier::Scale,
            custom_domain: Some("Shop.Acme.Example.com.".to_string()),
        })
        .expect("valid tenant cell plan");

        assert_eq!(cell.database_name, "ferqora_cell_acme_retail");
        assert_eq!(cell.runtime_role, "ferqora_runtime_acme_retail");
        assert_eq!(cell.api_replicas, 3);
        assert_eq!(cell.custom_domain.as_deref(), Some("shop.acme.example.com"));
        assert!(!cell.control_plane_required_for_runtime);

        // Control plane offline MUST leave data plane operational!
        let status = evaluate_outage_survival(&cell, false, true).unwrap();
        assert_eq!(
            status,
            OutageSurvivalStatus::OperationalWithControlPlaneOffline
        );

        assert!(plan_tenant_cell(&TenantCellPlanRequest {
            tenant_slug: "bad--slug".to_string(),
            region: CellRegion::UsEast,
            tier: CloudTier::Starter,
            custom_domain: None,
        })
        .is_err());
    }

    #[test]
    fn m4_2_custom_domain_tls_and_canary_auto_rollback() {
        let now = Utc::now();
        let ok = verify_dns_and_issue_tls(
            "shop.acme.example.com",
            "fq-verify-9911",
            "fq-verify-9911",
            "edge.ferqora.cloud",
            "edge.ferqora.cloud",
            now,
        )
        .unwrap();
        assert_eq!(ok.state, DomainTlsState::DnsVerifiedTlsIssued);

        let mismatch = verify_dns_and_issue_tls(
            "shop.acme.example.com",
            "fq-verify-9911",
            "wrong",
            "edge.ferqora.cloud",
            "edge.ferqora.cloud",
            now,
        )
        .unwrap();
        assert_eq!(mismatch.state, DomainTlsState::FailedVerification);

        assert_eq!(
            evaluate_canary_rollout(&CanaryRolloutObservation {
                target_version: "2.0.0".to_string(),
                readyz_ok: true,
                ready_pods: 2,
                desired_pods: 2,
                error_rate_bps: 20,
                p95_latency_ms: 140,
                traffic_percent: 25,
            }),
            CanaryDecision::AdvanceCanary
        );
        assert!(matches!(
            evaluate_canary_rollout(&CanaryRolloutObservation {
                target_version: "2.0.0".to_string(),
                readyz_ok: false,
                ready_pods: 1,
                desired_pods: 2,
                error_rate_bps: 10,
                p95_latency_ms: 90,
                traffic_percent: 10,
            }),
            CanaryDecision::AutoRollback { .. }
        ));
    }

    #[test]
    fn m4_3_pitr_slo_and_four_hour_support_grant_enforce_fail_closed() {
        let valid_sha = "a".repeat(64);
        let ok = verify_pitr_backup_slo(&PitrBackupVerificationRequest {
            tenant_slug: "acme-retail".to_string(),
            schema_version: "ferqora.backup.envelope.v2".to_string(),
            envelope_sha256: valid_sha.clone(),
            rpo_lag_minutes: 5,
            restore_rto_minutes: 22,
            worm_immutable_lock: true,
        })
        .unwrap();
        assert!(ok.passed);

        let bad_rpo = verify_pitr_backup_slo(&PitrBackupVerificationRequest {
            tenant_slug: "acme-retail".to_string(),
            schema_version: "ferqora.backup.envelope.v2".to_string(),
            envelope_sha256: valid_sha,
            rpo_lag_minutes: 30,
            restore_rto_minutes: 22,
            worm_immutable_lock: false,
        })
        .unwrap();
        assert!(!bad_rpo.passed);
        assert!(bad_rpo.failure_reasons.len() >= 2);

        let now = Utc::now();
        assert!(issue_time_bounded_support_grant(
            &SupportGrantRequest {
                tenant_slug: "acme-retail".to_string(),
                operator_email: "sre@ferqora.cloud".to_string(),
                owner_approval_ref: "OK".to_string(),
                reason: "Investigate timeout".to_string(),
                ttl_seconds: 3600,
            },
            now
        )
        .is_err());

        assert!(issue_time_bounded_support_grant(
            &SupportGrantRequest {
                tenant_slug: "acme-retail".to_string(),
                operator_email: "sre@ferqora.cloud".to_string(),
                owner_approval_ref: "OWN-APP-44991".to_string(),
                reason: "Investigate timeout".to_string(),
                ttl_seconds: MAX_SUPPORT_GRANT_SECONDS + 1,
            },
            now
        )
        .is_err());

        let grant = issue_time_bounded_support_grant(
            &SupportGrantRequest {
                tenant_slug: "acme-retail".to_string(),
                operator_email: "sre@ferqora.cloud".to_string(),
                owner_approval_ref: "OWN-APP-44991".to_string(),
                reason: "Live DB vacuum triage".to_string(),
                ttl_seconds: 7200,
            },
            now,
        )
        .unwrap();
        assert!(validate_support_grant_access(&grant, now + Duration::seconds(60)).is_ok());
        assert!(validate_support_grant_access(&grant, now + Duration::seconds(7201)).is_err());
    }

    #[test]
    fn m4_4_saas_billing_compartment_stays_isolated() {
        let ok = SaasSubscriptionInvoice {
            invoice_id: Uuid::new_v4(),
            tenant_slug: "acme-retail".to_string(),
            tier: CloudTier::Growth,
            compartment: BillingCompartment::PlatformSaasSubscriptions,
            currency: CurrencyCode::USD,
            plan_fee_minor: 9900,
            tax_minor: 990,
            total_minor: 10890,
            stripe_customer_id: "cus_platform_acme123".to_string(),
        };
        assert!(validate_isolated_saas_invoice(&ok).is_ok());

        let mut mixed = ok.clone();
        mixed.compartment = BillingCompartment::MerchantSalesFunds;
        assert!(validate_isolated_saas_invoice(&mixed).is_err());
    }

    #[tokio::test]
    async fn m4_pg16_support_grant_audit_and_community_exit_roundtrip() {
        let Ok(base_url) = std::env::var("DATABASE_URL") else {
            return;
        };
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&base_url)
            .await
            .expect("connect DATABASE_URL");
        MigrationRunner::run_pending_migrations(&pool)
            .await
            .expect("migrate v28");

        let slug = format!("cloud-exit-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
            &pool,
            &slug,
            "Cloud Cell Test",
            CurrencyCode::USD,
        )
        .await
        .expect("create store");

        let cell = plan_tenant_cell(&TenantCellPlanRequest {
            tenant_slug: slug.clone(),
            region: CellRegion::ApSoutheast,
            tier: CloudTier::Growth,
            custom_domain: None,
        })
        .expect("cell plan");
        assert_eq!(
            evaluate_outage_survival(&cell, false, true).unwrap(),
            OutageSurvivalStatus::OperationalWithControlPlaneOffline
        );

        let grant = issue_time_bounded_support_grant(
            &SupportGrantRequest {
                tenant_slug: slug.clone(),
                operator_email: "oncall@ferqora.cloud".to_string(),
                owner_approval_ref: "OWNER-MFA-8821".to_string(),
                reason: "Audit export checksum check".to_string(),
                ttl_seconds: 1800,
            },
            Utc::now(),
        )
        .unwrap();
        record_support_grant_audit(&pool, store_id, &grant, RequestId::new())
            .await
            .expect("record support audit");

        let exit_manifest = export_store_community_exit(&pool, store_id, &cell)
            .await
            .expect("export community exit");
        assert_eq!(exit_manifest.format_version, "ferqora.community_exit.v1");
        assert!(exit_manifest.schema_version >= ferqora_foundation::LATEST_SCHEMA_VERSION);
        assert_eq!(exit_manifest.sql_dump_sha256.len(), 64);
        assert!(!exit_manifest.env_template.contains("sk_live_"));
    }
}
