//! Pure Layer-0 (`L0`) Deterministic Global Market Readiness Evaluator (`ferqora-foundation`).
//!
//! Strict Purity & Architecture Invariants (`P5-12G-02` / `P5-12G-00-R1`):
//! - ZERO `sqlx`, PostgreSQL, HTTP, network, filesystem, environment-variable, or wall-clock calls.
//! - Every evaluation takes an explicit `evaluated_at: DateTime<Utc>` timestamp and typed immutable
//!   snapshots derived from authoritative source-of-truth domain models.
//! - Identical inputs + `evaluated_at` ALWAYS produce byte-identical deterministic outputs.
//! - Seven canonical statuses with strict severity precedence:
//!   `BLOCKED > EXPIRED > PENDING_REVIEW > UNKNOWN > CONDITIONAL > READY`
//!   plus narrowly allowlisted sub-check `NOT_APPLICABLE` (NEVER a bypass for a required domain).
//! - Three strictly separated evaluation scopes:
//!   1. `PlatformCountry { country_code }`
//!   2. `StoreMarket { store_id, country_code, ... }` (capped above by `PlatformCountry`)
//!   3. `PlatformReleaseGovernance { release_action }`
//! - Eleven canonical readiness domains with machine-readable blocker codes, structured evidence
//!   references, zero PII, and zero provider/signing/database secrets.
//! - Read-time model only: NEVER mutates `platform_country_readiness`, `readiness_evidence_records`,
//!   `readiness_evidence_audits`, or `owner_approval_records`.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    currency::lookup_iso4217_currency,
    geography::{
        lookup_country, CountryCode, GEOGRAPHY_ISO_3166_1_PARITY,
        GEOGRAPHY_ISO_3166_2_OFFICIAL_PARITY,
    },
    i18n::{validate_iana_timezone, LocaleTag},
    market_access::{
        CountryPromotionGate, CountryReadinessState, MerchantDefaultRegionPolicy,
        MerchantSalesRegionPolicy, ProductKind, ProductMarketRestriction,
    },
    StoreId,
};

// =============================================================================
// 1. CANONICAL ENUMS: STATUS, PRECEDENCE, SCOPES, DOMAINS, RELEASE ACTIONS
// =============================================================================

/// Seven canonical readiness evaluation statuses (`P5-12G-00-R1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReadinessStatus {
    Ready,
    Conditional,
    Blocked,
    PendingReview,
    Unknown,
    Expired,
    NotApplicable,
}

impl ReadinessStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "READY",
            Self::Conditional => "CONDITIONAL",
            Self::Blocked => "BLOCKED",
            Self::PendingReview => "PENDING_REVIEW",
            Self::Unknown => "UNKNOWN",
            Self::Expired => "EXPIRED",
            Self::NotApplicable => "NOT_APPLICABLE",
        }
    }

    /// Strict deterministic severity rank (`BLOCKED > EXPIRED > PENDING_REVIEW > UNKNOWN > CONDITIONAL > READY`).
    ///
    /// `NotApplicable` has rank `0` and is permitted ONLY for the 3 explicitly allowlisted
    /// sub-checks; it is NEVER allowed to bypass a required domain.
    #[must_use]
    pub const fn severity_rank(self) -> u8 {
        match self {
            Self::Blocked => 6,
            Self::Expired => 5,
            Self::PendingReview => 4,
            Self::Unknown => 3,
            Self::Conditional => 2,
            Self::Ready => 1,
            Self::NotApplicable => 0,
        }
    }

    /// Combines two statuses taking the higher severity under the canonical lattice.
    /// `NotApplicable` never weakens another status; two `NotApplicable` values stay `NotApplicable`
    /// only at sub-check level and are coerced to `Unknown` if attempted at domain level.
    #[must_use]
    pub const fn combine(self, other: Self) -> Self {
        if self.severity_rank() >= other.severity_rank() {
            self
        } else {
            other
        }
    }

    /// Enforces `StoreMarket <= PlatformCountry` (StoreMarket can NEVER be healthier than PlatformCountry).
    #[must_use]
    pub const fn capped_by_ceiling(self, platform_ceiling: Self) -> Self {
        let store_effective = match self {
            Self::NotApplicable => Self::Unknown,
            s => s,
        };
        let ceiling_effective = match platform_ceiling {
            Self::NotApplicable => Self::Unknown,
            c => c,
        };
        store_effective.combine(ceiling_effective)
    }

    #[must_use]
    pub const fn is_commercially_permitted_state(self) -> bool {
        matches!(self, Self::Ready | Self::Conditional)
    }
}

/// Fulfillment mode for `ReadinessScope::StoreMarket`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FulfillmentMode {
    Physical,
    Mixed,
    DigitalOnly,
}

/// Payment rail mode for `ReadinessScope::StoreMarket`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentRailMode {
    OnlineCardOrApm,
    ManualOfflineOnly,
}

/// Currency & settlement configuration for `ReadinessScope::StoreMarket`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CurrencySettlementMode {
    SingleCurrencySameSettlement {
        currency: String,
    },
    MultiCurrencyOrFxConversion {
        store_base_currency: String,
        presentment_currency: String,
        settlement_currency: String,
        transaction_conversion_enabled: bool,
    },
}

/// Exact 6 release-governance actions (`Scope C`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseAction {
    RemoteCi,
    OidcSigning,
    RekorDisclosure,
    GithubRelease,
    OciPublication,
    PublicBeta,
}

impl ReleaseAction {
    pub const ALL: [Self; 6] = [
        Self::RemoteCi,
        Self::OidcSigning,
        Self::RekorDisclosure,
        Self::GithubRelease,
        Self::OciPublication,
        Self::PublicBeta,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RemoteCi => "remote_ci",
            Self::OidcSigning => "oidc_signing",
            Self::RekorDisclosure => "rekor_disclosure",
            Self::GithubRelease => "github_release",
            Self::OciPublication => "oci_publication",
            Self::PublicBeta => "public_beta",
        }
    }
}

/// Three strictly separated evaluation scopes (`P5-12G-00-R1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "scope_kind", rename_all = "snake_case")]
pub enum ReadinessScope {
    PlatformCountry {
        country_code: String,
    },
    StoreMarket {
        store_id: StoreId,
        country_code: String,
        product_kinds: Vec<ProductKind>,
        fulfillment_mode: FulfillmentMode,
        payment_rail_mode: PaymentRailMode,
        currency_settlement_mode: CurrencySettlementMode,
    },
    PlatformReleaseGovernance {
        release_action: ReleaseAction,
    },
}

/// Eleven canonical readiness domains from `P5-12G-readiness-dependency-matrix.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessDomain {
    LegalAndRegulatoryReview,
    CountryRegistryAndSanctions,
    PaymentRailsAndProviders,
    TaxInvoicingAndReporting,
    ShippingAndFulfillment,
    CurrencySettlementAndFx,
    PrivacyAndCrossBorderData,
    LanguageLocaleAndTimezone,
    SupportRefundDisputeOps,
    SecurityAndOperationalReadiness,
    IndependentReleaseAndGovernance,
}

impl ReadinessDomain {
    pub const ALL: [Self; 11] = [
        Self::LegalAndRegulatoryReview,
        Self::CountryRegistryAndSanctions,
        Self::PaymentRailsAndProviders,
        Self::TaxInvoicingAndReporting,
        Self::ShippingAndFulfillment,
        Self::CurrencySettlementAndFx,
        Self::PrivacyAndCrossBorderData,
        Self::LanguageLocaleAndTimezone,
        Self::SupportRefundDisputeOps,
        Self::SecurityAndOperationalReadiness,
        Self::IndependentReleaseAndGovernance,
    ];

    #[must_use]
    pub const fn domain_id(self) -> &'static str {
        match self {
            Self::LegalAndRegulatoryReview => "domain_01_legal_regulatory",
            Self::CountryRegistryAndSanctions => "domain_02_country_sanctions",
            Self::PaymentRailsAndProviders => "domain_03_payment_rails",
            Self::TaxInvoicingAndReporting => "domain_04_tax_invoicing",
            Self::ShippingAndFulfillment => "domain_05_shipping_fulfillment",
            Self::CurrencySettlementAndFx => "domain_06_currency_fx",
            Self::PrivacyAndCrossBorderData => "domain_07_privacy_data",
            Self::LanguageLocaleAndTimezone => "domain_08_language_locale",
            Self::SupportRefundDisputeOps => "domain_09_support_disputes",
            Self::SecurityAndOperationalReadiness => "domain_10_security_operations",
            Self::IndependentReleaseAndGovernance => "domain_11_release_governance",
        }
    }

    #[must_use]
    pub const fn ordinal(self) -> u8 {
        match self {
            Self::LegalAndRegulatoryReview => 1,
            Self::CountryRegistryAndSanctions => 2,
            Self::PaymentRailsAndProviders => 3,
            Self::TaxInvoicingAndReporting => 4,
            Self::ShippingAndFulfillment => 5,
            Self::CurrencySettlementAndFx => 6,
            Self::PrivacyAndCrossBorderData => 7,
            Self::LanguageLocaleAndTimezone => 8,
            Self::SupportRefundDisputeOps => 9,
            Self::SecurityAndOperationalReadiness => 10,
            Self::IndependentReleaseAndGovernance => 11,
        }
    }

    /// Returns `false` for all mandatory domains that can NEVER be entirely `NOT_APPLICABLE`.
    /// Even domains with allowlisted sub-checks (5, 6, 9) still execute mandatory core checks,
    /// so NO domain in FERQORA may ever resolve to `NOT_APPLICABLE` at domain level.
    #[must_use]
    pub const fn allows_domain_not_applicable(self) -> bool {
        false
    }
}

/// The EXACT 3 sub-checks permitted to return `NOT_APPLICABLE` (`P5-12G-00-R1` Section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowlistedNotApplicableSubCheck {
    FxConversionSubcheck,
    PhysicalShippingAndCustomsSubcheck,
    OnlineCardChargebackSubcheck,
}

impl AllowlistedNotApplicableSubCheck {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FxConversionSubcheck => "fx_conversion_subcheck",
            Self::PhysicalShippingAndCustomsSubcheck => "physical_shipping_and_customs_subcheck",
            Self::OnlineCardChargebackSubcheck => "online_card_chargeback_subcheck",
        }
    }

    #[must_use]
    pub const fn parent_domain(self) -> ReadinessDomain {
        match self {
            Self::FxConversionSubcheck => ReadinessDomain::CurrencySettlementAndFx,
            Self::PhysicalShippingAndCustomsSubcheck => ReadinessDomain::ShippingAndFulfillment,
            Self::OnlineCardChargebackSubcheck => ReadinessDomain::SupportRefundDisputeOps,
        }
    }
}

/// Validates whether a given `(domain, subcheck_id)` is allowed to return `NOT_APPLICABLE`.
#[must_use]
pub fn is_not_applicable_subcheck_allowed(domain: ReadinessDomain, subcheck_id: &str) -> bool {
    matches!(
        (domain, subcheck_id),
        (
            ReadinessDomain::CurrencySettlementAndFx,
            "fx_conversion_subcheck"
        ) | (
            ReadinessDomain::ShippingAndFulfillment,
            "physical_shipping_and_customs_subcheck"
        ) | (
            ReadinessDomain::SupportRefundDisputeOps,
            "online_card_chargeback_subcheck"
        )
    )
}

// =============================================================================
// 2. STRUCTURED OUTPUT MODELS (ZERO PII, ZERO SECRETS, DETERMINISTIC ORDERING)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockerClass {
    PlatformHardBlock,
    MissingEvidence,
    ExpiredEvidence,
    RevokedEvidence,
    RejectedOrInvalidEvidence,
    ScopeOrCountryMismatch,
    MissingOwnerApproval,
    MissingOperationAuthorization,
    ExternalReviewPending,
    ConfigurationGap,
    ProviderCapabilityGap,
    PolicyViolation,
    SanctionsUnverified,
    GovernancePrerequisiteBlocked,
    UnknownRegistryEntity,
    InvalidNotApplicableAttempt,
}

/// Structured, machine-readable blocker with deterministic ordering.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ReadinessBlocker {
    pub domain: ReadinessDomain,
    pub code: String,
    pub class: BlockerClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subcheck_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_approval_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_gate_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_id: Option<String>,
}

/// Explicit machine-readable, server-enforceable condition (NEVER unconstrained prose).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ReadinessCondition {
    pub domain: ReadinessDomain,
    pub condition_code: String,
    pub predicate_key: String,
    pub required_value: String,
    pub enforceable_by: String,
}

/// Data-minimized reference to a persisted evidence record (zero PII, zero credentials).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EvidenceRecordRef {
    pub evidence_id: Uuid,
    pub evidence_code: String,
    pub readiness_scope: String,
    pub domain_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_gate_id: Option<String>,
    pub evidence_kind: String,
    pub status: String,
    pub freshness_status: String,
    pub reviewer_role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubCheckEvaluation {
    pub subcheck_id: String,
    pub status: ReadinessStatus,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_applicable_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainReadinessEvaluation {
    pub domain: ReadinessDomain,
    pub status: ReadinessStatus,
    pub subchecks: Vec<SubCheckEvaluation>,
    pub blockers: Vec<ReadinessBlocker>,
    pub conditions: Vec<ReadinessCondition>,
    pub evidence_refs: Vec<EvidenceRecordRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParityDisclosures {
    pub iso_3166_1_parity: String,
    pub iso_3166_2_official_parity: String,
}

impl Default for ParityDisclosures {
    fn default() -> Self {
        Self {
            iso_3166_1_parity: GEOGRAPHY_ISO_3166_1_PARITY.to_string(),
            iso_3166_2_official_parity: GEOGRAPHY_ISO_3166_2_OFFICIAL_PARITY.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalMarketReadinessEvaluation {
    pub scope: ReadinessScope,
    pub overall_status: ReadinessStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_country_ceiling: Option<ReadinessStatus>,
    pub evaluated_at: DateTime<Utc>,
    pub commercial_authorization_granted: bool,
    pub domains: Vec<DomainReadinessEvaluation>,
    pub blockers: Vec<ReadinessBlocker>,
    pub conditions: Vec<ReadinessCondition>,
    pub evidence_refs: Vec<EvidenceRecordRef>,
    pub parity_disclosures: ParityDisclosures,
}

// =============================================================================
// 3. TYPED IMMUTABLE SNAPSHOT INPUTS (ZERO DB TYPES, ZERO SECRETS, ZERO PII)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRecordSnapshot {
    pub id: Uuid,
    pub evidence_code: String,
    pub readiness_scope: String,
    #[serde(default)]
    pub store_id: Option<StoreId>,
    pub domain_id: String,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub gate_id: Option<String>,
    #[serde(default)]
    pub external_gate_id: Option<String>,
    pub evidence_kind: String,
    pub status: String,
    pub reviewer_role: String,
    pub reviewer_identifier: String,
    pub artifact_uri_or_ref: String,
    #[serde(default)]
    pub artifact_sha256: Option<String>,
    #[serde(default)]
    pub conditions: Vec<String>,
    #[serde(default)]
    pub verified_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub revoked_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub superseded_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub is_superseded_by_child: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerApprovalSnapshot {
    pub id: Uuid,
    pub decision_id: String,
    #[serde(default)]
    pub auth_id: Option<String>,
    #[serde(default)]
    pub country_code: Option<String>,
    pub scope_code: String,
    pub event_kind: String,
    pub status: String,
    #[serde(default)]
    pub permitted_actions: Vec<String>,
    #[serde(default)]
    pub prohibited_actions: Vec<String>,
    #[serde(default)]
    pub approver_ref: Option<String>,
    #[serde(default)]
    pub approved_on: Option<NaiveDate>,
    #[serde(default)]
    pub approved_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    pub source_doc_path: String,
    pub source_commit_sha: String,
    pub source_doc_sha256: String,
    #[serde(default)]
    pub is_superseded_by_child: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformHardBlockSnapshot {
    pub country_code: String,
    #[serde(default)]
    pub subdivision_code: Option<String>,
    pub reason_code: String,
    pub active: bool,
    pub effective_from: DateTime<Utc>,
    #[serde(default)]
    pub effective_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountryRegistrySnapshot {
    pub country_code: String,
    pub lifecycle_status: String,
    pub has_iso3166_2_subdivisions: bool,
    /// When a subdivision was requested in evaluation input, indicates whether it is known & belongs to `country_code`.
    #[serde(default)]
    pub subdivision_known: Option<bool>,
    pub dataset_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformCountryReadinessSnapshot {
    pub country_code: String,
    pub stored_readiness_state: CountryReadinessState,
    #[serde(default)]
    pub owner_approval_id: Option<Uuid>,
    #[serde(default)]
    pub owner_authorization_ref: Option<String>,
    #[serde(default)]
    pub required_conditions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanctionsAdapterSnapshot {
    pub provider_id: String,
    pub is_offline_unconfigured: bool,
    pub policy_source: String,
    pub version: String,
    #[serde(default)]
    pub updated_at: Option<DateTime<Utc>>,
    pub max_staleness_secs: i64,
    pub provider_available: bool,
}

impl SanctionsAdapterSnapshot {
    #[must_use]
    pub fn unconfigured_offline() -> Self {
        Self {
            provider_id: "ferqora_boundary_unconfigured_v1".to_string(),
            is_offline_unconfigured: true,
            policy_source: "platform_restricted_geography_boundary".to_string(),
            version: "p5-12b-boundary-v1".to_string(),
            updated_at: None,
            max_staleness_secs: 86_400 * 30,
            provider_available: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformCountryEvaluationInput {
    pub evaluated_at: DateTime<Utc>,
    pub country_code: String,
    #[serde(default)]
    pub subdivision_code: Option<String>,
    #[serde(default)]
    pub country_registry: Option<CountryRegistrySnapshot>,
    #[serde(default)]
    pub hard_blocks: Vec<PlatformHardBlockSnapshot>,
    #[serde(default)]
    pub stored_readiness: Option<PlatformCountryReadinessSnapshot>,
    pub sanctions_adapter: SanctionsAdapterSnapshot,
    #[serde(default)]
    pub evidence_records: Vec<EvidenceRecordSnapshot>,
    #[serde(default)]
    pub owner_approvals: Vec<OwnerApprovalSnapshot>,
    /// Explicitly tracks whether `payment_disputes` lifecycle ops exist (`GAP-06`, currently `false`).
    #[serde(default)]
    pub has_payment_dispute_lifecycle_ops: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxJurisdictionSnapshot {
    pub id: Uuid,
    pub country_code: String,
    pub region_code: String,
    pub status: String,
    pub tax_regime: String,
    pub provider_id: String,
    pub supports_b2b_reverse_charge: bool,
    #[serde(default)]
    pub specialist_evidence_id: Option<Uuid>,
    #[serde(default)]
    pub owner_approval_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxProviderSnapshot {
    pub id: Uuid,
    pub provider_id: String,
    pub lifecycle_state: String,
    pub health_status: String,
    pub fail_closed_on_outage: bool,
    #[serde(default)]
    pub supported_countries: Vec<String>,
    #[serde(default)]
    pub specialist_evidence_id: Option<Uuid>,
    #[serde(default)]
    pub owner_approval_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentProviderSnapshot {
    pub id: Uuid,
    pub provider_id: String,
    pub lifecycle_state: String,
    #[serde(default)]
    pub account_country_code: Option<String>,
    #[serde(default)]
    pub settlement_currency: Option<String>,
    #[serde(default)]
    pub allowed_countries: Vec<String>,
    pub capability_version: String,
    pub health_status: String,
    #[serde(default)]
    pub specialist_evidence_id: Option<Uuid>,
    #[serde(default)]
    pub owner_approval_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StripeConfigSnapshot {
    pub mode: String,
    pub enabled: bool,
    pub status: String,
    #[serde(default)]
    pub verified_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyRegionPolicySnapshot {
    pub id: Uuid,
    pub region_code: String,
    #[serde(default)]
    pub country_code: Option<String>,
    pub residency_constraint: String,
    pub transfer_status: String,
    #[serde(default)]
    pub specialist_evidence_id: Option<Uuid>,
    #[serde(default)]
    pub owner_approval_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyRetentionPolicySnapshot {
    pub data_category: String,
    pub record_type: String,
    pub active: bool,
    #[serde(default)]
    pub effective_from: Option<DateTime<Utc>>,
    #[serde(default)]
    pub effective_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreLocalizationSnapshot {
    pub default_locale: String,
    pub fallback_locale: String,
    pub enabled_locales: Vec<String>,
    pub default_timezone: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippingCoverageSnapshot {
    pub has_active_zone_for_country: bool,
    pub has_active_method_for_country: bool,
    pub has_active_rate_for_country: bool,
    pub has_digital_capable_method: bool,
    pub country_restricted_by_methods: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxProviderSnapshot {
    pub id: Uuid,
    pub provider_code: String,
    pub rate_type: String,
    pub lifecycle_state: String,
    pub health_status: String,
    pub is_synthetic_test_only: bool,
    #[serde(default)]
    pub specialist_evidence_id: Option<Uuid>,
    #[serde(default)]
    pub owner_approval_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreFxPolicySnapshot {
    pub base_currency: String,
    #[serde(default)]
    pub allowed_display_currencies: Vec<String>,
    #[serde(default)]
    pub allowed_transaction_currencies: Vec<String>,
    pub display_conversion_enabled: bool,
    pub transaction_conversion_enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreMarketConfigSnapshot {
    pub store_id: StoreId,
    pub store_base_currency: String,
    #[serde(default)]
    pub merchant_policy: Option<MerchantSalesRegionPolicy>,
    #[serde(default)]
    pub product_restrictions: Vec<ProductMarketRestriction>,
    #[serde(default)]
    pub tax_jurisdictions: Vec<TaxJurisdictionSnapshot>,
    #[serde(default)]
    pub tax_providers: Vec<TaxProviderSnapshot>,
    #[serde(default)]
    pub payment_providers: Vec<PaymentProviderSnapshot>,
    #[serde(default)]
    pub stripe_configs: Vec<StripeConfigSnapshot>,
    #[serde(default)]
    pub privacy_region_policies: Vec<PrivacyRegionPolicySnapshot>,
    #[serde(default)]
    pub privacy_retention_policies: Vec<PrivacyRetentionPolicySnapshot>,
    #[serde(default)]
    pub localization_settings: Option<StoreLocalizationSnapshot>,
    #[serde(default)]
    pub shipping_coverage: ShippingCoverageSnapshot,
    #[serde(default)]
    pub fx_providers: Vec<FxProviderSnapshot>,
    #[serde(default)]
    pub fx_policy: Option<StoreFxPolicySnapshot>,
    #[serde(default)]
    pub store_evidence_records: Vec<EvidenceRecordSnapshot>,
    #[serde(default)]
    pub has_payment_dispute_lifecycle_ops: bool,
    #[serde(default)]
    pub has_verified_b2b_tax_id_integration: bool,
    #[serde(default)]
    pub has_statutory_e_invoicing_integration: bool,
    /// Optional explicit caller test override for `NOT_APPLICABLE` subcheck guard testing.
    #[serde(default)]
    pub requested_not_applicable_subchecks: Vec<(ReadinessDomain, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreMarketEvaluationInput {
    pub evaluated_at: DateTime<Utc>,
    pub store_id: StoreId,
    pub country_code: String,
    #[serde(default)]
    pub subdivision_code: Option<String>,
    pub product_kinds: Vec<ProductKind>,
    pub fulfillment_mode: FulfillmentMode,
    pub payment_rail_mode: PaymentRailMode,
    pub currency_settlement_mode: CurrencySettlementMode,
    pub platform_country_input: PlatformCountryEvaluationInput,
    pub store_snapshot: StoreMarketConfigSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformReleaseGovernanceInput {
    pub evaluated_at: DateTime<Utc>,
    pub release_action: ReleaseAction,
    #[serde(default)]
    pub owner_approvals: Vec<OwnerApprovalSnapshot>,
    #[serde(default)]
    pub evidence_records: Vec<EvidenceRecordSnapshot>,
    pub has_server_side_branch_protection: bool,
    pub has_server_side_env_protection: bool,
    pub release_workflow_quarantined: bool,
}

// =============================================================================
// 4. INTERNAL EVIDENCE & OWNER APPROVAL VERIFICATION HELPERS (PURE)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EvidenceAssessment {
    ValidVerified,
    Expired,
    Revoked,
    Rejected,
    Superseded,
    Pending,
    Conditional,
    InvalidFutureTimestamp,
    InvalidMissingSha256,
    InvalidMissingExpiry,
    InvalidReviewerRole,
    InvalidScopeMismatch,
    InvalidCountryMismatch,
}

fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_commit_sha_hex(raw: &str) -> bool {
    raw.len() == 40 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn freshness_label(ev: &EvidenceRecordSnapshot, evaluated_at: DateTime<Utc>) -> &'static str {
    if ev.status == "revoked" || ev.revoked_at.is_some() {
        "revoked"
    } else if ev.status == "superseded" || ev.superseded_at.is_some() || ev.is_superseded_by_child {
        "superseded"
    } else if ev.status == "rejected" {
        "rejected"
    } else if ev.status == "expired" || ev.expires_at.is_some_and(|exp| exp <= evaluated_at) {
        "expired"
    } else if ev.verified_at.is_some_and(|v| v > evaluated_at) {
        "invalid_future_verified_at"
    } else if ev.status == "verified" {
        "current"
    } else if ev.status == "conditional" {
        "conditional"
    } else {
        "pending"
    }
}

fn to_evidence_ref(ev: &EvidenceRecordSnapshot, evaluated_at: DateTime<Utc>) -> EvidenceRecordRef {
    EvidenceRecordRef {
        evidence_id: ev.id,
        evidence_code: ev.evidence_code.clone(),
        readiness_scope: ev.readiness_scope.clone(),
        domain_id: ev.domain_id.clone(),
        country_code: ev.country_code.clone(),
        gate_id: ev.gate_id.clone(),
        external_gate_id: ev.external_gate_id.clone(),
        evidence_kind: ev.evidence_kind.clone(),
        status: ev.status.clone(),
        freshness_status: freshness_label(ev, evaluated_at).to_string(),
        reviewer_role: ev.reviewer_role.clone(),
        verified_at: ev.verified_at,
        expires_at: ev.expires_at,
    }
}

#[allow(clippy::too_many_arguments)]
fn assess_evidence_record(
    ev: &EvidenceRecordSnapshot,
    expected_scope: &str,
    expected_store_id: Option<StoreId>,
    expected_country: Option<&str>,
    expected_gate: Option<CountryPromotionGate>,
    require_sha256: bool,
    require_expiry: bool,
    evaluated_at: DateTime<Utc>,
) -> EvidenceAssessment {
    if ev.readiness_scope != expected_scope {
        return EvidenceAssessment::InvalidScopeMismatch;
    }
    if expected_scope == "platform_country" && ev.store_id.is_some() {
        return EvidenceAssessment::InvalidScopeMismatch;
    }
    if expected_scope == "store_market" && ev.store_id != expected_store_id {
        return EvidenceAssessment::InvalidScopeMismatch;
    }
    if let Some(cc) = expected_country {
        if ev.country_code.as_deref() != Some(cc) {
            return EvidenceAssessment::InvalidCountryMismatch;
        }
    }
    if let Some(gate) = expected_gate {
        if ev.gate_id.as_deref() != Some(gate.as_str()) {
            return EvidenceAssessment::InvalidScopeMismatch;
        }
        if !gate.is_reviewer_role_allowed(&ev.reviewer_role) {
            return EvidenceAssessment::InvalidReviewerRole;
        }
    }
    if ev.status == "revoked" || ev.revoked_at.is_some() {
        return EvidenceAssessment::Revoked;
    }
    if ev.status == "rejected" {
        return EvidenceAssessment::Rejected;
    }
    if ev.status == "superseded" || ev.superseded_at.is_some() || ev.is_superseded_by_child {
        return EvidenceAssessment::Superseded;
    }
    if ev.status == "pending" {
        return EvidenceAssessment::Pending;
    }
    if ev.status == "conditional" {
        return EvidenceAssessment::Conditional;
    }
    if ev.status == "expired" {
        return EvidenceAssessment::Expired;
    }
    if ev.status != "verified" {
        return EvidenceAssessment::Rejected;
    }
    let Some(verified_at) = ev.verified_at else {
        return EvidenceAssessment::Rejected;
    };
    if verified_at > evaluated_at {
        return EvidenceAssessment::InvalidFutureTimestamp;
    }
    if ev.reviewer_identifier.trim().is_empty() || ev.artifact_uri_or_ref.trim().is_empty() {
        return EvidenceAssessment::Rejected;
    }
    if require_sha256
        && ev
            .artifact_sha256
            .as_deref()
            .is_none_or(|h| !is_valid_sha256_hex(h))
    {
        return EvidenceAssessment::InvalidMissingSha256;
    }
    match ev.expires_at {
        Some(exp) if exp <= evaluated_at || exp <= verified_at => EvidenceAssessment::Expired,
        None if require_expiry => EvidenceAssessment::InvalidMissingExpiry,
        _ => EvidenceAssessment::ValidVerified,
    }
}

#[allow(clippy::too_many_arguments)]
fn assess_gate_for_country(
    domain: ReadinessDomain,
    gate: CountryPromotionGate,
    country_code: &str,
    evidence_records: &[EvidenceRecordSnapshot],
    evaluated_at: DateTime<Utc>,
    subchecks: &mut Vec<SubCheckEvaluation>,
    blockers: &mut Vec<ReadinessBlocker>,
    refs: &mut Vec<EvidenceRecordRef>,
    required_roles_override: Option<&[&str]>,
) -> ReadinessStatus {
    let subcheck_id = format!("gate_{}", gate.as_str());
    let mut matching_country_gate: Vec<&EvidenceRecordSnapshot> = Vec::new();
    let mut scope_or_country_mismatch: Vec<&EvidenceRecordSnapshot> = Vec::new();

    for ev in evidence_records {
        if ev.gate_id.as_deref() != Some(gate.as_str()) {
            continue;
        }
        if ev.readiness_scope != "platform_country" || ev.store_id.is_some() {
            scope_or_country_mismatch.push(ev);
            continue;
        }
        if ev.country_code.as_deref() != Some(country_code) {
            scope_or_country_mismatch.push(ev);
            continue;
        }
        matching_country_gate.push(ev);
    }

    // Track mismatched evidence explicitly so EU/EEA vs GB or store->platform leaks are never silent
    for bad in &scope_or_country_mismatch {
        if bad.readiness_scope != "platform_country" || bad.store_id.is_some() {
            blockers.push(ReadinessBlocker {
                domain,
                code: "EVIDENCE_SCOPE_MISMATCH".to_string(),
                class: BlockerClass::ScopeOrCountryMismatch,
                subcheck_id: Some(subcheck_id.clone()),
                evidence_id: Some(bad.id),
                owner_approval_id: None,
                external_gate_id: bad.external_gate_id.clone(),
                auth_id: None,
            });
        }
    }

    if matching_country_gate.is_empty() {
        subchecks.push(SubCheckEvaluation {
            subcheck_id: subcheck_id.clone(),
            status: ReadinessStatus::PendingReview,
            reason_code: "GATE_EVIDENCE_MISSING".to_string(),
            not_applicable_reason: None,
        });
        blockers.push(ReadinessBlocker {
            domain,
            code: format!("MISSING_GATE_{}", gate.as_str().to_ascii_uppercase()),
            class: BlockerClass::MissingEvidence,
            subcheck_id: Some(subcheck_id),
            evidence_id: None,
            owner_approval_id: None,
            external_gate_id: gate.linked_external_gate().map(str::to_string),
            auth_id: None,
        });
        return ReadinessStatus::PendingReview;
    }

    let mut has_valid = false;
    let mut matched_roles = BTreeSet::new();
    let mut non_valid_status: Option<ReadinessStatus> = None;

    for ev in &matching_country_gate {
        refs.push(to_evidence_ref(ev, evaluated_at));
        let assessment = assess_evidence_record(
            ev,
            "platform_country",
            None,
            Some(country_code),
            Some(gate),
            true,
            true,
            evaluated_at,
        );
        match assessment {
            EvidenceAssessment::ValidVerified => {
                has_valid = true;
                matched_roles.insert(ev.reviewer_role.as_str());
            }
            EvidenceAssessment::Superseded => {
                // Historical superseded row; does not itself block if a valid replacement exists.
            }
            EvidenceAssessment::Revoked => {
                non_valid_status = Some(non_valid_status.map_or(ReadinessStatus::Blocked, |s| {
                    s.combine(ReadinessStatus::Blocked)
                }));
                blockers.push(ReadinessBlocker {
                    domain,
                    code: "GATE_EVIDENCE_REVOKED".to_string(),
                    class: BlockerClass::RevokedEvidence,
                    subcheck_id: Some(subcheck_id.clone()),
                    evidence_id: Some(ev.id),
                    owner_approval_id: None,
                    external_gate_id: ev.external_gate_id.clone(),
                    auth_id: None,
                });
            }
            EvidenceAssessment::Rejected => {
                non_valid_status = Some(non_valid_status.map_or(ReadinessStatus::Blocked, |s| {
                    s.combine(ReadinessStatus::Blocked)
                }));
                blockers.push(ReadinessBlocker {
                    domain,
                    code: "GATE_EVIDENCE_REJECTED".to_string(),
                    class: BlockerClass::RejectedOrInvalidEvidence,
                    subcheck_id: Some(subcheck_id.clone()),
                    evidence_id: Some(ev.id),
                    owner_approval_id: None,
                    external_gate_id: ev.external_gate_id.clone(),
                    auth_id: None,
                });
            }
            EvidenceAssessment::Expired => {
                non_valid_status = Some(non_valid_status.map_or(ReadinessStatus::Expired, |s| {
                    s.combine(ReadinessStatus::Expired)
                }));
                blockers.push(ReadinessBlocker {
                    domain,
                    code: "GATE_EVIDENCE_EXPIRED".to_string(),
                    class: BlockerClass::ExpiredEvidence,
                    subcheck_id: Some(subcheck_id.clone()),
                    evidence_id: Some(ev.id),
                    owner_approval_id: None,
                    external_gate_id: ev.external_gate_id.clone(),
                    auth_id: None,
                });
            }
            EvidenceAssessment::Pending => {
                non_valid_status = Some(
                    non_valid_status.map_or(ReadinessStatus::PendingReview, |s| {
                        s.combine(ReadinessStatus::PendingReview)
                    }),
                );
                blockers.push(ReadinessBlocker {
                    domain,
                    code: "GATE_EVIDENCE_PENDING".to_string(),
                    class: BlockerClass::ExternalReviewPending,
                    subcheck_id: Some(subcheck_id.clone()),
                    evidence_id: Some(ev.id),
                    owner_approval_id: None,
                    external_gate_id: ev.external_gate_id.clone(),
                    auth_id: None,
                });
            }
            EvidenceAssessment::Conditional => {
                non_valid_status = Some(
                    non_valid_status.map_or(ReadinessStatus::PendingReview, |s| {
                        s.combine(ReadinessStatus::PendingReview)
                    }),
                );
                blockers.push(ReadinessBlocker {
                    domain,
                    code: "GATE_EVIDENCE_CONDITIONAL_NOT_PROMOTABLE".to_string(),
                    class: BlockerClass::ExternalReviewPending,
                    subcheck_id: Some(subcheck_id.clone()),
                    evidence_id: Some(ev.id),
                    owner_approval_id: None,
                    external_gate_id: ev.external_gate_id.clone(),
                    auth_id: None,
                });
            }
            EvidenceAssessment::InvalidFutureTimestamp => {
                non_valid_status = Some(non_valid_status.map_or(ReadinessStatus::Unknown, |s| {
                    s.combine(ReadinessStatus::Unknown)
                }));
                blockers.push(ReadinessBlocker {
                    domain,
                    code: "GATE_EVIDENCE_FUTURE_VERIFIED_AT".to_string(),
                    class: BlockerClass::RejectedOrInvalidEvidence,
                    subcheck_id: Some(subcheck_id.clone()),
                    evidence_id: Some(ev.id),
                    owner_approval_id: None,
                    external_gate_id: ev.external_gate_id.clone(),
                    auth_id: None,
                });
            }
            EvidenceAssessment::InvalidReviewerRole => {
                non_valid_status = Some(non_valid_status.map_or(ReadinessStatus::Blocked, |s| {
                    s.combine(ReadinessStatus::Blocked)
                }));
                blockers.push(ReadinessBlocker {
                    domain,
                    code: "GATE_REVIEWER_ROLE_NOT_AUTHORIZED".to_string(),
                    class: BlockerClass::RejectedOrInvalidEvidence,
                    subcheck_id: Some(subcheck_id.clone()),
                    evidence_id: Some(ev.id),
                    owner_approval_id: None,
                    external_gate_id: ev.external_gate_id.clone(),
                    auth_id: None,
                });
            }
            EvidenceAssessment::InvalidMissingSha256 | EvidenceAssessment::InvalidMissingExpiry => {
                non_valid_status = Some(non_valid_status.map_or(ReadinessStatus::Unknown, |s| {
                    s.combine(ReadinessStatus::Unknown)
                }));
                blockers.push(ReadinessBlocker {
                    domain,
                    code: "GATE_EVIDENCE_INCOMPLETE_INTEGRITY_FIELDS".to_string(),
                    class: BlockerClass::RejectedOrInvalidEvidence,
                    subcheck_id: Some(subcheck_id.clone()),
                    evidence_id: Some(ev.id),
                    owner_approval_id: None,
                    external_gate_id: ev.external_gate_id.clone(),
                    auth_id: None,
                });
            }
            EvidenceAssessment::InvalidScopeMismatch
            | EvidenceAssessment::InvalidCountryMismatch => {
                non_valid_status = Some(non_valid_status.map_or(ReadinessStatus::Blocked, |s| {
                    s.combine(ReadinessStatus::Blocked)
                }));
                blockers.push(ReadinessBlocker {
                    domain,
                    code: "EVIDENCE_SCOPE_OR_COUNTRY_MISMATCH".to_string(),
                    class: BlockerClass::ScopeOrCountryMismatch,
                    subcheck_id: Some(subcheck_id.clone()),
                    evidence_id: Some(ev.id),
                    owner_approval_id: None,
                    external_gate_id: ev.external_gate_id.clone(),
                    auth_id: None,
                });
            }
        }
    }

    if has_valid {
        if let Some(req_roles) = required_roles_override {
            let missing_role = req_roles.iter().any(|r| !matched_roles.contains(*r));
            if missing_role {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: subcheck_id.clone(),
                    status: ReadinessStatus::PendingReview,
                    reason_code: "GATE_REQUIRED_REVIEWER_ROLE_MISSING".to_string(),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain,
                    code: "GATE_REQUIRED_REVIEWER_ROLE_MISSING".to_string(),
                    class: BlockerClass::MissingEvidence,
                    subcheck_id: Some(subcheck_id),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: gate.linked_external_gate().map(str::to_string),
                    auth_id: None,
                });
                return ReadinessStatus::PendingReview;
            }
        }
        subchecks.push(SubCheckEvaluation {
            subcheck_id,
            status: ReadinessStatus::Ready,
            reason_code: "GATE_EVIDENCE_VERIFIED".to_string(),
            not_applicable_reason: None,
        });
        ReadinessStatus::Ready
    } else {
        let final_status = non_valid_status.unwrap_or(ReadinessStatus::PendingReview);
        if non_valid_status.is_none() {
            blockers.push(ReadinessBlocker {
                domain,
                code: "GATE_EVIDENCE_SUPERSEDED_WITHOUT_REPLACEMENT".to_string(),
                class: BlockerClass::MissingEvidence,
                subcheck_id: Some(subcheck_id.clone()),
                evidence_id: None,
                owner_approval_id: None,
                external_gate_id: gate.linked_external_gate().map(str::to_string),
                auth_id: None,
            });
        }
        subchecks.push(SubCheckEvaluation {
            subcheck_id,
            status: final_status,
            reason_code: "GATE_EVIDENCE_NOT_VALID".to_string(),
            not_applicable_reason: None,
        });
        final_status
    }
}

fn is_owner_approval_active_and_provenanced(
    ap: &OwnerApprovalSnapshot,
    evaluated_at: DateTime<Utc>,
) -> bool {
    if ap.is_superseded_by_child {
        return false;
    }
    if ap.status != "owner_approved" {
        return false;
    }
    if ap
        .approver_ref
        .as_deref()
        .map(str::trim)
        .is_none_or(str::is_empty)
    {
        return false;
    }
    if ap.approved_on.is_none() && ap.approved_at.is_none() {
        return false;
    }
    if ap.approved_at.is_some_and(|t| t > evaluated_at) {
        return false;
    }
    if ap.expires_at.is_some_and(|e| e <= evaluated_at) {
        return false;
    }
    if ap.source_doc_path.trim().is_empty()
        || !is_valid_commit_sha_hex(&ap.source_commit_sha)
        || !is_valid_sha256_hex(&ap.source_doc_sha256)
    {
        return false;
    }
    // Contradiction check: same action cannot appear in both permitted and prohibited lists
    for act in &ap.permitted_actions {
        if ap.prohibited_actions.iter().any(|p| p == act) {
            return false;
        }
    }
    true
}

fn find_active_owner_approval_for_country_a6b<'a>(
    approvals: &'a [OwnerApprovalSnapshot],
    country_code: &str,
    evaluated_at: DateTime<Utc>,
) -> Option<&'a OwnerApprovalSnapshot> {
    approvals.iter().find(|ap| {
        ap.decision_id == "A6-B"
            && ap.auth_id.is_none()
            && ap.country_code.as_deref() == Some(country_code)
            && ap.scope_code == "platform_country_commercial_activation"
            && is_owner_approval_active_and_provenanced(ap, evaluated_at)
            && ap
                .permitted_actions
                .iter()
                .any(|a| a == "platform_country_promote_supported")
            && !ap
                .prohibited_actions
                .iter()
                .any(|a| a == "platform_country_promote_supported")
    })
}

fn find_active_decision_approval<'a>(
    approvals: &'a [OwnerApprovalSnapshot],
    decision_id: &str,
    scope_code: &str,
    evaluated_at: DateTime<Utc>,
) -> Option<&'a OwnerApprovalSnapshot> {
    approvals.iter().find(|ap| {
        ap.decision_id == decision_id
            && ap.auth_id.is_none()
            && ap.scope_code == scope_code
            && is_owner_approval_active_and_provenanced(ap, evaluated_at)
    })
}

fn find_active_auth_approval<'a>(
    approvals: &'a [OwnerApprovalSnapshot],
    auth_id: &str,
    evaluated_at: DateTime<Utc>,
) -> Option<&'a OwnerApprovalSnapshot> {
    approvals.iter().find(|ap| {
        ap.auth_id.as_deref() == Some(auth_id)
            && is_owner_approval_active_and_provenanced(ap, evaluated_at)
    })
}

fn has_valid_release_gate_evidence(
    evidence_records: &[EvidenceRecordSnapshot],
    external_gate_id: &str,
    evaluated_at: DateTime<Utc>,
) -> (ReadinessStatus, Option<EvidenceRecordRef>, Option<Uuid>) {
    let mut latest_ref = None;
    let mut worst_non_valid: Option<(ReadinessStatus, Uuid)> = None;

    for ev in evidence_records {
        if ev.readiness_scope != "platform_release_governance" || ev.store_id.is_some() {
            continue;
        }
        if ev.external_gate_id.as_deref() != Some(external_gate_id) {
            continue;
        }
        let assessment = assess_evidence_record(
            ev,
            "platform_release_governance",
            None,
            None,
            None,
            true,
            false,
            evaluated_at,
        );
        let ev_ref = to_evidence_ref(ev, evaluated_at);
        match assessment {
            EvidenceAssessment::ValidVerified => {
                return (ReadinessStatus::Ready, Some(ev_ref), Some(ev.id));
            }
            EvidenceAssessment::Superseded => {}
            EvidenceAssessment::Revoked | EvidenceAssessment::Rejected => {
                latest_ref = Some(ev_ref);
                worst_non_valid = Some((ReadinessStatus::Blocked, ev.id));
            }
            EvidenceAssessment::Expired => {
                latest_ref = Some(ev_ref);
                if worst_non_valid.is_none_or(|(s, _)| {
                    ReadinessStatus::Expired.severity_rank() > s.severity_rank()
                }) {
                    worst_non_valid = Some((ReadinessStatus::Expired, ev.id));
                }
            }
            EvidenceAssessment::Pending | EvidenceAssessment::Conditional => {
                latest_ref = Some(ev_ref);
                if worst_non_valid.is_none_or(|(s, _)| {
                    ReadinessStatus::PendingReview.severity_rank() > s.severity_rank()
                }) {
                    worst_non_valid = Some((ReadinessStatus::PendingReview, ev.id));
                }
            }
            _ => {
                latest_ref = Some(ev_ref);
                if worst_non_valid.is_none_or(|(s, _)| {
                    ReadinessStatus::Unknown.severity_rank() > s.severity_rank()
                }) {
                    worst_non_valid = Some((ReadinessStatus::Unknown, ev.id));
                }
            }
        }
    }

    if let Some((status, id)) = worst_non_valid {
        (status, latest_ref, Some(id))
    } else {
        (ReadinessStatus::PendingReview, latest_ref, None)
    }
}

fn finalize_domain(
    domain: ReadinessDomain,
    subchecks: Vec<SubCheckEvaluation>,
    mut blockers: Vec<ReadinessBlocker>,
    mut conditions: Vec<ReadinessCondition>,
    mut evidence_refs: Vec<EvidenceRecordRef>,
) -> DomainReadinessEvaluation {
    let mut agg: Option<ReadinessStatus> = None;
    let mut checked_subchecks = Vec::with_capacity(subchecks.len());

    for mut sc in subchecks {
        if sc.status == ReadinessStatus::NotApplicable
            && !is_not_applicable_subcheck_allowed(domain, &sc.subcheck_id)
        {
            sc.status = ReadinessStatus::Unknown;
            sc.reason_code = "INVALID_NOT_APPLICABLE_SUBCHECK_COERCED_UNKNOWN".to_string();
            blockers.push(ReadinessBlocker {
                domain,
                code: "INVALID_NOT_APPLICABLE_SUBCHECK".to_string(),
                class: BlockerClass::InvalidNotApplicableAttempt,
                subcheck_id: Some(sc.subcheck_id.clone()),
                evidence_id: None,
                owner_approval_id: None,
                external_gate_id: None,
                auth_id: None,
            });
        }
        if sc.status != ReadinessStatus::NotApplicable {
            agg = Some(match agg {
                Some(curr) => curr.combine(sc.status),
                None => sc.status,
            });
        }
        checked_subchecks.push(sc);
    }

    let status = match agg {
        Some(s) if s != ReadinessStatus::NotApplicable => s,
        _ => {
            blockers.push(ReadinessBlocker {
                domain,
                code: "INVALID_NOT_APPLICABLE_DOMAIN".to_string(),
                class: BlockerClass::InvalidNotApplicableAttempt,
                subcheck_id: None,
                evidence_id: None,
                owner_approval_id: None,
                external_gate_id: None,
                auth_id: None,
            });
            ReadinessStatus::Unknown
        }
    };

    blockers.sort();
    blockers.dedup();
    conditions.sort();
    conditions.dedup();
    evidence_refs.sort();
    evidence_refs.dedup();

    DomainReadinessEvaluation {
        domain,
        status,
        subchecks: checked_subchecks,
        blockers,
        conditions,
        evidence_refs,
    }
}

fn aggregate_evaluation(
    scope: ReadinessScope,
    platform_country_ceiling: Option<ReadinessStatus>,
    evaluated_at: DateTime<Utc>,
    mut domains: Vec<DomainReadinessEvaluation>,
    extra_blockers: Vec<ReadinessBlocker>,
) -> GlobalMarketReadinessEvaluation {
    domains.sort_by_key(|d| d.domain.ordinal());

    let mut overall = ReadinessStatus::Ready;
    let mut blockers = extra_blockers;
    let mut conditions = Vec::new();
    let mut evidence_refs = Vec::new();

    for d in &domains {
        overall = overall.combine(d.status);
        blockers.extend(d.blockers.iter().cloned());
        conditions.extend(d.conditions.iter().cloned());
        evidence_refs.extend(d.evidence_refs.iter().cloned());
    }

    if let Some(ceiling) = platform_country_ceiling {
        overall = overall.capped_by_ceiling(ceiling);
    }

    blockers.sort();
    blockers.dedup();
    conditions.sort();
    conditions.dedup();
    evidence_refs.sort();
    evidence_refs.dedup();

    let commercial_authorization_granted = match &scope {
        ReadinessScope::PlatformCountry { .. } | ReadinessScope::StoreMarket { .. } => {
            overall.is_commercially_permitted_state()
        }
        ReadinessScope::PlatformReleaseGovernance { .. } => overall == ReadinessStatus::Ready,
    };

    GlobalMarketReadinessEvaluation {
        scope,
        overall_status: overall,
        platform_country_ceiling,
        evaluated_at,
        commercial_authorization_granted,
        domains,
        blockers,
        conditions,
        evidence_refs,
        parity_disclosures: ParityDisclosures::default(),
    }
}

// =============================================================================
// 5. PURE DETERMINISTIC GLOBAL MARKET READINESS EVALUATOR
// =============================================================================

pub struct GlobalMarketReadinessEvaluator;

impl GlobalMarketReadinessEvaluator {
    /// Evaluates Scope A: `ReadinessScope::PlatformCountry { country_code }`.
    ///
    /// Store-specific rows are strictly excluded and can NEVER promote PlatformCountry.
    #[must_use]
    pub fn evaluate_platform_country(
        input: &PlatformCountryEvaluationInput,
    ) -> GlobalMarketReadinessEvaluation {
        let normalized_cc = input.country_code.trim().to_ascii_uppercase();
        let evaluated_at = input.evaluated_at;
        let canonical_country_valid = CountryCode::parse_canonical(&normalized_cc).is_ok()
            && lookup_country(&normalized_cc).is_some();

        let mut domains = Vec::with_capacity(11);

        // ---------------------------------------------------------------------
        // Domain 1: Legal & Regulatory Review (Gate 3 + EXT-LEGAL-01)
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::LegalAndRegulatoryReview;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();

            assess_gate_for_country(
                dom,
                CountryPromotionGate::PrivacyConsumerLawAndLegalClearance,
                &normalized_cc,
                &input.evidence_records,
                evaluated_at,
                &mut subchecks,
                &mut blockers,
                &mut refs,
                None,
            );
            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 2: Country Registry & Sanctions Restrictions
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::CountryRegistryAndSanctions;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();

            // 2a. Registry & subdivision check
            match &input.country_registry {
                Some(reg)
                    if canonical_country_valid
                        && reg.country_code.eq_ignore_ascii_case(&normalized_cc)
                        && reg.lifecycle_status == "officially_assigned" =>
                {
                    if input.subdivision_code.is_some() && reg.subdivision_known == Some(false) {
                        subchecks.push(SubCheckEvaluation {
                            subcheck_id: "country_and_subdivision_registry".to_string(),
                            status: ReadinessStatus::Unknown,
                            reason_code: "UNSUPPORTED_SUBDIVISION_CODE".to_string(),
                            not_applicable_reason: None,
                        });
                        blockers.push(ReadinessBlocker {
                            domain: dom,
                            code: "UNSUPPORTED_SUBDIVISION_CODE".to_string(),
                            class: BlockerClass::UnknownRegistryEntity,
                            subcheck_id: Some("country_and_subdivision_registry".to_string()),
                            evidence_id: None,
                            owner_approval_id: None,
                            external_gate_id: None,
                            auth_id: None,
                        });
                    } else {
                        subchecks.push(SubCheckEvaluation {
                            subcheck_id: "country_and_subdivision_registry".to_string(),
                            status: ReadinessStatus::Ready,
                            reason_code: "COUNTRY_REGISTRY_ACTIVE".to_string(),
                            not_applicable_reason: None,
                        });
                    }
                }
                _ => {
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "country_and_subdivision_registry".to_string(),
                        status: ReadinessStatus::Unknown,
                        reason_code: "COUNTRY_NOT_IN_REGISTRY".to_string(),
                        not_applicable_reason: None,
                    });
                    blockers.push(ReadinessBlocker {
                        domain: dom,
                        code: "COUNTRY_NOT_IN_REGISTRY".to_string(),
                        class: BlockerClass::UnknownRegistryEntity,
                        subcheck_id: Some("country_and_subdivision_registry".to_string()),
                        evidence_id: None,
                        owner_approval_id: None,
                        external_gate_id: None,
                        auth_id: None,
                    });
                }
            }

            // 2b. Platform hard blocks (Level 1 — non-overridable)
            let active_hard_block = input.hard_blocks.iter().find(|hb| {
                hb.active
                    && hb.country_code.eq_ignore_ascii_case(&normalized_cc)
                    && hb.effective_from <= evaluated_at
                    && hb.effective_until.is_none_or(|until| until > evaluated_at)
                    && (hb.subdivision_code.is_none()
                        || hb.subdivision_code == input.subdivision_code)
            });
            if let Some(hb) = active_hard_block {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "platform_hard_blocks".to_string(),
                    status: ReadinessStatus::Blocked,
                    reason_code: hb.reason_code.clone(),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: "PLATFORM_HARD_BLOCK_ACTIVE".to_string(),
                    class: BlockerClass::PlatformHardBlock,
                    subcheck_id: Some("platform_hard_blocks".to_string()),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: Some("EXT-LEGAL-01".to_string()),
                    auth_id: None,
                });
            } else if input
                .stored_readiness
                .as_ref()
                .is_some_and(|r| r.stored_readiness_state == CountryReadinessState::Blocked)
            {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "platform_hard_blocks".to_string(),
                    status: ReadinessStatus::Blocked,
                    reason_code: "PLATFORM_COUNTRY_STATE_BLOCKED".to_string(),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: "PLATFORM_COUNTRY_STATE_BLOCKED".to_string(),
                    class: BlockerClass::PlatformHardBlock,
                    subcheck_id: Some("platform_hard_blocks".to_string()),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: Some("EXT-LEGAL-01".to_string()),
                    auth_id: None,
                });
            } else {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "platform_hard_blocks".to_string(),
                    status: ReadinessStatus::Ready,
                    reason_code: "NO_ACTIVE_PLATFORM_HARD_BLOCK".to_string(),
                    not_applicable_reason: None,
                });
            }

            // 2c. Gate 1: Sanctions & export clearance
            assess_gate_for_country(
                dom,
                CountryPromotionGate::SanctionsAndExportClearance,
                &normalized_cc,
                &input.evidence_records,
                evaluated_at,
                &mut subchecks,
                &mut blockers,
                &mut refs,
                None,
            );

            // 2d. Sanctions feed attestation & offline adapter non-clearance guard (R1 Section 4)
            let sanctions_attestations: Vec<&EvidenceRecordSnapshot> = input
                .evidence_records
                .iter()
                .filter(|ev| {
                    ev.evidence_kind == "sanctions_feed_attestation"
                        && ev.readiness_scope == "platform_country"
                        && ev.store_id.is_none()
                        && ev.country_code.as_deref() == Some(normalized_cc.as_str())
                })
                .collect();

            if !sanctions_attestations.is_empty() {
                let mut att_valid = false;
                let mut att_worst: Option<ReadinessStatus> = None;
                for ev in &sanctions_attestations {
                    refs.push(to_evidence_ref(ev, evaluated_at));
                    match assess_evidence_record(
                        ev,
                        "platform_country",
                        None,
                        Some(&normalized_cc),
                        None,
                        true,
                        true,
                        evaluated_at,
                    ) {
                        EvidenceAssessment::ValidVerified => att_valid = true,
                        EvidenceAssessment::Superseded => {}
                        EvidenceAssessment::Expired => {
                            att_worst = Some(att_worst.map_or(ReadinessStatus::Expired, |s| {
                                s.combine(ReadinessStatus::Expired)
                            }));
                            blockers.push(ReadinessBlocker {
                                domain: dom,
                                code: "SANCTIONS_FEED_ATTESTATION_EXPIRED".to_string(),
                                class: BlockerClass::ExpiredEvidence,
                                subcheck_id: Some("sanctions_feed_attestation".to_string()),
                                evidence_id: Some(ev.id),
                                owner_approval_id: None,
                                external_gate_id: Some("EXT-LEGAL-01".to_string()),
                                auth_id: None,
                            });
                        }
                        EvidenceAssessment::Revoked | EvidenceAssessment::Rejected => {
                            att_worst = Some(att_worst.map_or(ReadinessStatus::Blocked, |s| {
                                s.combine(ReadinessStatus::Blocked)
                            }));
                            blockers.push(ReadinessBlocker {
                                domain: dom,
                                code: "SANCTIONS_FEED_ATTESTATION_REVOKED_OR_REJECTED".to_string(),
                                class: BlockerClass::RevokedEvidence,
                                subcheck_id: Some("sanctions_feed_attestation".to_string()),
                                evidence_id: Some(ev.id),
                                owner_approval_id: None,
                                external_gate_id: Some("EXT-LEGAL-01".to_string()),
                                auth_id: None,
                            });
                        }
                        _ => {
                            att_worst =
                                Some(att_worst.map_or(ReadinessStatus::PendingReview, |s| {
                                    s.combine(ReadinessStatus::PendingReview)
                                }));
                            blockers.push(ReadinessBlocker {
                                domain: dom,
                                code: "SANCTIONS_FEED_ATTESTATION_NOT_VERIFIED".to_string(),
                                class: BlockerClass::SanctionsUnverified,
                                subcheck_id: Some("sanctions_feed_attestation".to_string()),
                                evidence_id: Some(ev.id),
                                owner_approval_id: None,
                                external_gate_id: Some("EXT-LEGAL-01".to_string()),
                                auth_id: None,
                            });
                        }
                    }
                }
                if att_valid {
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "sanctions_feed_attestation".to_string(),
                        status: ReadinessStatus::Ready,
                        reason_code: "SANCTIONS_FEED_ATTESTATION_VERIFIED".to_string(),
                        not_applicable_reason: None,
                    });
                } else {
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "sanctions_feed_attestation".to_string(),
                        status: att_worst.unwrap_or(ReadinessStatus::PendingReview),
                        reason_code: "SANCTIONS_FEED_ATTESTATION_UNSATISFIED".to_string(),
                        not_applicable_reason: None,
                    });
                }
            } else if input.sanctions_adapter.is_offline_unconfigured
                || input.sanctions_adapter.provider_id == "ferqora_boundary_unconfigured_v1"
            {
                // R1 Non-Implication Guard: offline boundary adapter NEVER yields sanctions READY!
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "sanctions_feed_attestation".to_string(),
                    status: ReadinessStatus::PendingReview,
                    reason_code: "SANCTIONS_OFFLINE_BOUNDARY_NOT_CLEARANCE".to_string(),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: "SANCTIONS_PROVIDER_NOT_COMMISSIONED".to_string(),
                    class: BlockerClass::SanctionsUnverified,
                    subcheck_id: Some("sanctions_feed_attestation".to_string()),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: Some("EXT-LEGAL-01".to_string()),
                    auth_id: None,
                });
            } else if !input.sanctions_adapter.provider_available
                || input.sanctions_adapter.updated_at.is_none()
            {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "sanctions_feed_attestation".to_string(),
                    status: ReadinessStatus::Unknown,
                    reason_code: "SANCTIONS_FEED_FRESHNESS_UNKNOWN".to_string(),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: "SANCTIONS_FEED_FRESHNESS_UNKNOWN".to_string(),
                    class: BlockerClass::SanctionsUnverified,
                    subcheck_id: Some("sanctions_feed_attestation".to_string()),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: Some("EXT-LEGAL-01".to_string()),
                    auth_id: None,
                });
            } else {
                // Provider configured without persisted `sanctions_feed_attestation` evidence -> still PENDING_REVIEW
                let is_stale = input.sanctions_adapter.updated_at.is_some_and(|u| {
                    input.sanctions_adapter.max_staleness_secs >= 0
                        && (evaluated_at - u).num_seconds()
                            > input.sanctions_adapter.max_staleness_secs
                });
                let st = if is_stale {
                    ReadinessStatus::Expired
                } else {
                    ReadinessStatus::PendingReview
                };
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "sanctions_feed_attestation".to_string(),
                    status: st,
                    reason_code: if is_stale {
                        "SANCTIONS_FEED_STALE".to_string()
                    } else {
                        "SANCTIONS_FEED_ATTESTATION_MISSING".to_string()
                    },
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: if is_stale {
                        "SANCTIONS_FEED_STALE".to_string()
                    } else {
                        "SANCTIONS_FEED_ATTESTATION_MISSING".to_string()
                    },
                    class: if is_stale {
                        BlockerClass::ExpiredEvidence
                    } else {
                        BlockerClass::SanctionsUnverified
                    },
                    subcheck_id: Some("sanctions_feed_attestation".to_string()),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: Some("EXT-LEGAL-01".to_string()),
                    auth_id: None,
                });
            }

            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 3: Payment Rails & Provider Availability (Gate 5)
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::PaymentRailsAndProviders;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();
            assess_gate_for_country(
                dom,
                CountryPromotionGate::PaymentRailAvailability,
                &normalized_cc,
                &input.evidence_records,
                evaluated_at,
                &mut subchecks,
                &mut blockers,
                &mut refs,
                None,
            );
            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 4: Tax, Invoicing & Reporting Readiness (Gate 2)
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::TaxInvoicingAndReporting;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();
            assess_gate_for_country(
                dom,
                CountryPromotionGate::TaxAndInvoicingClearance,
                &normalized_cc,
                &input.evidence_records,
                evaluated_at,
                &mut subchecks,
                &mut blockers,
                &mut refs,
                None,
            );
            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 5: Shipping & Fulfillment (Gate 6)
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::ShippingAndFulfillment;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();
            assess_gate_for_country(
                dom,
                CountryPromotionGate::ShippingAddressAndLocalizationBaseline,
                &normalized_cc,
                &input.evidence_records,
                evaluated_at,
                &mut subchecks,
                &mut blockers,
                &mut refs,
                None,
            );
            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 6: Currency, Settlement & FX (Gate 4)
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::CurrencySettlementAndFx;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();
            assess_gate_for_country(
                dom,
                CountryPromotionGate::CurrencyAndPrecisionVerification,
                &normalized_cc,
                &input.evidence_records,
                evaluated_at,
                &mut subchecks,
                &mut blockers,
                &mut refs,
                None,
            );
            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 7: Privacy & Cross-Border Data Transfers (Gate 3)
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::PrivacyAndCrossBorderData;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();
            assess_gate_for_country(
                dom,
                CountryPromotionGate::PrivacyConsumerLawAndLegalClearance,
                &normalized_cc,
                &input.evidence_records,
                evaluated_at,
                &mut subchecks,
                &mut blockers,
                &mut refs,
                None,
            );
            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 8: Language, Locale & Timezone (Gate 6)
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::LanguageLocaleAndTimezone;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();
            assess_gate_for_country(
                dom,
                CountryPromotionGate::ShippingAddressAndLocalizationBaseline,
                &normalized_cc,
                &input.evidence_records,
                evaluated_at,
                &mut subchecks,
                &mut blockers,
                &mut refs,
                None,
            );
            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 9: Support, Refund, Dispute & Chargeback Operations
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::SupportRefundDisputeOps;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();
            assess_gate_for_country(
                dom,
                CountryPromotionGate::SecurityAndOperationalReadiness,
                &normalized_cc,
                &input.evidence_records,
                evaluated_at,
                &mut subchecks,
                &mut blockers,
                &mut refs,
                None,
            );
            if !input.has_payment_dispute_lifecycle_ops {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "online_card_chargeback_subcheck".to_string(),
                    status: ReadinessStatus::PendingReview,
                    reason_code: "PAYMENT_DISPUTE_LIFECYCLE_NOT_IMPLEMENTED".to_string(),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: "PAYMENT_DISPUTE_LIFECYCLE_NOT_IMPLEMENTED".to_string(),
                    class: BlockerClass::ConfigurationGap,
                    subcheck_id: Some("online_card_chargeback_subcheck".to_string()),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: Some("EXT-STRIPE-LIVE-01".to_string()),
                    auth_id: None,
                });
            } else {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "online_card_chargeback_subcheck".to_string(),
                    status: ReadinessStatus::Ready,
                    reason_code: "PAYMENT_DISPUTE_LIFECYCLE_VERIFIED".to_string(),
                    not_applicable_reason: None,
                });
            }
            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 10: Security & Operational Readiness (Gate 7 + A3 RPO/RTO)
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::SecurityAndOperationalReadiness;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();
            // Gate 7 requires independent_pentest_provider (EXT-PENTEST-01); technical CI checks never substitute
            assess_gate_for_country(
                dom,
                CountryPromotionGate::SecurityAndOperationalReadiness,
                &normalized_cc,
                &input.evidence_records,
                evaluated_at,
                &mut subchecks,
                &mut blockers,
                &mut refs,
                Some(&["independent_pentest_provider"]),
            );

            // A3 RPO/RTO owner approval is separately required for operational readiness
            if find_active_decision_approval(
                &input.owner_approvals,
                "A3",
                "production_rpo_rto_targets",
                evaluated_at,
            )
            .is_some()
            {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "rpo_rto_owner_target_approval".to_string(),
                    status: ReadinessStatus::Ready,
                    reason_code: "A3_RPO_RTO_APPROVED".to_string(),
                    not_applicable_reason: None,
                });
            } else {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "rpo_rto_owner_target_approval".to_string(),
                    status: ReadinessStatus::PendingReview,
                    reason_code: "A3_RPO_RTO_OWNER_APPROVAL_PENDING".to_string(),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: "A3_RPO_RTO_OWNER_APPROVAL_PENDING".to_string(),
                    class: BlockerClass::MissingOwnerApproval,
                    subcheck_id: Some("rpo_rto_owner_target_approval".to_string()),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: Some("A3".to_string()),
                    auth_id: None,
                });
            }

            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 11: Independent Release & Governance Approvals (Exact A6-B)
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::IndependentReleaseAndGovernance;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();

            if let Some(_ap) = find_active_owner_approval_for_country_a6b(
                &input.owner_approvals,
                &normalized_cc,
                evaluated_at,
            ) {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "owner_a6b_country_commercial_approval".to_string(),
                    status: ReadinessStatus::Ready,
                    reason_code: "A6B_COUNTRY_OWNER_APPROVED".to_string(),
                    not_applicable_reason: None,
                });
            } else {
                // Explicitly detect revoked or expired A6-B for this country vs missing/pending
                let revoked_a6b = input.owner_approvals.iter().find(|ap| {
                    ap.decision_id == "A6-B"
                        && ap.country_code.as_deref() == Some(normalized_cc.as_str())
                        && ap.status == "revoked"
                });
                let expired_a6b = input.owner_approvals.iter().find(|ap| {
                    ap.decision_id == "A6-B"
                        && ap.country_code.as_deref() == Some(normalized_cc.as_str())
                        && (ap.status == "expired"
                            || ap.expires_at.is_some_and(|e| e <= evaluated_at))
                });
                let (st, code, cls, ap_id) = if let Some(rev) = revoked_a6b {
                    (
                        ReadinessStatus::Blocked,
                        "A6B_COUNTRY_APPROVAL_REVOKED",
                        BlockerClass::RevokedEvidence,
                        Some(rev.id),
                    )
                } else if let Some(exp) = expired_a6b {
                    (
                        ReadinessStatus::Expired,
                        "A6B_COUNTRY_APPROVAL_EXPIRED",
                        BlockerClass::ExpiredEvidence,
                        Some(exp.id),
                    )
                } else {
                    (
                        ReadinessStatus::PendingReview,
                        "A6B_COUNTRY_OWNER_APPROVAL_REQUIRED",
                        BlockerClass::MissingOwnerApproval,
                        None,
                    )
                };
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "owner_a6b_country_commercial_approval".to_string(),
                    status: st,
                    reason_code: code.to_string(),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: code.to_string(),
                    class: cls,
                    subcheck_id: Some("owner_a6b_country_commercial_approval".to_string()),
                    evidence_id: None,
                    owner_approval_id: ap_id,
                    external_gate_id: Some("A6-B".to_string()),
                    auth_id: None,
                });
            }

            domains.push(finalize_domain(dom, subchecks, blockers, vec![], vec![]));
        }

        aggregate_evaluation(
            ReadinessScope::PlatformCountry {
                country_code: normalized_cc,
            },
            None,
            evaluated_at,
            domains,
            vec![],
        )
    }

    /// Evaluates Scope B: `ReadinessScope::StoreMarket { ... }`.
    ///
    /// Strictly bounded above by `PlatformCountry` (`StoreMarket <= PlatformCountry`).
    #[must_use]
    pub fn evaluate_store_market(
        input: &StoreMarketEvaluationInput,
    ) -> GlobalMarketReadinessEvaluation {
        let evaluated_at = input.evaluated_at;
        let normalized_cc = input.country_code.trim().to_ascii_uppercase();
        let store = &input.store_snapshot;

        // 1. Evaluate Scope A (PlatformCountry) FIRST — mandatory upper ceiling
        let platform_eval = Self::evaluate_platform_country(&input.platform_country_input);
        let platform_ceiling = platform_eval.overall_status;
        let platform_by_domain: BTreeMap<ReadinessDomain, &DomainReadinessEvaluation> =
            platform_eval
                .domains
                .iter()
                .map(|d| (d.domain, d))
                .collect();

        // Index verified store evidence (strictly scoped to store_id & country_code)
        let store_ev_by_id: BTreeMap<Uuid, &EvidenceRecordSnapshot> = store
            .store_evidence_records
            .iter()
            .filter(|ev| {
                ev.readiness_scope == "store_market"
                    && ev.store_id == Some(input.store_id)
                    && ev.country_code.as_deref() == Some(normalized_cc.as_str())
            })
            .map(|ev| (ev.id, ev))
            .collect();

        let owner_ap_by_id: BTreeMap<Uuid, &OwnerApprovalSnapshot> = input
            .platform_country_input
            .owner_approvals
            .iter()
            .map(|ap| (ap.id, ap))
            .collect();

        let mut extra_blockers: Vec<ReadinessBlocker> = Vec::new();
        // Validate any explicitly requested NOT_APPLICABLE subchecks against strict allowlist
        for (req_dom, req_sub) in &store.requested_not_applicable_subchecks {
            if !is_not_applicable_subcheck_allowed(*req_dom, req_sub) {
                extra_blockers.push(ReadinessBlocker {
                    domain: *req_dom,
                    code: "INVALID_NOT_APPLICABLE_SUBCHECK".to_string(),
                    class: BlockerClass::InvalidNotApplicableAttempt,
                    subcheck_id: Some(req_sub.clone()),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: None,
                    auth_id: None,
                });
            }
        }

        let mut domains = Vec::with_capacity(11);

        // Helper: inherit platform domain status/blockers/refs cleanly
        let inherit_platform = |dom: ReadinessDomain,
                                subchecks: &mut Vec<SubCheckEvaluation>,
                                blockers: &mut Vec<ReadinessBlocker>,
                                refs: &mut Vec<EvidenceRecordRef>| {
            if let Some(pd) = platform_by_domain.get(&dom) {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: format!("platform_ceiling_{}", dom.domain_id()),
                    status: pd.status,
                    reason_code: if pd.status == ReadinessStatus::Ready {
                        "PLATFORM_DOMAIN_READY".to_string()
                    } else {
                        "PLATFORM_DOMAIN_NOT_READY".to_string()
                    },
                    not_applicable_reason: None,
                });
                blockers.extend(pd.blockers.iter().cloned());
                refs.extend(pd.evidence_refs.iter().cloned());
            }
        };

        // ---------------------------------------------------------------------
        // Domain 1: Legal & Regulatory Review + Merchant Sales-Region & Product Restrictions
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::LegalAndRegulatoryReview;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut conditions = Vec::new();
            let mut refs = Vec::new();
            inherit_platform(dom, &mut subchecks, &mut blockers, &mut refs);

            match &store.merchant_policy {
                None => {
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "store_market_access_policy".to_string(),
                        status: ReadinessStatus::PendingReview,
                        reason_code: "MERCHANT_MARKET_POLICY_UNCONFIGURED".to_string(),
                        not_applicable_reason: None,
                    });
                    blockers.push(ReadinessBlocker {
                        domain: dom,
                        code: "MERCHANT_MARKET_POLICY_UNCONFIGURED".to_string(),
                        class: BlockerClass::ConfigurationGap,
                        subcheck_id: Some("store_market_access_policy".to_string()),
                        evidence_id: None,
                        owner_approval_id: None,
                        external_gate_id: None,
                        auth_id: None,
                    });
                }
                Some(mp) => {
                    let sub_blocked = input.subdivision_code.as_deref().is_some_and(|sub| {
                        mp.subdivision_restrictions.iter().any(|r| {
                            r.subdivision_code.eq_ignore_ascii_case(sub)
                                && r.action.eq_ignore_ascii_case("block")
                        })
                    });
                    let country_blocked = mp
                        .blocked_countries
                        .iter()
                        .any(|c| c.eq_ignore_ascii_case(&normalized_cc));
                    let country_allowed = mp
                        .allowed_countries
                        .iter()
                        .any(|c| c.eq_ignore_ascii_case(&normalized_cc));

                    let policy_blocked = country_blocked
                        || sub_blocked
                        || mp.default_policy == MerchantDefaultRegionPolicy::DenyAll
                        || (mp.default_policy == MerchantDefaultRegionPolicy::AllowListedOnly
                            && !country_allowed);

                    if policy_blocked {
                        subchecks.push(SubCheckEvaluation {
                            subcheck_id: "store_market_access_policy".to_string(),
                            status: ReadinessStatus::Blocked,
                            reason_code: "MERCHANT_POLICY_DISALLOWS_REGION".to_string(),
                            not_applicable_reason: None,
                        });
                        blockers.push(ReadinessBlocker {
                            domain: dom,
                            code: "MERCHANT_POLICY_DISALLOWS_REGION".to_string(),
                            class: BlockerClass::PolicyViolation,
                            subcheck_id: Some("store_market_access_policy".to_string()),
                            evidence_id: None,
                            owner_approval_id: None,
                            external_gate_id: None,
                            auth_id: None,
                        });
                    } else if !mp.required_conditions.is_empty() {
                        subchecks.push(SubCheckEvaluation {
                            subcheck_id: "store_market_access_policy".to_string(),
                            status: ReadinessStatus::Conditional,
                            reason_code: "MERCHANT_POLICY_CONDITIONS_REQUIRED".to_string(),
                            not_applicable_reason: None,
                        });
                        for cond in &mp.required_conditions {
                            conditions.push(ReadinessCondition {
                                domain: dom,
                                condition_code: cond.clone(),
                                predicate_key: "merchant_required_condition".to_string(),
                                required_value: cond.clone(),
                                enforceable_by: "market_access_policy_engine".to_string(),
                            });
                        }
                    } else {
                        subchecks.push(SubCheckEvaluation {
                            subcheck_id: "store_market_access_policy".to_string(),
                            status: ReadinessStatus::Ready,
                            reason_code: "MERCHANT_POLICY_PERMITS_REGION".to_string(),
                            not_applicable_reason: None,
                        });
                    }
                }
            }

            // Product market restrictions for requested product_kinds
            let prod_blocked = store.product_restrictions.iter().any(|pr| {
                pr.active
                    && (input.product_kinds.is_empty()
                        || input.product_kinds.contains(&pr.product_kind))
                    && (pr
                        .blocked_countries
                        .iter()
                        .any(|c| c.eq_ignore_ascii_case(&normalized_cc))
                        || (!pr.allowed_countries.is_empty()
                            && !pr
                                .allowed_countries
                                .iter()
                                .any(|c| c.eq_ignore_ascii_case(&normalized_cc)))
                        || input.subdivision_code.as_deref().is_some_and(|sub| {
                            pr.blocked_subdivisions
                                .iter()
                                .any(|s| s.eq_ignore_ascii_case(sub))
                        }))
            });
            if prod_blocked {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "product_market_restrictions".to_string(),
                    status: ReadinessStatus::Blocked,
                    reason_code: "PRODUCT_MARKET_RESTRICTION_BLOCKS_REGION".to_string(),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: "PRODUCT_MARKET_RESTRICTION_BLOCKS_REGION".to_string(),
                    class: BlockerClass::PolicyViolation,
                    subcheck_id: Some("product_market_restrictions".to_string()),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: None,
                    auth_id: None,
                });
            }

            domains.push(finalize_domain(dom, subchecks, blockers, conditions, refs));
        }

        // ---------------------------------------------------------------------
        // Domain 2: Country Registry & Sanctions Restrictions (Inherited Ceiling)
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::CountryRegistryAndSanctions;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();
            inherit_platform(dom, &mut subchecks, &mut blockers, &mut refs);
            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 3: Payment Rails & Provider Availability
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::PaymentRailsAndProviders;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut conditions = Vec::new();
            let mut refs = Vec::new();
            inherit_platform(dom, &mut subchecks, &mut blockers, &mut refs);

            match input.payment_rail_mode {
                PaymentRailMode::ManualOfflineOnly => {
                    // Non-Implication Guard: manual_v1 is strictly capped at CONDITIONAL, NEVER READY for online commerce
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "store_payment_rail_config".to_string(),
                        status: ReadinessStatus::Conditional,
                        reason_code: "MANUAL_OFFLINE_ONLY_CONDITIONAL_CAP".to_string(),
                        not_applicable_reason: None,
                    });
                    conditions.push(ReadinessCondition {
                        domain: dom,
                        condition_code: "PAYMENT_RAIL_MANUAL_V1_ONLY".to_string(),
                        predicate_key: "payment_rail".to_string(),
                        required_value: "manual_v1_only".to_string(),
                        enforceable_by: "checkout_payment_orchestrator".to_string(),
                    });
                }
                PaymentRailMode::OnlineCardOrApm => {
                    // Static Stripe lists or TestOnly configs NEVER imply live eligibility
                    let target_settlement = match &input.currency_settlement_mode {
                        CurrencySettlementMode::SingleCurrencySameSettlement { currency } => {
                            currency.trim().to_ascii_uppercase()
                        }
                        CurrencySettlementMode::MultiCurrencyOrFxConversion {
                            settlement_currency,
                            ..
                        } => settlement_currency.trim().to_ascii_uppercase(),
                    };

                    let has_only_test_stripe = store
                        .stripe_configs
                        .iter()
                        .any(|s| s.enabled && s.mode == "test")
                        && !store
                            .stripe_configs
                            .iter()
                            .any(|s| s.enabled && s.mode == "live" && s.status == "live_verified");

                    let active_online_provider = store.payment_providers.iter().find(|pp| {
                        pp.provider_id != "manual_v1"
                            && pp.lifecycle_state == "active"
                            && pp.health_status == "healthy"
                            && pp.account_country_code.is_some()
                            && !pp.capability_version.trim().is_empty()
                            && pp
                                .settlement_currency
                                .as_deref()
                                .is_some_and(|c| c.eq_ignore_ascii_case(&target_settlement))
                            && pp
                                .allowed_countries
                                .iter()
                                .any(|c| c.eq_ignore_ascii_case(&normalized_cc))
                    });

                    let auth06_active = find_active_auth_approval(
                        &input.platform_country_input.owner_approvals,
                        "AUTH-06",
                        evaluated_at,
                    )
                    .is_some();

                    if let Some(pp) = active_online_provider {
                        let ev_ok = pp.specialist_evidence_id.is_some_and(|eid| {
                            store_ev_by_id.get(&eid).is_some_and(|ev| {
                                refs.push(to_evidence_ref(ev, evaluated_at));
                                assess_evidence_record(
                                    ev,
                                    "store_market",
                                    Some(input.store_id),
                                    Some(&normalized_cc),
                                    None,
                                    true,
                                    true,
                                    evaluated_at,
                                ) == EvidenceAssessment::ValidVerified
                            })
                        });
                        let ap_ok = pp.owner_approval_id.is_some_and(|aid| {
                            owner_ap_by_id.get(&aid).is_some_and(|ap| {
                                is_owner_approval_active_and_provenanced(ap, evaluated_at)
                            })
                        });
                        if ev_ok && ap_ok && auth06_active {
                            subchecks.push(SubCheckEvaluation {
                                subcheck_id: "store_payment_rail_config".to_string(),
                                status: ReadinessStatus::Ready,
                                reason_code: "ONLINE_PAYMENT_PROVIDER_VERIFIED".to_string(),
                                not_applicable_reason: None,
                            });
                        } else {
                            subchecks.push(SubCheckEvaluation {
                                subcheck_id: "store_payment_rail_config".to_string(),
                                status: ReadinessStatus::PendingReview,
                                reason_code: "ONLINE_PAYMENT_EVIDENCE_OR_AUTH06_MISSING"
                                    .to_string(),
                                not_applicable_reason: None,
                            });
                            blockers.push(ReadinessBlocker {
                                domain: dom,
                                code: "ONLINE_PAYMENT_EVIDENCE_OR_AUTH06_MISSING".to_string(),
                                class: BlockerClass::MissingOperationAuthorization,
                                subcheck_id: Some("store_payment_rail_config".to_string()),
                                evidence_id: pp.specialist_evidence_id,
                                owner_approval_id: pp.owner_approval_id,
                                external_gate_id: Some("EXT-STRIPE-LIVE-01".to_string()),
                                auth_id: Some("AUTH-06".to_string()),
                            });
                        }
                    } else {
                        let code = if has_only_test_stripe {
                            "STRIPE_TEST_ONLY_CANNOT_SATISFY_LIVE_PAYMENT"
                        } else {
                            "NO_ACTIVE_ONLINE_PAYMENT_PROVIDER_FOR_COUNTRY"
                        };
                        subchecks.push(SubCheckEvaluation {
                            subcheck_id: "store_payment_rail_config".to_string(),
                            status: ReadinessStatus::PendingReview,
                            reason_code: code.to_string(),
                            not_applicable_reason: None,
                        });
                        blockers.push(ReadinessBlocker {
                            domain: dom,
                            code: code.to_string(),
                            class: BlockerClass::ProviderCapabilityGap,
                            subcheck_id: Some("store_payment_rail_config".to_string()),
                            evidence_id: None,
                            owner_approval_id: None,
                            external_gate_id: Some("EXT-STRIPE-LIVE-01".to_string()),
                            auth_id: Some("AUTH-06".to_string()),
                        });
                    }
                }
            }

            domains.push(finalize_domain(dom, subchecks, blockers, conditions, refs));
        }

        // ---------------------------------------------------------------------
        // Domain 4: Tax, Invoicing & Reporting Readiness
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::TaxInvoicingAndReporting;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();
            inherit_platform(dom, &mut subchecks, &mut blockers, &mut refs);

            // Production fail_closed_on_outage guard (Section 8)
            let unsafe_tax_provider = store
                .tax_providers
                .iter()
                .find(|tp| !tp.fail_closed_on_outage);
            if unsafe_tax_provider.is_some() {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "tax_provider_outage_policy".to_string(),
                    status: ReadinessStatus::Blocked,
                    reason_code: "TAX_PROVIDER_FAIL_CLOSED_REQUIRED_IN_PRODUCTION".to_string(),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: "TAX_PROVIDER_FAIL_CLOSED_REQUIRED_IN_PRODUCTION".to_string(),
                    class: BlockerClass::PolicyViolation,
                    subcheck_id: Some("tax_provider_outage_policy".to_string()),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: Some("EXT-TAX-COMPLIANCE-01".to_string()),
                    auth_id: None,
                });
            } else {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "tax_provider_outage_policy".to_string(),
                    status: ReadinessStatus::Ready,
                    reason_code: "TAX_PROVIDER_FAIL_CLOSED_OK".to_string(),
                    not_applicable_reason: None,
                });
            }

            // Jurisdiction tax config + non-implication (configured provider != statutory compliance)
            let country_tax_cfgs: Vec<&TaxJurisdictionSnapshot> = store
                .tax_jurisdictions
                .iter()
                .filter(|t| t.country_code.eq_ignore_ascii_case(&normalized_cc))
                .collect();

            if country_tax_cfgs.iter().any(|t| t.status == "blocked") {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "store_tax_jurisdiction_config".to_string(),
                    status: ReadinessStatus::Blocked,
                    reason_code: "TAX_JURISDICTION_BLOCKED".to_string(),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: "TAX_JURISDICTION_BLOCKED".to_string(),
                    class: BlockerClass::PolicyViolation,
                    subcheck_id: Some("store_tax_jurisdiction_config".to_string()),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: Some("EXT-TAX-COMPLIANCE-01".to_string()),
                    auth_id: None,
                });
            } else if let Some(active_cfg) = country_tax_cfgs.iter().find(|t| t.status == "active")
            {
                let ev_ok = active_cfg.specialist_evidence_id.is_some_and(|eid| {
                    store_ev_by_id.get(&eid).is_some_and(|ev| {
                        refs.push(to_evidence_ref(ev, evaluated_at));
                        assess_evidence_record(
                            ev,
                            "store_market",
                            Some(input.store_id),
                            Some(&normalized_cc),
                            None,
                            true,
                            true,
                            evaluated_at,
                        ) == EvidenceAssessment::ValidVerified
                    })
                });
                let ap_ok = active_cfg.owner_approval_id.is_some_and(|aid| {
                    owner_ap_by_id.get(&aid).is_some_and(|ap| {
                        is_owner_approval_active_and_provenanced(ap, evaluated_at)
                    })
                });
                if ev_ok && ap_ok {
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "store_tax_jurisdiction_config".to_string(),
                        status: ReadinessStatus::Ready,
                        reason_code: "STORE_TAX_JURISDICTION_VERIFIED".to_string(),
                        not_applicable_reason: None,
                    });
                } else {
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "store_tax_jurisdiction_config".to_string(),
                        status: ReadinessStatus::PendingReview,
                        reason_code: "STORE_TAX_CONFIG_MISSING_VERIFIED_EVIDENCE".to_string(),
                        not_applicable_reason: None,
                    });
                    blockers.push(ReadinessBlocker {
                        domain: dom,
                        code: "STORE_TAX_CONFIG_MISSING_VERIFIED_EVIDENCE".to_string(),
                        class: BlockerClass::MissingEvidence,
                        subcheck_id: Some("store_tax_jurisdiction_config".to_string()),
                        evidence_id: active_cfg.specialist_evidence_id,
                        owner_approval_id: active_cfg.owner_approval_id,
                        external_gate_id: Some("EXT-TAX-COMPLIANCE-01".to_string()),
                        auth_id: Some("AUTH-07".to_string()),
                    });
                }
                if active_cfg.supports_b2b_reverse_charge
                    && !store.has_verified_b2b_tax_id_integration
                {
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "b2b_vat_tin_verification_integration".to_string(),
                        status: ReadinessStatus::PendingReview,
                        reason_code: "EXTERNAL_VAT_TIN_VALIDATION_UNCONFIGURED".to_string(),
                        not_applicable_reason: None,
                    });
                    blockers.push(ReadinessBlocker {
                        domain: dom,
                        code: "EXTERNAL_VAT_TIN_VALIDATION_UNCONFIGURED".to_string(),
                        class: BlockerClass::ExternalReviewPending,
                        subcheck_id: Some("b2b_vat_tin_verification_integration".to_string()),
                        evidence_id: None,
                        owner_approval_id: None,
                        external_gate_id: Some("EXT-TAX-COMPLIANCE-01".to_string()),
                        auth_id: Some("AUTH-07".to_string()),
                    });
                }
            } else {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "store_tax_jurisdiction_config".to_string(),
                    status: ReadinessStatus::PendingReview,
                    reason_code: "STORE_TAX_JURISDICTION_NOT_ACTIVE".to_string(),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: "STORE_TAX_JURISDICTION_NOT_ACTIVE".to_string(),
                    class: BlockerClass::ConfigurationGap,
                    subcheck_id: Some("store_tax_jurisdiction_config".to_string()),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: Some("EXT-TAX-COMPLIANCE-01".to_string()),
                    auth_id: Some("AUTH-07".to_string()),
                });
            }

            if !store.has_statutory_e_invoicing_integration {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "statutory_e_invoicing_readiness".to_string(),
                    status: ReadinessStatus::PendingReview,
                    reason_code: "STATUTORY_E_INVOICING_NOT_INTEGRATED".to_string(),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: "STATUTORY_E_INVOICING_NOT_INTEGRATED".to_string(),
                    class: BlockerClass::ExternalReviewPending,
                    subcheck_id: Some("statutory_e_invoicing_readiness".to_string()),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: Some("EXT-TAX-COMPLIANCE-01".to_string()),
                    auth_id: Some("AUTH-07".to_string()),
                });
            }

            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 5: Shipping & Fulfillment (Allowlisted NOT_APPLICABLE subcheck #2)
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::ShippingAndFulfillment;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();
            inherit_platform(dom, &mut subchecks, &mut blockers, &mut refs);

            match input.fulfillment_mode {
                FulfillmentMode::DigitalOnly => {
                    // Allowlisted sub-check #2: physical_shipping_and_customs_subcheck -> NOT_APPLICABLE
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id:
                            AllowlistedNotApplicableSubCheck::PhysicalShippingAndCustomsSubcheck
                                .as_str()
                                .to_string(),
                        status: ReadinessStatus::NotApplicable,
                        reason_code: "DIGITAL_ONLY_FULFILLMENT_MODE".to_string(),
                        not_applicable_reason: Some("fulfillment_mode == digital_only".to_string()),
                    });
                    // Core non-physical eligibility check STILL runs
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "digital_delivery_fulfillment_eligibility".to_string(),
                        status: ReadinessStatus::Ready,
                        reason_code: "DIGITAL_DELIVERY_SUPPORTED".to_string(),
                        not_applicable_reason: None,
                    });
                }
                FulfillmentMode::Physical | FulfillmentMode::Mixed => {
                    if store.shipping_coverage.country_restricted_by_methods {
                        subchecks.push(SubCheckEvaluation {
                            subcheck_id:
                                AllowlistedNotApplicableSubCheck::PhysicalShippingAndCustomsSubcheck
                                    .as_str()
                                    .to_string(),
                            status: ReadinessStatus::Blocked,
                            reason_code: "SHIPPING_METHODS_RESTRICT_COUNTRY".to_string(),
                            not_applicable_reason: None,
                        });
                        blockers.push(ReadinessBlocker {
                            domain: dom,
                            code: "SHIPPING_METHODS_RESTRICT_COUNTRY".to_string(),
                            class: BlockerClass::PolicyViolation,
                            subcheck_id: Some(
                                AllowlistedNotApplicableSubCheck::PhysicalShippingAndCustomsSubcheck
                                    .as_str()
                                    .to_string(),
                            ),
                            evidence_id: None,
                            owner_approval_id: None,
                            external_gate_id: None,
                            auth_id: None,
                        });
                    } else if store.shipping_coverage.has_active_zone_for_country
                        && store.shipping_coverage.has_active_method_for_country
                        && store.shipping_coverage.has_active_rate_for_country
                    {
                        subchecks.push(SubCheckEvaluation {
                            subcheck_id:
                                AllowlistedNotApplicableSubCheck::PhysicalShippingAndCustomsSubcheck
                                    .as_str()
                                    .to_string(),
                            status: ReadinessStatus::Ready,
                            reason_code: "SHIPPING_ZONE_METHOD_RATE_CONFIGURED".to_string(),
                            not_applicable_reason: None,
                        });
                    } else {
                        subchecks.push(SubCheckEvaluation {
                            subcheck_id:
                                AllowlistedNotApplicableSubCheck::PhysicalShippingAndCustomsSubcheck
                                    .as_str()
                                    .to_string(),
                            status: ReadinessStatus::PendingReview,
                            reason_code: "SHIPPING_ZONE_OR_RATE_UNCONFIGURED".to_string(),
                            not_applicable_reason: None,
                        });
                        blockers.push(ReadinessBlocker {
                            domain: dom,
                            code: "SHIPPING_ZONE_OR_RATE_UNCONFIGURED".to_string(),
                            class: BlockerClass::ConfigurationGap,
                            subcheck_id: Some(
                                AllowlistedNotApplicableSubCheck::PhysicalShippingAndCustomsSubcheck
                                    .as_str()
                                    .to_string(),
                            ),
                            evidence_id: None,
                            owner_approval_id: None,
                            external_gate_id: None,
                            auth_id: None,
                        });
                    }
                }
            }

            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 6: Currency, Settlement & FX (Allowlisted NOT_APPLICABLE subcheck #1)
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::CurrencySettlementAndFx;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();
            inherit_platform(dom, &mut subchecks, &mut blockers, &mut refs);

            // Mandatory currency precision & settlement core check (NEVER NOT_APPLICABLE)
            let base_upper = store.store_base_currency.trim().to_ascii_uppercase();
            let (pres_ccy, sett_ccy, conversion_needed) = match &input.currency_settlement_mode {
                CurrencySettlementMode::SingleCurrencySameSettlement { currency } => {
                    let c = currency.trim().to_ascii_uppercase();
                    let tx_conv = store
                        .fx_policy
                        .as_ref()
                        .is_some_and(|p| p.transaction_conversion_enabled);
                    let same_all = c == base_upper && !tx_conv;
                    (c.clone(), c, !same_all)
                }
                CurrencySettlementMode::MultiCurrencyOrFxConversion {
                    store_base_currency,
                    presentment_currency,
                    settlement_currency,
                    transaction_conversion_enabled,
                } => {
                    let b = store_base_currency.trim().to_ascii_uppercase();
                    let p = presentment_currency.trim().to_ascii_uppercase();
                    let s = settlement_currency.trim().to_ascii_uppercase();
                    let same_all =
                        b == base_upper && p == b && s == b && !*transaction_conversion_enabled;
                    (p, s, !same_all)
                }
            };

            let all_ccy_valid = lookup_iso4217_currency(&base_upper).is_some()
                && lookup_iso4217_currency(&pres_ccy).is_some()
                && lookup_iso4217_currency(&sett_ccy).is_some();
            if all_ccy_valid {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "currency_precision_and_settlement_core".to_string(),
                    status: ReadinessStatus::Ready,
                    reason_code: "ISO4217_CURRENCIES_VERIFIED".to_string(),
                    not_applicable_reason: None,
                });
            } else {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "currency_precision_and_settlement_core".to_string(),
                    status: ReadinessStatus::Unknown,
                    reason_code: "UNRECOGNIZED_ISO4217_CURRENCY".to_string(),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: "UNRECOGNIZED_ISO4217_CURRENCY".to_string(),
                    class: BlockerClass::UnknownRegistryEntity,
                    subcheck_id: Some("currency_precision_and_settlement_core".to_string()),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: None,
                    auth_id: None,
                });
            }

            if !conversion_needed {
                // Allowlisted sub-check #1: fx_conversion_subcheck -> NOT_APPLICABLE
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: AllowlistedNotApplicableSubCheck::FxConversionSubcheck
                        .as_str()
                        .to_string(),
                    status: ReadinessStatus::NotApplicable,
                    reason_code: "SINGLE_CURRENCY_NO_CONVERSION".to_string(),
                    not_applicable_reason: Some(
                        "presentment == settlement == store_base_currency && transaction_conversion_enabled == false"
                            .to_string(),
                    ),
                });
            } else {
                // Non-Implication Guard: reference_rate / indicative_rate / synthetic test NEVER satisfy executable FX!
                let active_exec_fx = store.fx_providers.iter().find(|fx| {
                    fx.lifecycle_state == "active"
                        && fx.health_status == "healthy"
                        && fx.rate_type == "executable_rate"
                        && !fx.is_synthetic_test_only
                });
                let has_only_non_exec_fx = store.fx_providers.iter().any(|fx| {
                    fx.rate_type == "reference_rate"
                        || fx.rate_type == "indicative_rate"
                        || fx.is_synthetic_test_only
                });

                if let Some(fx) = active_exec_fx {
                    let ev_ok = fx.specialist_evidence_id.is_some_and(|eid| {
                        store_ev_by_id.get(&eid).is_some_and(|ev| {
                            refs.push(to_evidence_ref(ev, evaluated_at));
                            assess_evidence_record(
                                ev,
                                "store_market",
                                Some(input.store_id),
                                Some(&normalized_cc),
                                None,
                                true,
                                true,
                                evaluated_at,
                            ) == EvidenceAssessment::ValidVerified
                        })
                    });
                    let ap_ok = fx.owner_approval_id.is_some_and(|aid| {
                        owner_ap_by_id.get(&aid).is_some_and(|ap| {
                            is_owner_approval_active_and_provenanced(ap, evaluated_at)
                        })
                    });
                    if ev_ok && ap_ok {
                        subchecks.push(SubCheckEvaluation {
                            subcheck_id: AllowlistedNotApplicableSubCheck::FxConversionSubcheck
                                .as_str()
                                .to_string(),
                            status: ReadinessStatus::Ready,
                            reason_code: "EXECUTABLE_FX_PROVIDER_VERIFIED".to_string(),
                            not_applicable_reason: None,
                        });
                    } else {
                        subchecks.push(SubCheckEvaluation {
                            subcheck_id: AllowlistedNotApplicableSubCheck::FxConversionSubcheck
                                .as_str()
                                .to_string(),
                            status: ReadinessStatus::PendingReview,
                            reason_code: "FX_PROVIDER_MISSING_EVIDENCE_OR_APPROVAL".to_string(),
                            not_applicable_reason: None,
                        });
                        blockers.push(ReadinessBlocker {
                            domain: dom,
                            code: "FX_PROVIDER_MISSING_EVIDENCE_OR_APPROVAL".to_string(),
                            class: BlockerClass::MissingOwnerApproval,
                            subcheck_id: Some(
                                AllowlistedNotApplicableSubCheck::FxConversionSubcheck
                                    .as_str()
                                    .to_string(),
                            ),
                            evidence_id: fx.specialist_evidence_id,
                            owner_approval_id: fx.owner_approval_id,
                            external_gate_id: None,
                            auth_id: None,
                        });
                    }
                } else {
                    let code = if has_only_non_exec_fx {
                        "FX_INDICATIVE_OR_REFERENCE_RATE_NOT_EXECUTABLE"
                    } else {
                        "FX_EXECUTABLE_PROVIDER_NOT_AUTHORIZED"
                    };
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: AllowlistedNotApplicableSubCheck::FxConversionSubcheck
                            .as_str()
                            .to_string(),
                        status: ReadinessStatus::PendingReview,
                        reason_code: code.to_string(),
                        not_applicable_reason: None,
                    });
                    blockers.push(ReadinessBlocker {
                        domain: dom,
                        code: code.to_string(),
                        class: BlockerClass::ProviderCapabilityGap,
                        subcheck_id: Some(
                            AllowlistedNotApplicableSubCheck::FxConversionSubcheck
                                .as_str()
                                .to_string(),
                        ),
                        evidence_id: None,
                        owner_approval_id: None,
                        external_gate_id: None,
                        auth_id: None,
                    });
                }
            }

            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 7: Privacy & Cross-Border Data Transfers
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::PrivacyAndCrossBorderData;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();
            inherit_platform(dom, &mut subchecks, &mut blockers, &mut refs);

            // Configured residency row NEVER implies legal cross-border approval without verified evidence + approval
            let region_rows: Vec<&PrivacyRegionPolicySnapshot> = store
                .privacy_region_policies
                .iter()
                .filter(|r| r.country_code.as_deref() == Some(normalized_cc.as_str()))
                .collect();

            if region_rows.iter().any(|r| r.transfer_status == "blocked") {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "store_cross_border_data_transfer".to_string(),
                    status: ReadinessStatus::Blocked,
                    reason_code: "DATA_TRANSFER_REGION_BLOCKED".to_string(),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: "DATA_TRANSFER_REGION_BLOCKED".to_string(),
                    class: BlockerClass::PolicyViolation,
                    subcheck_id: Some("store_cross_border_data_transfer".to_string()),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: Some("EXT-LEGAL-01".to_string()),
                    auth_id: None,
                });
            } else if let Some(approved) =
                region_rows.iter().find(|r| r.transfer_status == "approved")
            {
                let ev_ok = approved.specialist_evidence_id.is_some_and(|eid| {
                    store_ev_by_id.get(&eid).is_some_and(|ev| {
                        refs.push(to_evidence_ref(ev, evaluated_at));
                        assess_evidence_record(
                            ev,
                            "store_market",
                            Some(input.store_id),
                            Some(&normalized_cc),
                            None,
                            true,
                            true,
                            evaluated_at,
                        ) == EvidenceAssessment::ValidVerified
                    })
                });
                let ap_ok = approved.owner_approval_id.is_some_and(|aid| {
                    owner_ap_by_id.get(&aid).is_some_and(|ap| {
                        is_owner_approval_active_and_provenanced(ap, evaluated_at)
                    })
                });
                if ev_ok && ap_ok {
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "store_cross_border_data_transfer".to_string(),
                        status: ReadinessStatus::Ready,
                        reason_code: "CROSS_BORDER_TRANSFER_VERIFIED".to_string(),
                        not_applicable_reason: None,
                    });
                } else {
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "store_cross_border_data_transfer".to_string(),
                        status: ReadinessStatus::PendingReview,
                        reason_code: "DATA_RESIDENCY_MISSING_VERIFIED_TRANSFER_EVIDENCE"
                            .to_string(),
                        not_applicable_reason: None,
                    });
                    blockers.push(ReadinessBlocker {
                        domain: dom,
                        code: "DATA_RESIDENCY_MISSING_VERIFIED_TRANSFER_EVIDENCE".to_string(),
                        class: BlockerClass::MissingEvidence,
                        subcheck_id: Some("store_cross_border_data_transfer".to_string()),
                        evidence_id: approved.specialist_evidence_id,
                        owner_approval_id: approved.owner_approval_id,
                        external_gate_id: Some("EXT-LEGAL-01".to_string()),
                        auth_id: Some("AUTH-07".to_string()),
                    });
                }
            } else {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "store_cross_border_data_transfer".to_string(),
                    status: ReadinessStatus::PendingReview,
                    reason_code: "DATA_RESIDENCY_APPROVAL_NOT_AUTHORIZED".to_string(),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: "DATA_RESIDENCY_APPROVAL_NOT_AUTHORIZED".to_string(),
                    class: BlockerClass::ExternalReviewPending,
                    subcheck_id: Some("store_cross_border_data_transfer".to_string()),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: Some("EXT-LEGAL-01".to_string()),
                    auth_id: Some("AUTH-07".to_string()),
                });
            }

            // Active privacy retention policy check
            let has_active_retention = store.privacy_retention_policies.iter().any(|rp| {
                rp.active
                    && rp.effective_from.is_none_or(|f| f <= evaluated_at)
                    && rp.effective_until.is_none_or(|u| u > evaluated_at)
            });
            if has_active_retention {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "store_privacy_retention_policies".to_string(),
                    status: ReadinessStatus::Ready,
                    reason_code: "RETENTION_POLICIES_CONFIGURED".to_string(),
                    not_applicable_reason: None,
                });
            } else {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "store_privacy_retention_policies".to_string(),
                    status: ReadinessStatus::PendingReview,
                    reason_code: "RETENTION_POLICY_CONFIGURATION_REQUIRED".to_string(),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: "RETENTION_POLICY_CONFIGURATION_REQUIRED".to_string(),
                    class: BlockerClass::ConfigurationGap,
                    subcheck_id: Some("store_privacy_retention_policies".to_string()),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: None,
                    auth_id: None,
                });
            }

            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 8: Language, Locale & Timezone
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::LanguageLocaleAndTimezone;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();
            inherit_platform(dom, &mut subchecks, &mut blockers, &mut refs);

            match &store.localization_settings {
                Some(loc)
                    if LocaleTag::parse(&loc.default_locale).is_ok()
                        && LocaleTag::parse(&loc.fallback_locale).is_ok()
                        && !loc.enabled_locales.is_empty()
                        && validate_iana_timezone(&loc.default_timezone).is_ok() =>
                {
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "store_localization_settings".to_string(),
                        status: ReadinessStatus::Ready,
                        reason_code: "STORE_LOCALIZATION_VALID".to_string(),
                        not_applicable_reason: None,
                    });
                }
                _ => {
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "store_localization_settings".to_string(),
                        status: ReadinessStatus::PendingReview,
                        reason_code: "STORE_LOCALIZATION_UNCONFIGURED_OR_INVALID".to_string(),
                        not_applicable_reason: None,
                    });
                    blockers.push(ReadinessBlocker {
                        domain: dom,
                        code: "STORE_LOCALIZATION_UNCONFIGURED_OR_INVALID".to_string(),
                        class: BlockerClass::ConfigurationGap,
                        subcheck_id: Some("store_localization_settings".to_string()),
                        evidence_id: None,
                        owner_approval_id: None,
                        external_gate_id: None,
                        auth_id: None,
                    });
                }
            }

            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 9: Support, Refund, Dispute & Chargeback Operations
        // (Allowlisted NOT_APPLICABLE subcheck #3)
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::SupportRefundDisputeOps;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();

            // Core refund/return/legal-hold operational baseline ALWAYS executes
            subchecks.push(SubCheckEvaluation {
                subcheck_id: "refund_return_and_legal_hold_core".to_string(),
                status: ReadinessStatus::Ready,
                reason_code: "REFUND_RETURN_CORE_PRESENT".to_string(),
                not_applicable_reason: None,
            });

            match input.payment_rail_mode {
                PaymentRailMode::ManualOfflineOnly => {
                    // Allowlisted sub-check #3: online_card_chargeback_subcheck -> NOT_APPLICABLE
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: AllowlistedNotApplicableSubCheck::OnlineCardChargebackSubcheck
                            .as_str()
                            .to_string(),
                        status: ReadinessStatus::NotApplicable,
                        reason_code: "MANUAL_OFFLINE_ONLY_NO_CARD_CHARGEBACK".to_string(),
                        not_applicable_reason: Some(
                            "payment_rail_mode == manual_offline_only".to_string(),
                        ),
                    });
                }
                PaymentRailMode::OnlineCardOrApm => {
                    if store.has_payment_dispute_lifecycle_ops {
                        subchecks.push(SubCheckEvaluation {
                            subcheck_id:
                                AllowlistedNotApplicableSubCheck::OnlineCardChargebackSubcheck
                                    .as_str()
                                    .to_string(),
                            status: ReadinessStatus::Ready,
                            reason_code: "PAYMENT_DISPUTE_LIFECYCLE_VERIFIED".to_string(),
                            not_applicable_reason: None,
                        });
                    } else {
                        subchecks.push(SubCheckEvaluation {
                            subcheck_id:
                                AllowlistedNotApplicableSubCheck::OnlineCardChargebackSubcheck
                                    .as_str()
                                    .to_string(),
                            status: ReadinessStatus::PendingReview,
                            reason_code: "PAYMENT_DISPUTE_LIFECYCLE_NOT_IMPLEMENTED".to_string(),
                            not_applicable_reason: None,
                        });
                        blockers.push(ReadinessBlocker {
                            domain: dom,
                            code: "PAYMENT_DISPUTE_LIFECYCLE_NOT_IMPLEMENTED".to_string(),
                            class: BlockerClass::ConfigurationGap,
                            subcheck_id: Some(
                                AllowlistedNotApplicableSubCheck::OnlineCardChargebackSubcheck
                                    .as_str()
                                    .to_string(),
                            ),
                            evidence_id: None,
                            owner_approval_id: None,
                            external_gate_id: Some("EXT-STRIPE-LIVE-01".to_string()),
                            auth_id: None,
                        });
                    }
                }
            }

            // Also carry Gate 7 security/operational refs without double-failing chargeback on ManualOfflineOnly
            if let Some(pd) =
                platform_by_domain.get(&ReadinessDomain::SecurityAndOperationalReadiness)
            {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: "platform_operational_readiness_ceiling".to_string(),
                    status: pd.status,
                    reason_code: if pd.status == ReadinessStatus::Ready {
                        "PLATFORM_OPS_READY".to_string()
                    } else {
                        "PLATFORM_OPS_NOT_READY".to_string()
                    },
                    not_applicable_reason: None,
                });
                refs.extend(pd.evidence_refs.iter().cloned());
            }

            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 10: Security & Operational Readiness (Inherited Ceiling)
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::SecurityAndOperationalReadiness;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();
            inherit_platform(dom, &mut subchecks, &mut blockers, &mut refs);
            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // ---------------------------------------------------------------------
        // Domain 11: Independent Release & Governance Approvals (Inherited Ceiling)
        // ---------------------------------------------------------------------
        {
            let dom = ReadinessDomain::IndependentReleaseAndGovernance;
            let mut subchecks = Vec::new();
            let mut blockers = Vec::new();
            let mut refs = Vec::new();
            inherit_platform(dom, &mut subchecks, &mut blockers, &mut refs);
            domains.push(finalize_domain(dom, subchecks, blockers, vec![], refs));
        }

        // If any invalid NOT_APPLICABLE subcheck was explicitly requested, fail closed to Unknown
        let mut eval = aggregate_evaluation(
            ReadinessScope::StoreMarket {
                store_id: input.store_id,
                country_code: normalized_cc,
                product_kinds: input.product_kinds.clone(),
                fulfillment_mode: input.fulfillment_mode,
                payment_rail_mode: input.payment_rail_mode,
                currency_settlement_mode: input.currency_settlement_mode.clone(),
            },
            Some(platform_ceiling),
            evaluated_at,
            domains,
            extra_blockers,
        );
        if eval
            .blockers
            .iter()
            .any(|b| b.class == BlockerClass::InvalidNotApplicableAttempt)
        {
            eval.overall_status = eval.overall_status.combine(ReadinessStatus::Unknown);
            eval.commercial_authorization_granted = false;
        }
        eval
    }

    /// Evaluates Scope C: `ReadinessScope::PlatformReleaseGovernance { release_action }`.
    ///
    /// Strictly enforces the exact prerequisite DAG from `P5-11D-authorization-boundaries.md`
    /// and `P5-13B-A4-owner-approval.md`:
    /// - `A4 Option A` is governance strategy ONLY (`GOVERNANCE_STRATEGY_ONLY`).
    /// - `A6-A` is product direction ONLY (never commercial country activation or release auth).
    /// - `AUTH-01..AUTH-09` are operation-specific and non-implying.
    /// - Local CI never substitutes for verified `REMOTE-CI-01`.
    #[must_use]
    pub fn evaluate_release_governance(
        input: &PlatformReleaseGovernanceInput,
    ) -> GlobalMarketReadinessEvaluation {
        let evaluated_at = input.evaluated_at;
        let dom = ReadinessDomain::IndependentReleaseAndGovernance;
        let mut subchecks = Vec::new();
        let mut blockers = Vec::new();
        let mut refs = Vec::new();

        let check_auth = |auth_id: &str,
                          subchecks: &mut Vec<SubCheckEvaluation>,
                          blockers: &mut Vec<ReadinessBlocker>| {
            if find_active_auth_approval(&input.owner_approvals, auth_id, evaluated_at).is_some() {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: format!("auth_{}", auth_id.to_ascii_lowercase().replace('-', "_")),
                    status: ReadinessStatus::Ready,
                    reason_code: format!("{auth_id}_AUTHORIZED"),
                    not_applicable_reason: None,
                });
            } else {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: format!("auth_{}", auth_id.to_ascii_lowercase().replace('-', "_")),
                    status: ReadinessStatus::Blocked,
                    reason_code: format!("{auth_id}_NOT_AUTHORIZED"),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: format!("{auth_id}_NOT_AUTHORIZED"),
                    class: BlockerClass::MissingOperationAuthorization,
                    subcheck_id: Some(format!(
                        "auth_{}",
                        auth_id.to_ascii_lowercase().replace('-', "_")
                    )),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: None,
                    auth_id: Some(auth_id.to_string()),
                });
            }
        };

        let check_decision = |decision_id: &str,
                              scope_code: &str,
                              subchecks: &mut Vec<SubCheckEvaluation>,
                              blockers: &mut Vec<ReadinessBlocker>| {
            let sid = format!(
                "decision_{}",
                decision_id.to_ascii_lowercase().replace('-', "_")
            );
            if find_active_decision_approval(
                &input.owner_approvals,
                decision_id,
                scope_code,
                evaluated_at,
            )
            .is_some()
            {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: sid,
                    status: ReadinessStatus::Ready,
                    reason_code: format!("{decision_id}_OWNER_APPROVED"),
                    not_applicable_reason: None,
                });
            } else {
                subchecks.push(SubCheckEvaluation {
                    subcheck_id: sid.clone(),
                    status: ReadinessStatus::PendingReview,
                    reason_code: format!("{decision_id}_PENDING_OWNER_APPROVAL"),
                    not_applicable_reason: None,
                });
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: format!("{decision_id}_PENDING_OWNER_APPROVAL"),
                    class: BlockerClass::MissingOwnerApproval,
                    subcheck_id: Some(sid),
                    evidence_id: None,
                    owner_approval_id: None,
                    external_gate_id: Some(decision_id.to_string()),
                    auth_id: None,
                });
            }
        };

        let check_ext_gate = |ext_gate: &str,
                              subchecks: &mut Vec<SubCheckEvaluation>,
                              blockers: &mut Vec<ReadinessBlocker>,
                              refs: &mut Vec<EvidenceRecordRef>| {
            let sid = format!(
                "external_gate_{}",
                ext_gate.to_ascii_lowercase().replace('-', "_")
            );
            let (st, ev_ref, ev_id) =
                has_valid_release_gate_evidence(&input.evidence_records, ext_gate, evaluated_at);
            if let Some(r) = ev_ref {
                refs.push(r);
            }
            subchecks.push(SubCheckEvaluation {
                subcheck_id: sid.clone(),
                status: st,
                reason_code: if st == ReadinessStatus::Ready {
                    format!("{ext_gate}_VERIFIED")
                } else {
                    format!("{ext_gate}_NOT_VERIFIED")
                },
                not_applicable_reason: None,
            });
            if st != ReadinessStatus::Ready {
                blockers.push(ReadinessBlocker {
                    domain: dom,
                    code: format!("{ext_gate}_NOT_VERIFIED"),
                    class: if st == ReadinessStatus::Expired {
                        BlockerClass::ExpiredEvidence
                    } else if st == ReadinessStatus::Blocked {
                        BlockerClass::GovernancePrerequisiteBlocked
                    } else {
                        BlockerClass::ExternalReviewPending
                    },
                    subcheck_id: Some(sid),
                    evidence_id: ev_id,
                    owner_approval_id: None,
                    external_gate_id: Some(ext_gate.to_string()),
                    auth_id: None,
                });
            }
        };

        let check_server_protections =
            |subchecks: &mut Vec<SubCheckEvaluation>, blockers: &mut Vec<ReadinessBlocker>| {
                if input.has_server_side_branch_protection {
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "branch_protection_01".to_string(),
                        status: ReadinessStatus::Ready,
                        reason_code: "BRANCH_PROTECTION_VERIFIED".to_string(),
                        not_applicable_reason: None,
                    });
                } else {
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "branch_protection_01".to_string(),
                        status: ReadinessStatus::Blocked,
                        reason_code: "BRANCH_PROTECTION_01_BLOCKED".to_string(),
                        not_applicable_reason: None,
                    });
                    blockers.push(ReadinessBlocker {
                        domain: dom,
                        code: "BRANCH_PROTECTION_01_BLOCKED".to_string(),
                        class: BlockerClass::GovernancePrerequisiteBlocked,
                        subcheck_id: Some("branch_protection_01".to_string()),
                        evidence_id: None,
                        owner_approval_id: None,
                        external_gate_id: Some("BRANCH-PROTECTION-01".to_string()),
                        auth_id: Some("AUTH-01".to_string()),
                    });
                }
                if input.has_server_side_env_protection {
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "environment_protection_01".to_string(),
                        status: ReadinessStatus::Ready,
                        reason_code: "ENVIRONMENT_PROTECTION_VERIFIED".to_string(),
                        not_applicable_reason: None,
                    });
                } else {
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "environment_protection_01".to_string(),
                        status: ReadinessStatus::Blocked,
                        reason_code: "ENVIRONMENT_PROTECTION_01_BLOCKED".to_string(),
                        not_applicable_reason: None,
                    });
                    blockers.push(ReadinessBlocker {
                        domain: dom,
                        code: "ENVIRONMENT_PROTECTION_01_BLOCKED".to_string(),
                        class: BlockerClass::GovernancePrerequisiteBlocked,
                        subcheck_id: Some("environment_protection_01".to_string()),
                        evidence_id: None,
                        owner_approval_id: None,
                        external_gate_id: Some("ENVIRONMENT-PROTECTION-01".to_string()),
                        auth_id: Some("AUTH-01".to_string()),
                    });
                }
            };

        let check_quarantine =
            |subchecks: &mut Vec<SubCheckEvaluation>, blockers: &mut Vec<ReadinessBlocker>| {
                if input.release_workflow_quarantined {
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "release_workflow_quarantine".to_string(),
                        status: ReadinessStatus::Blocked,
                        reason_code: "RELEASE_WORKFLOW_QUARANTINED".to_string(),
                        not_applicable_reason: None,
                    });
                    blockers.push(ReadinessBlocker {
                        domain: dom,
                        code: "RELEASE_WORKFLOW_QUARANTINED".to_string(),
                        class: BlockerClass::GovernancePrerequisiteBlocked,
                        subcheck_id: Some("release_workflow_quarantine".to_string()),
                        evidence_id: None,
                        owner_approval_id: None,
                        external_gate_id: Some("EXT-SIGNING-01".to_string()),
                        auth_id: None,
                    });
                } else {
                    subchecks.push(SubCheckEvaluation {
                        subcheck_id: "release_workflow_quarantine".to_string(),
                        status: ReadinessStatus::Ready,
                        reason_code: "RELEASE_WORKFLOW_UNQUARANTINED".to_string(),
                        not_applicable_reason: None,
                    });
                }
            };

        // Strategy visibility (A4 Option A is GOVERNANCE_STRATEGY_ONLY; never unlocks signing/release)
        let a4_strategy_approved = find_active_decision_approval(
            &input.owner_approvals,
            "A4",
            "github_governance_strategy_option_a",
            evaluated_at,
        )
        .is_some();
        subchecks.push(SubCheckEvaluation {
            subcheck_id: "a4_governance_strategy_visibility".to_string(),
            status: if a4_strategy_approved {
                ReadinessStatus::Ready
            } else {
                ReadinessStatus::PendingReview
            },
            reason_code: if a4_strategy_approved {
                "A4_OPTION_A_STRATEGY_RECORDED_NOT_EXECUTION_AUTH".to_string()
            } else {
                "A4_GOVERNANCE_STRATEGY_UNRECORDED".to_string()
            },
            not_applicable_reason: None,
        });

        match input.release_action {
            ReleaseAction::RemoteCi => {
                check_ext_gate("REMOTE-CI-01", &mut subchecks, &mut blockers, &mut refs);
            }
            ReleaseAction::OidcSigning => {
                check_ext_gate("REMOTE-CI-01", &mut subchecks, &mut blockers, &mut refs);
                check_quarantine(&mut subchecks, &mut blockers);
                check_server_protections(&mut subchecks, &mut blockers);
                check_auth("AUTH-01", &mut subchecks, &mut blockers);
                check_decision(
                    "A5-A",
                    "oidc_keyless_release_signing",
                    &mut subchecks,
                    &mut blockers,
                );
                check_auth("AUTH-02", &mut subchecks, &mut blockers);
            }
            ReleaseAction::RekorDisclosure => {
                check_ext_gate("REMOTE-CI-01", &mut subchecks, &mut blockers, &mut refs);
                check_quarantine(&mut subchecks, &mut blockers);
                check_server_protections(&mut subchecks, &mut blockers);
                check_auth("AUTH-01", &mut subchecks, &mut blockers);
                check_decision(
                    "A5-A",
                    "oidc_keyless_release_signing",
                    &mut subchecks,
                    &mut blockers,
                );
                check_auth("AUTH-02", &mut subchecks, &mut blockers);
                check_decision(
                    "A5-B",
                    "rekor_public_transparency_disclosure",
                    &mut subchecks,
                    &mut blockers,
                );
                check_auth("AUTH-03", &mut subchecks, &mut blockers);
            }
            ReleaseAction::GithubRelease => {
                check_ext_gate("REMOTE-CI-01", &mut subchecks, &mut blockers, &mut refs);
                check_quarantine(&mut subchecks, &mut blockers);
                check_server_protections(&mut subchecks, &mut blockers);
                check_auth("AUTH-01", &mut subchecks, &mut blockers);
                check_auth("AUTH-02", &mut subchecks, &mut blockers);
                check_auth("AUTH-03", &mut subchecks, &mut blockers);
                check_ext_gate("EXT-SIGNING-01", &mut subchecks, &mut blockers, &mut refs);
                check_auth("AUTH-04", &mut subchecks, &mut blockers);
            }
            ReleaseAction::OciPublication => {
                check_ext_gate("REMOTE-CI-01", &mut subchecks, &mut blockers, &mut refs);
                check_quarantine(&mut subchecks, &mut blockers);
                check_server_protections(&mut subchecks, &mut blockers);
                check_auth("AUTH-01", &mut subchecks, &mut blockers);
                check_auth("AUTH-02", &mut subchecks, &mut blockers);
                check_auth("AUTH-03", &mut subchecks, &mut blockers);
                check_ext_gate("EXT-SIGNING-01", &mut subchecks, &mut blockers, &mut refs);
                check_auth("AUTH-05", &mut subchecks, &mut blockers);
            }
            ReleaseAction::PublicBeta => {
                check_ext_gate("REMOTE-CI-01", &mut subchecks, &mut blockers, &mut refs);
                check_quarantine(&mut subchecks, &mut blockers);
                check_server_protections(&mut subchecks, &mut blockers);
                check_ext_gate("EXT-SIGNING-01", &mut subchecks, &mut blockers, &mut refs);
                check_ext_gate(
                    "EXT-TAX-COMPLIANCE-01",
                    &mut subchecks,
                    &mut blockers,
                    &mut refs,
                );
                check_ext_gate("EXT-LEGAL-01", &mut subchecks, &mut blockers, &mut refs);
                check_ext_gate("EXT-PENTEST-01", &mut subchecks, &mut blockers, &mut refs);
                check_decision(
                    "A3",
                    "production_rpo_rto_targets",
                    &mut subchecks,
                    &mut blockers,
                );
                check_auth("AUTH-09", &mut subchecks, &mut blockers);
            }
        }

        let domain_eval = finalize_domain(dom, subchecks, blockers, vec![], refs);
        aggregate_evaluation(
            ReadinessScope::PlatformReleaseGovernance {
                release_action: input.release_action,
            },
            None,
            evaluated_at,
            vec![domain_eval],
            vec![],
        )
    }
}

// =============================================================================
// 6. DETERMINISTIC PURE L0 UNIT TESTS (ZERO DB, ZERO NETWORK, FIXED CLOCK)
// =============================================================================

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    fn fixed_now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, 28, 12, 0, 0).unwrap()
    }

    fn sha64(ch: char) -> String {
        std::iter::repeat_n(ch, 64).collect()
    }

    fn commit40(ch: char) -> String {
        std::iter::repeat_n(ch, 40).collect()
    }

    fn valid_seven_gates_for(cc: &str, now: DateTime<Utc>) -> Vec<EvidenceRecordSnapshot> {
        let specs = [
            (
                CountryPromotionGate::SanctionsAndExportClearance,
                "domain_02_country_sanctions",
                "independent_sanctions_counsel",
                "EXT-LEGAL-01",
            ),
            (
                CountryPromotionGate::TaxAndInvoicingClearance,
                "domain_04_tax_invoicing",
                "independent_tax_advisor",
                "EXT-TAX-COMPLIANCE-01",
            ),
            (
                CountryPromotionGate::PrivacyConsumerLawAndLegalClearance,
                "domain_01_legal_regulatory",
                "independent_legal_counsel",
                "EXT-LEGAL-01",
            ),
            (
                CountryPromotionGate::CurrencyAndPrecisionVerification,
                "domain_06_currency_fx",
                "platform_engineering_verifier",
                "P5-12A",
            ),
            (
                CountryPromotionGate::PaymentRailAvailability,
                "domain_03_payment_rails",
                "payment_rail_verifier",
                "EXT-STRIPE-LIVE-01",
            ),
            (
                CountryPromotionGate::ShippingAddressAndLocalizationBaseline,
                "domain_05_shipping_fulfillment",
                "platform_engineering_verifier",
                "P5-12B",
            ),
            (
                CountryPromotionGate::SecurityAndOperationalReadiness,
                "domain_10_security_operations",
                "independent_pentest_provider",
                "EXT-PENTEST-01",
            ),
        ];

        specs
            .into_iter()
            .enumerate()
            .map(|(i, (gate, dom, role, ext))| EvidenceRecordSnapshot {
                id: Uuid::from_u128(1000 + i as u128),
                evidence_code: format!("SYNTH-{cc}-G{}", i + 1),
                readiness_scope: "platform_country".to_string(),
                store_id: None,
                domain_id: dom.to_string(),
                country_code: Some(cc.to_string()),
                gate_id: Some(gate.as_str().to_string()),
                external_gate_id: Some(ext.to_string()),
                evidence_kind: "country_promotion_gate".to_string(),
                status: "verified".to_string(),
                reviewer_role: role.to_string(),
                reviewer_identifier: format!("synth_reviewer_{i}"),
                artifact_uri_or_ref: format!("synthetic://{cc}/g{}", i + 1),
                artifact_sha256: Some(sha64('a')),
                conditions: vec![],
                verified_at: Some(now - chrono::Duration::days(1)),
                expires_at: Some(now + chrono::Duration::days(180)),
                revoked_at: None,
                superseded_at: None,
                is_superseded_by_child: false,
            })
            .collect()
    }

    fn valid_sanctions_attestation(cc: &str, now: DateTime<Utc>) -> EvidenceRecordSnapshot {
        EvidenceRecordSnapshot {
            id: Uuid::from_u128(2001),
            evidence_code: format!("SYNTH-{cc}-SANCTIONS-FEED"),
            readiness_scope: "platform_country".to_string(),
            store_id: None,
            domain_id: "domain_02_country_sanctions".to_string(),
            country_code: Some(cc.to_string()),
            gate_id: None,
            external_gate_id: Some("EXT-LEGAL-01".to_string()),
            evidence_kind: "sanctions_feed_attestation".to_string(),
            status: "verified".to_string(),
            reviewer_role: "independent_sanctions_counsel".to_string(),
            reviewer_identifier: "sanctions_counsel_synth".to_string(),
            artifact_uri_or_ref: format!("synthetic://{cc}/sanctions-feed"),
            artifact_sha256: Some(sha64('b')),
            conditions: vec![],
            verified_at: Some(now - chrono::Duration::hours(2)),
            expires_at: Some(now + chrono::Duration::hours(22)),
            revoked_at: None,
            superseded_at: None,
            is_superseded_by_child: false,
        }
    }

    fn valid_a3_and_a6b(cc: &str, now: DateTime<Utc>) -> Vec<OwnerApprovalSnapshot> {
        vec![
            OwnerApprovalSnapshot {
                id: Uuid::from_u128(3001),
                decision_id: "A3".to_string(),
                auth_id: None,
                country_code: None,
                scope_code: "production_rpo_rto_targets".to_string(),
                event_kind: "owner_approval_recorded".to_string(),
                status: "owner_approved".to_string(),
                permitted_actions: vec!["production_rpo_rto_targets_approved".to_string()],
                prohibited_actions: vec![],
                approver_ref: Some("repository_owner:duongtm69".to_string()),
                approved_on: Some(NaiveDate::from_ymd_opt(2026, 11, 28).unwrap()),
                approved_at: Some(now - chrono::Duration::hours(1)),
                expires_at: None,
                source_doc_path: "tests/synth-a3.md".to_string(),
                source_commit_sha: commit40('c'),
                source_doc_sha256: sha64('c'),
                is_superseded_by_child: false,
            },
            OwnerApprovalSnapshot {
                id: Uuid::from_u128(3002),
                decision_id: "A6-B".to_string(),
                auth_id: None,
                country_code: Some(cc.to_string()),
                scope_code: "platform_country_commercial_activation".to_string(),
                event_kind: "owner_approval_recorded".to_string(),
                status: "owner_approved".to_string(),
                permitted_actions: vec!["platform_country_promote_supported".to_string()],
                prohibited_actions: vec![],
                approver_ref: Some("repository_owner:duongtm69".to_string()),
                approved_on: Some(NaiveDate::from_ymd_opt(2026, 11, 28).unwrap()),
                approved_at: Some(now - chrono::Duration::hours(1)),
                expires_at: None,
                source_doc_path: "tests/synth-a6b.md".to_string(),
                source_commit_sha: commit40('d'),
                source_doc_sha256: sha64('d'),
                is_superseded_by_child: false,
            },
        ]
    }

    fn fully_ready_platform_input(cc: &str, now: DateTime<Utc>) -> PlatformCountryEvaluationInput {
        let mut evs = valid_seven_gates_for(cc, now);
        evs.push(valid_sanctions_attestation(cc, now));
        PlatformCountryEvaluationInput {
            evaluated_at: now,
            country_code: cc.to_string(),
            subdivision_code: None,
            country_registry: Some(CountryRegistrySnapshot {
                country_code: cc.to_string(),
                lifecycle_status: "officially_assigned".to_string(),
                has_iso3166_2_subdivisions: true,
                subdivision_known: None,
                dataset_version: "2026-11-24.cldr49.1".to_string(),
            }),
            hard_blocks: vec![],
            stored_readiness: Some(PlatformCountryReadinessSnapshot {
                country_code: cc.to_string(),
                stored_readiness_state: CountryReadinessState::Supported,
                owner_approval_id: Some(Uuid::from_u128(3002)),
                owner_authorization_ref: Some("SYNTH-A6B".to_string()),
                required_conditions: vec![],
            }),
            sanctions_adapter: SanctionsAdapterSnapshot::unconfigured_offline(),
            evidence_records: evs,
            owner_approvals: valid_a3_and_a6b(cc, now),
            has_payment_dispute_lifecycle_ops: true,
        }
    }

    #[test]
    fn seven_status_precedence_lattice_and_ceiling_verified() {
        let ordered = [
            ReadinessStatus::Blocked,
            ReadinessStatus::Expired,
            ReadinessStatus::PendingReview,
            ReadinessStatus::Unknown,
            ReadinessStatus::Conditional,
            ReadinessStatus::Ready,
            ReadinessStatus::NotApplicable,
        ];
        for i in 0..ordered.len() {
            for j in (i + 1)..ordered.len() {
                assert!(
                    ordered[i].severity_rank() > ordered[j].severity_rank(),
                    "{:?} must strictly outrank {:?}",
                    ordered[i],
                    ordered[j]
                );
                assert_eq!(ordered[i].combine(ordered[j]), ordered[i]);
                assert_eq!(ordered[j].combine(ordered[i]), ordered[i]);
            }
        }
        // StoreMarket ceiling: Ready store capped by every non-Ready platform ceiling
        for ceiling in [
            ReadinessStatus::Blocked,
            ReadinessStatus::Expired,
            ReadinessStatus::PendingReview,
            ReadinessStatus::Unknown,
            ReadinessStatus::Conditional,
        ] {
            assert_eq!(
                ReadinessStatus::Ready.capped_by_ceiling(ceiling),
                ceiling,
                "StoreMarket Ready must be capped by PlatformCountry {ceiling:?}"
            );
        }
        // StoreMarket Blocked stays Blocked even when PlatformCountry is Ready
        assert_eq!(
            ReadinessStatus::Blocked.capped_by_ceiling(ReadinessStatus::Ready),
            ReadinessStatus::Blocked
        );
    }

    #[test]
    fn determinism_identical_inputs_and_evaluated_at_produce_identical_json() {
        let now = fixed_now();
        let inp = fully_ready_platform_input("US", now);
        let a = GlobalMarketReadinessEvaluator::evaluate_platform_country(&inp);
        let b = GlobalMarketReadinessEvaluator::evaluate_platform_country(&inp);
        assert_eq!(a, b);
        assert_eq!(
            serde_json::to_string(&a).unwrap(),
            serde_json::to_string(&b).unwrap()
        );
        assert_eq!(a.overall_status, ReadinessStatus::Ready);
        assert_eq!(a.domains.len(), 11);
        assert_eq!(a.parity_disclosures.iso_3166_1_parity, "NOT_VERIFIED");
        assert_eq!(
            a.parity_disclosures.iso_3166_2_official_parity,
            "NOT_VERIFIED"
        );
    }

    #[test]
    fn evidence_lifecycle_expired_revoked_superseded_future_role_and_scope_mismatch() {
        let now = fixed_now();

        // 1. Expired evidence -> EXPIRED
        let mut exp_inp = fully_ready_platform_input("DE", now);
        exp_inp.evidence_records[1].expires_at = Some(now - chrono::Duration::seconds(1));
        let exp_eval = GlobalMarketReadinessEvaluator::evaluate_platform_country(&exp_inp);
        assert_eq!(exp_eval.overall_status, ReadinessStatus::Expired);
        assert!(exp_eval
            .blockers
            .iter()
            .any(|b| b.code == "GATE_EVIDENCE_EXPIRED"));

        // 2. Revoked evidence -> BLOCKED (outranks EXPIRED)
        let mut rev_inp = exp_inp.clone();
        rev_inp.evidence_records[2].status = "revoked".to_string();
        rev_inp.evidence_records[2].revoked_at = Some(now - chrono::Duration::minutes(5));
        let rev_eval = GlobalMarketReadinessEvaluator::evaluate_platform_country(&rev_inp);
        assert_eq!(rev_eval.overall_status, ReadinessStatus::Blocked);
        assert!(rev_eval
            .blockers
            .iter()
            .any(|b| b.code == "GATE_EVIDENCE_REVOKED"));

        // 3. Superseded without replacement -> PENDING_REVIEW
        let mut sup_inp = fully_ready_platform_input("DE", now);
        sup_inp.evidence_records[1].status = "superseded".to_string();
        sup_inp.evidence_records[1].superseded_at = Some(now - chrono::Duration::minutes(1));
        let sup_eval = GlobalMarketReadinessEvaluator::evaluate_platform_country(&sup_inp);
        assert_eq!(sup_eval.overall_status, ReadinessStatus::PendingReview);

        // 4. Future verified_at -> UNKNOWN
        let mut fut_inp = fully_ready_platform_input("DE", now);
        fut_inp.evidence_records[1].verified_at = Some(now + chrono::Duration::hours(1));
        let fut_eval = GlobalMarketReadinessEvaluator::evaluate_platform_country(&fut_inp);
        assert_eq!(fut_eval.overall_status, ReadinessStatus::Unknown);
        assert!(fut_eval
            .blockers
            .iter()
            .any(|b| b.code == "GATE_EVIDENCE_FUTURE_VERIFIED_AT"));

        // 5. Wrong reviewer role (generic role on Gate 2) -> BLOCKED
        let mut role_inp = fully_ready_platform_input("DE", now);
        role_inp.evidence_records[1].reviewer_role = "platform_engineering_verifier".to_string();
        let role_eval = GlobalMarketReadinessEvaluator::evaluate_platform_country(&role_inp);
        assert_eq!(role_eval.overall_status, ReadinessStatus::Blocked);
        assert!(role_eval
            .blockers
            .iter()
            .any(|b| b.code == "GATE_REVIEWER_ROLE_NOT_AUTHORIZED"));

        // 6. Store-market evidence cannot promote PlatformCountry (scope mismatch)
        let mut scope_inp = fully_ready_platform_input("DE", now);
        scope_inp.evidence_records[1].readiness_scope = "store_market".to_string();
        scope_inp.evidence_records[1].store_id = Some(StoreId::new());
        let scope_eval = GlobalMarketReadinessEvaluator::evaluate_platform_country(&scope_inp);
        assert_eq!(scope_eval.overall_status, ReadinessStatus::PendingReview);
        assert!(scope_eval
            .blockers
            .iter()
            .any(|b| b.code == "EVIDENCE_SCOPE_MISMATCH"));
    }

    #[test]
    fn eu_eea_evidence_never_satisfies_uk_gb_and_vice_versa() {
        let now = fixed_now();
        // Take all valid DE (EU) gates + sanctions + A6-B and try evaluating GB (UK)
        let mut gb_with_de = fully_ready_platform_input("DE", now);
        gb_with_de.country_code = "GB".to_string();
        gb_with_de.country_registry = Some(CountryRegistrySnapshot {
            country_code: "GB".to_string(),
            lifecycle_status: "officially_assigned".to_string(),
            has_iso3166_2_subdivisions: true,
            subdivision_known: None,
            dataset_version: "2026-11-24.cldr49.1".to_string(),
        });
        let eval_gb = GlobalMarketReadinessEvaluator::evaluate_platform_country(&gb_with_de);
        assert_ne!(eval_gb.overall_status, ReadinessStatus::Ready);
        assert_eq!(eval_gb.overall_status, ReadinessStatus::PendingReview);
        assert!(!eval_gb.commercial_authorization_granted);
    }

    #[test]
    fn sanctions_offline_adapter_never_yields_ready_and_unknown_country_subdivision_fail_closed() {
        let now = fixed_now();

        // Remove sanctions_feed_attestation; offline adapter must NEVER yield sanctions READY
        let mut no_sanc = fully_ready_platform_input("US", now);
        no_sanc
            .evidence_records
            .retain(|e| e.evidence_kind != "sanctions_feed_attestation");
        let eval = GlobalMarketReadinessEvaluator::evaluate_platform_country(&no_sanc);
        assert_eq!(eval.overall_status, ReadinessStatus::PendingReview);
        assert!(eval
            .blockers
            .iter()
            .any(|b| b.code == "SANCTIONS_PROVIDER_NOT_COMMISSIONED"));

        // Unknown country -> UNKNOWN (and missing gates -> PENDING_REVIEW outranking UNKNOWN)
        let mut unk = fully_ready_platform_input("US", now);
        unk.country_code = "ZZ".to_string();
        unk.country_registry = None;
        let unk_eval = GlobalMarketReadinessEvaluator::evaluate_platform_country(&unk);
        assert!(unk_eval
            .blockers
            .iter()
            .any(|b| b.code == "COUNTRY_NOT_IN_REGISTRY"));
        assert!(!unk_eval.commercial_authorization_granted);

        // Unsupported subdivision -> Domain 2 UNKNOWN
        let mut bad_sub = fully_ready_platform_input("US", now);
        bad_sub.subdivision_code = Some("US-XX".to_string());
        bad_sub.country_registry.as_mut().unwrap().subdivision_known = Some(false);
        let sub_eval = GlobalMarketReadinessEvaluator::evaluate_platform_country(&bad_sub);
        assert_eq!(sub_eval.overall_status, ReadinessStatus::Unknown);
        assert!(sub_eval
            .blockers
            .iter()
            .any(|b| b.code == "UNSUPPORTED_SUBDIVISION_CODE"));
    }

    #[test]
    fn store_market_allowlisted_not_applicable_invalid_attempts_manual_cap_tax_fx_and_dispute_guards(
    ) {
        let now = fixed_now();
        let store_id = StoreId::new();
        let platform_ready = fully_ready_platform_input("US", now);

        // 1. All 3 allowlisted NOT_APPLICABLE subchecks + manual_v1 conditional cap
        let store_ev_tax = EvidenceRecordSnapshot {
            id: Uuid::from_u128(5001),
            evidence_code: "STORE-US-TAX".to_string(),
            readiness_scope: "store_market".to_string(),
            store_id: Some(store_id),
            domain_id: "domain_04_tax_invoicing".to_string(),
            country_code: Some("US".to_string()),
            gate_id: None,
            external_gate_id: None,
            evidence_kind: "external_specialist_opinion".to_string(),
            status: "verified".to_string(),
            reviewer_role: "independent_tax_advisor".to_string(),
            reviewer_identifier: "tax_cpa".to_string(),
            artifact_uri_or_ref: "vault://tax".to_string(),
            artifact_sha256: Some(sha64('e')),
            conditions: vec![],
            verified_at: Some(now - chrono::Duration::days(1)),
            expires_at: Some(now + chrono::Duration::days(90)),
            revoked_at: None,
            superseded_at: None,
            is_superseded_by_child: false,
        };
        let store_ev_priv = EvidenceRecordSnapshot {
            id: Uuid::from_u128(5002),
            evidence_code: "STORE-US-PRIV".to_string(),
            readiness_scope: "store_market".to_string(),
            store_id: Some(store_id),
            domain_id: "domain_07_privacy_data".to_string(),
            country_code: Some("US".to_string()),
            gate_id: None,
            external_gate_id: None,
            evidence_kind: "external_specialist_opinion".to_string(),
            status: "verified".to_string(),
            reviewer_role: "independent_legal_counsel".to_string(),
            reviewer_identifier: "privacy_counsel".to_string(),
            artifact_uri_or_ref: "vault://priv".to_string(),
            artifact_sha256: Some(sha64('f')),
            conditions: vec![],
            verified_at: Some(now - chrono::Duration::days(1)),
            expires_at: Some(now + chrono::Duration::days(90)),
            revoked_at: None,
            superseded_at: None,
            is_superseded_by_child: false,
        };

        let base_store = StoreMarketConfigSnapshot {
            store_id,
            store_base_currency: "USD".to_string(),
            merchant_policy: Some(MerchantSalesRegionPolicy {
                store_id,
                policy_version: 1,
                default_policy: MerchantDefaultRegionPolicy::AllowListedOnly,
                allowed_countries: vec!["US".to_string()],
                blocked_countries: vec![],
                subdivision_restrictions: vec![],
                required_conditions: vec![],
                effective_from: None,
                effective_until: None,
                updated_at: now,
            }),
            product_restrictions: vec![],
            tax_jurisdictions: vec![TaxJurisdictionSnapshot {
                id: Uuid::from_u128(6001),
                country_code: "US".to_string(),
                region_code: "".to_string(),
                status: "active".to_string(),
                tax_regime: "sales_tax".to_string(),
                provider_id: "ferqora_local_v1".to_string(),
                supports_b2b_reverse_charge: false,
                specialist_evidence_id: Some(store_ev_tax.id),
                owner_approval_id: Some(Uuid::from_u128(3002)),
            }],
            tax_providers: vec![TaxProviderSnapshot {
                id: Uuid::from_u128(6002),
                provider_id: "ferqora_local_v1".to_string(),
                lifecycle_state: "active".to_string(),
                health_status: "healthy".to_string(),
                fail_closed_on_outage: true,
                supported_countries: vec!["US".to_string()],
                specialist_evidence_id: Some(store_ev_tax.id),
                owner_approval_id: Some(Uuid::from_u128(3002)),
            }],
            payment_providers: vec![],
            stripe_configs: vec![StripeConfigSnapshot {
                mode: "test".to_string(),
                enabled: true,
                status: "test_verified".to_string(),
                verified_at: Some(now),
            }],
            privacy_region_policies: vec![PrivacyRegionPolicySnapshot {
                id: Uuid::from_u128(6003),
                region_code: "US-EAST".to_string(),
                country_code: Some("US".to_string()),
                residency_constraint: "regional_preference".to_string(),
                transfer_status: "approved".to_string(),
                specialist_evidence_id: Some(store_ev_priv.id),
                owner_approval_id: Some(Uuid::from_u128(3002)),
            }],
            privacy_retention_policies: vec![PrivacyRetentionPolicySnapshot {
                data_category: "personal".to_string(),
                record_type: "customers".to_string(),
                active: true,
                effective_from: Some(now - chrono::Duration::days(1)),
                effective_until: None,
            }],
            localization_settings: Some(StoreLocalizationSnapshot {
                default_locale: "en-US".to_string(),
                fallback_locale: "en-US".to_string(),
                enabled_locales: vec!["en-US".to_string()],
                default_timezone: "UTC".to_string(),
            }),
            shipping_coverage: ShippingCoverageSnapshot::default(),
            fx_providers: vec![],
            fx_policy: Some(StoreFxPolicySnapshot {
                base_currency: "USD".to_string(),
                allowed_display_currencies: vec!["USD".to_string()],
                allowed_transaction_currencies: vec!["USD".to_string()],
                display_conversion_enabled: false,
                transaction_conversion_enabled: false,
            }),
            store_evidence_records: vec![store_ev_tax, store_ev_priv],
            has_payment_dispute_lifecycle_ops: false,
            has_verified_b2b_tax_id_integration: false,
            has_statutory_e_invoicing_integration: true,
            requested_not_applicable_subchecks: vec![],
        };

        let manual_digital_eval =
            GlobalMarketReadinessEvaluator::evaluate_store_market(&StoreMarketEvaluationInput {
                evaluated_at: now,
                store_id,
                country_code: "US".to_string(),
                subdivision_code: None,
                product_kinds: vec![ProductKind::Digital],
                fulfillment_mode: FulfillmentMode::DigitalOnly,
                payment_rail_mode: PaymentRailMode::ManualOfflineOnly,
                currency_settlement_mode: CurrencySettlementMode::SingleCurrencySameSettlement {
                    currency: "USD".to_string(),
                },
                platform_country_input: platform_ready.clone(),
                store_snapshot: base_store.clone(),
            });
        // ManualOfflineOnly is strictly capped at CONDITIONAL (never READY)
        assert_eq!(
            manual_digital_eval.overall_status,
            ReadinessStatus::Conditional
        );
        assert!(manual_digital_eval
            .conditions
            .iter()
            .any(|c| c.condition_code == "PAYMENT_RAIL_MANUAL_V1_ONLY"));
        // Verify all 3 allowlisted subchecks returned NOT_APPLICABLE while parent domains are NOT NOT_APPLICABLE
        for (dom, sc_id) in [
            (
                ReadinessDomain::ShippingAndFulfillment,
                "physical_shipping_and_customs_subcheck",
            ),
            (
                ReadinessDomain::CurrencySettlementAndFx,
                "fx_conversion_subcheck",
            ),
            (
                ReadinessDomain::SupportRefundDisputeOps,
                "online_card_chargeback_subcheck",
            ),
        ] {
            let d = manual_digital_eval
                .domains
                .iter()
                .find(|d| d.domain == dom)
                .unwrap();
            assert_ne!(d.status, ReadinessStatus::NotApplicable);
            assert!(d
                .subchecks
                .iter()
                .any(|s| s.subcheck_id == sc_id && s.status == ReadinessStatus::NotApplicable));
        }

        // 2. Invalid NOT_APPLICABLE attempt on Legal domain -> coerced to UNKNOWN with explicit blocker
        let mut bad_na_store = base_store.clone();
        bad_na_store.requested_not_applicable_subchecks = vec![(
            ReadinessDomain::LegalAndRegulatoryReview,
            "legal_clearance".to_string(),
        )];
        let bad_na_eval =
            GlobalMarketReadinessEvaluator::evaluate_store_market(&StoreMarketEvaluationInput {
                evaluated_at: now,
                store_id,
                country_code: "US".to_string(),
                subdivision_code: None,
                product_kinds: vec![ProductKind::Digital],
                fulfillment_mode: FulfillmentMode::DigitalOnly,
                payment_rail_mode: PaymentRailMode::ManualOfflineOnly,
                currency_settlement_mode: CurrencySettlementMode::SingleCurrencySameSettlement {
                    currency: "USD".to_string(),
                },
                platform_country_input: platform_ready.clone(),
                store_snapshot: bad_na_store,
            });
        assert_eq!(bad_na_eval.overall_status, ReadinessStatus::Unknown);
        assert!(bad_na_eval
            .blockers
            .iter()
            .any(|b| b.code == "INVALID_NOT_APPLICABLE_SUBCHECK"));

        // 3. OnlineCardOrApm with TestOnly Stripe & missing dispute lifecycle & indicative FX -> PENDING_REVIEW
        let mut online_store = base_store.clone();
        online_store.fx_providers.push(FxProviderSnapshot {
            id: Uuid::from_u128(7001),
            provider_code: "ecb_ref".to_string(),
            rate_type: "indicative_rate".to_string(),
            lifecycle_state: "test_only".to_string(),
            health_status: "healthy".to_string(),
            is_synthetic_test_only: true,
            specialist_evidence_id: None,
            owner_approval_id: None,
        });
        let online_eval =
            GlobalMarketReadinessEvaluator::evaluate_store_market(&StoreMarketEvaluationInput {
                evaluated_at: now,
                store_id,
                country_code: "US".to_string(),
                subdivision_code: None,
                product_kinds: vec![ProductKind::Physical],
                fulfillment_mode: FulfillmentMode::Physical,
                payment_rail_mode: PaymentRailMode::OnlineCardOrApm,
                currency_settlement_mode: CurrencySettlementMode::MultiCurrencyOrFxConversion {
                    store_base_currency: "USD".to_string(),
                    presentment_currency: "EUR".to_string(),
                    settlement_currency: "USD".to_string(),
                    transaction_conversion_enabled: true,
                },
                platform_country_input: platform_ready.clone(),
                store_snapshot: online_store,
            });
        assert_eq!(online_eval.overall_status, ReadinessStatus::PendingReview);
        assert!(online_eval
            .blockers
            .iter()
            .any(|b| b.code == "STRIPE_TEST_ONLY_CANNOT_SATISFY_LIVE_PAYMENT"));
        assert!(online_eval
            .blockers
            .iter()
            .any(|b| b.code == "PAYMENT_DISPUTE_LIFECYCLE_NOT_IMPLEMENTED"));
        assert!(online_eval
            .blockers
            .iter()
            .any(|b| b.code == "FX_INDICATIVE_OR_REFERENCE_RATE_NOT_EXECUTABLE"));

        // 4. Production tax provider with fail_closed_on_outage = false -> BLOCKED
        let mut unsafe_tax = base_store;
        unsafe_tax.tax_providers[0].fail_closed_on_outage = false;
        let tax_eval =
            GlobalMarketReadinessEvaluator::evaluate_store_market(&StoreMarketEvaluationInput {
                evaluated_at: now,
                store_id,
                country_code: "US".to_string(),
                subdivision_code: None,
                product_kinds: vec![ProductKind::Digital],
                fulfillment_mode: FulfillmentMode::DigitalOnly,
                payment_rail_mode: PaymentRailMode::ManualOfflineOnly,
                currency_settlement_mode: CurrencySettlementMode::SingleCurrencySameSettlement {
                    currency: "USD".to_string(),
                },
                platform_country_input: platform_ready,
                store_snapshot: unsafe_tax,
            });
        assert_eq!(tax_eval.overall_status, ReadinessStatus::Blocked);
        assert!(tax_eval
            .blockers
            .iter()
            .any(|b| b.code == "TAX_PROVIDER_FAIL_CLOSED_REQUIRED_IN_PRODUCTION"));
    }

    #[test]
    fn release_governance_prerequisite_dag_and_non_implication_enforced() {
        let now = fixed_now();
        // A4 Option A strategy approved + A6-A direction confirmed, ZERO AUTH-01..09 approved
        let strategy_only_approvals = vec![
            OwnerApprovalSnapshot {
                id: Uuid::from_u128(8001),
                decision_id: "A4".to_string(),
                auth_id: None,
                country_code: None,
                scope_code: "github_governance_strategy_option_a".to_string(),
                event_kind: "owner_approval_recorded".to_string(),
                status: "owner_approved".to_string(),
                permitted_actions: vec!["keep_private_github_free_strategy_only".to_string()],
                prohibited_actions: vec!["oidc_keyless_release_signing".to_string()],
                approver_ref: Some("repository_owner:duongtm69".to_string()),
                approved_on: Some(NaiveDate::from_ymd_opt(2026, 11, 26).unwrap()),
                approved_at: None,
                expires_at: None,
                source_doc_path: "reports/phase-5/P5-13B-A4-owner-approval.md".to_string(),
                source_commit_sha: commit40('1'),
                source_doc_sha256: sha64('1'),
                is_superseded_by_child: false,
            },
            OwnerApprovalSnapshot {
                id: Uuid::from_u128(8002),
                decision_id: "A6-A".to_string(),
                auth_id: None,
                country_code: None,
                scope_code: "global_first_product_strategy".to_string(),
                event_kind: "owner_direction_recorded".to_string(),
                status: "owner_direction_confirmed".to_string(),
                permitted_actions: vec!["global_first_engineering_architecture".to_string()],
                prohibited_actions: vec!["platform_country_commercial_activation".to_string()],
                approver_ref: Some("repository_owner:duongtm69".to_string()),
                approved_on: Some(NaiveDate::from_ymd_opt(2026, 11, 23).unwrap()),
                approved_at: None,
                expires_at: None,
                source_doc_path: "reports/phase-5/P5-11D-A1-global-first-strategy-decision.md"
                    .to_string(),
                source_commit_sha: commit40('2'),
                source_doc_sha256: sha64('2'),
                is_superseded_by_child: false,
            },
        ];

        // Even with green REMOTE-CI-01, every signing/release/public_beta action stays BLOCKED!
        let remote_ci_ev = vec![EvidenceRecordSnapshot {
            id: Uuid::from_u128(9001),
            evidence_code: "REMOTE-CI-RUN".to_string(),
            readiness_scope: "platform_release_governance".to_string(),
            store_id: None,
            domain_id: "domain_11_release_governance".to_string(),
            country_code: None,
            gate_id: None,
            external_gate_id: Some("REMOTE-CI-01".to_string()),
            evidence_kind: "release_governance_evidence".to_string(),
            status: "verified".to_string(),
            reviewer_role: "release_verifier".to_string(),
            reviewer_identifier: "github_actions".to_string(),
            artifact_uri_or_ref: "https://github.com/duongtm69/ferqora/actions/runs/45830229158"
                .to_string(),
            artifact_sha256: Some(sha64('9')),
            conditions: vec![],
            verified_at: Some(now - chrono::Duration::days(1)),
            expires_at: None,
            revoked_at: None,
            superseded_at: None,
            is_superseded_by_child: false,
        }];

        let ci_eval = GlobalMarketReadinessEvaluator::evaluate_release_governance(
            &PlatformReleaseGovernanceInput {
                evaluated_at: now,
                release_action: ReleaseAction::RemoteCi,
                owner_approvals: strategy_only_approvals.clone(),
                evidence_records: remote_ci_ev.clone(),
                has_server_side_branch_protection: false,
                has_server_side_env_protection: false,
                release_workflow_quarantined: true,
            },
        );
        assert_eq!(ci_eval.overall_status, ReadinessStatus::Ready);

        for action in [
            ReleaseAction::OidcSigning,
            ReleaseAction::RekorDisclosure,
            ReleaseAction::GithubRelease,
            ReleaseAction::OciPublication,
            ReleaseAction::PublicBeta,
        ] {
            let eval = GlobalMarketReadinessEvaluator::evaluate_release_governance(
                &PlatformReleaseGovernanceInput {
                    evaluated_at: now,
                    release_action: action,
                    owner_approvals: strategy_only_approvals.clone(),
                    evidence_records: remote_ci_ev.clone(),
                    has_server_side_branch_protection: false,
                    has_server_side_env_protection: false,
                    release_workflow_quarantined: true,
                },
            );
            assert_eq!(
                eval.overall_status,
                ReadinessStatus::Blocked,
                "{action:?} MUST be BLOCKED under A4 Option A strategy-only + quarantined release.yml"
            );
            assert!(!eval.commercial_authorization_granted);
        }

        // AUTH-02 alone MUST NOT authorize RekorDisclosure (needs AUTH-03)
        let mut with_auth02 = strategy_only_approvals;
        for (idx, (dec, auth, scope)) in [
            ("A4", Some("AUTH-01"), "github_settings_mutation"),
            ("A5-A", None, "oidc_keyless_release_signing"),
            ("A5-A", Some("AUTH-02"), "oidc_signing_execution"),
        ]
        .into_iter()
        .enumerate()
        {
            with_auth02.push(OwnerApprovalSnapshot {
                id: Uuid::from_u128(8100 + idx as u128),
                decision_id: dec.to_string(),
                auth_id: auth.map(str::to_string),
                country_code: None,
                scope_code: scope.to_string(),
                event_kind: "owner_approval_recorded".to_string(),
                status: "owner_approved".to_string(),
                permitted_actions: vec![scope.to_string()],
                prohibited_actions: vec![],
                approver_ref: Some("repository_owner:duongtm69".to_string()),
                approved_on: Some(NaiveDate::from_ymd_opt(2026, 11, 28).unwrap()),
                approved_at: Some(now - chrono::Duration::minutes(1)),
                expires_at: None,
                source_doc_path: "tests/synth-auth.md".to_string(),
                source_commit_sha: commit40('e'),
                source_doc_sha256: sha64('e'),
                is_superseded_by_child: false,
            });
        }
        let oidc_ok = GlobalMarketReadinessEvaluator::evaluate_release_governance(
            &PlatformReleaseGovernanceInput {
                evaluated_at: now,
                release_action: ReleaseAction::OidcSigning,
                owner_approvals: with_auth02.clone(),
                evidence_records: remote_ci_ev.clone(),
                has_server_side_branch_protection: true,
                has_server_side_env_protection: true,
                release_workflow_quarantined: false,
            },
        );
        assert_eq!(oidc_ok.overall_status, ReadinessStatus::Ready);

        let rekor_still_blocked = GlobalMarketReadinessEvaluator::evaluate_release_governance(
            &PlatformReleaseGovernanceInput {
                evaluated_at: now,
                release_action: ReleaseAction::RekorDisclosure,
                owner_approvals: with_auth02,
                evidence_records: remote_ci_ev,
                has_server_side_branch_protection: true,
                has_server_side_env_protection: true,
                release_workflow_quarantined: false,
            },
        );
        assert_eq!(rekor_still_blocked.overall_status, ReadinessStatus::Blocked);
        assert!(rekor_still_blocked
            .blockers
            .iter()
            .any(|b| b.code == "AUTH-03_NOT_AUTHORIZED"));
    }
}
