//! Central Server-Side Market-Access Policy Engine & Sanctions Controls Boundary (`ferqora-foundation`).
//!
//! Architecture & Governance Invariants (`P5-11D-A1` / `P5-12B`):
//! - Reuses the exact 7 mandatory country promotion gates from
//!   `reports/phase-5/P5-11D-A1-country-readiness-framework.md`.
//! - Strictly separates 6 concepts:
//!   1. FERQORA platform country readiness (`SUPPORTED` / `CONDITIONAL` / `PENDING_REVIEW` / `BLOCKED`)
//!   2. Merchant sales regions (allowed/blocked countries & subdivisions)
//!   3. Product/variant eligibility (physical, digital, service goods)
//!   4. Shipping/delivery availability (separate `ferqora-shipping` domain)
//!   5. Tax-provider availability (separate `ferqora-tax` domain)
//!   6. Payment-provider availability (separate `ferqora-payment` capability boundary)
//! - Deterministic 7-level precedence:
//!   1. Platform-wide hard block (NEVER overridable)
//!   2. Platform country-readiness state (`BLOCKED` NEVER overridable; `PENDING_REVIEW` never silently commercially enabled)
//!   3. Applicable mandatory restrictions (e.g., sanctions/restricted-geography controls & fail-closed stale/unavailable handling)
//!   4. Merchant explicit block (country or subdivision)
//!   5. Product/variant restriction (country, subdivision, or product kind)
//!   6. Merchant allowlist or default policy
//!   7. Conditional restrictions & required conditions (`CONDITIONAL` passes ONLY when all required conditions are satisfied)
//! - Sanctions screening boundary separates restricted geography from individual/entity party screening,
//!   makes ZERO external API calls, invents ZERO home-grown OFAC/UN/EU/UK lists, and claims ZERO legal compliance.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    geography::{resolve_subdivision_for_country, CountryCode, SubdivisionResolution},
    DomainError, StoreId,
};

// =============================================================================
// 1. EXACT 7 COUNTRY PROMOTION GATES (VERBATIM FROM P5-11D-A1)
// =============================================================================

/// The exact 7 mandatory country promotion gates defined in
/// `reports/phase-5/P5-11D-A1-country-readiness-framework.md` Section 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CountryPromotionGate {
    /// Gate 1: Confirmed not subject to comprehensive OFAC / EU / UK / UN embargoes or export restrictions (`EXT-LEGAL-01`).
    SanctionsAndExportClearance,
    /// Gate 2: Independent tax specialist sign-off confirming MoR boundary, VAT/sales-tax/GST math, and invoicing (`EXT-TAX-COMPLIANCE-01`).
    TaxAndInvoicingClearance,
    /// Gate 3: Qualified counsel sign-off on privacy/consent, DSAR/retention, transfers, and consumer law (`EXT-LEGAL-01`).
    PrivacyConsumerLawAndLegalClearance,
    /// Gate 4: Exact ISO 4217 currency (`0`/`2`/`3` minor units) verified across foundation, pricing, checkout, and payment reconciliation.
    CurrencyAndPrecisionVerification,
    /// Gate 5: Verified supported payment provider availability + Test Mode & authorized Live readiness (`EXT-STRIPE-LIVE-01`).
    PaymentRailAvailability,
    /// Gate 6: Country-appropriate address/postal handling, shipping zones, and cross-border customs baseline.
    ShippingAddressAndLocalizationBaseline,
    /// Gate 7: `EXT-PENTEST-01: PASS`, `RPO/RTO TARGET APPROVAL` (`A3`), and documented operator incident/dispute coverage.
    SecurityAndOperationalReadiness,
}

impl CountryPromotionGate {
    pub const ALL: [Self; 7] = [
        Self::SanctionsAndExportClearance,
        Self::TaxAndInvoicingClearance,
        Self::PrivacyConsumerLawAndLegalClearance,
        Self::CurrencyAndPrecisionVerification,
        Self::PaymentRailAvailability,
        Self::ShippingAddressAndLocalizationBaseline,
        Self::SecurityAndOperationalReadiness,
    ];

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SanctionsAndExportClearance => "sanctions_and_export_clearance",
            Self::TaxAndInvoicingClearance => "tax_and_invoicing_clearance",
            Self::PrivacyConsumerLawAndLegalClearance => "privacy_consumer_law_and_legal_clearance",
            Self::CurrencyAndPrecisionVerification => "currency_and_precision_verification",
            Self::PaymentRailAvailability => "payment_rail_availability",
            Self::ShippingAddressAndLocalizationBaseline => {
                "shipping_address_and_localization_baseline"
            }
            Self::SecurityAndOperationalReadiness => "security_and_operational_readiness",
        }
    }

    /// Strict gate-specific `reviewer_role` allowlist (`P5-12G-00-R1` §1.1 & Migration `0018`).
    /// Generic roles are rejected fail-closed.
    #[must_use]
    pub const fn allowed_reviewer_roles(self) -> &'static [&'static str] {
        match self {
            Self::SanctionsAndExportClearance => {
                &["independent_legal_counsel", "independent_sanctions_counsel"]
            }
            Self::TaxAndInvoicingClearance => &["independent_tax_advisor"],
            Self::PrivacyConsumerLawAndLegalClearance => &["independent_legal_counsel"],
            Self::CurrencyAndPrecisionVerification => &["platform_engineering_verifier"],
            Self::PaymentRailAvailability => {
                &["payment_rail_verifier", "authorized_merchant_kyc_verifier"]
            }
            Self::ShippingAddressAndLocalizationBaseline => {
                &["platform_engineering_verifier", "independent_legal_counsel"]
            }
            Self::SecurityAndOperationalReadiness => {
                &["independent_pentest_provider", "platform_operations_owner"]
            }
        }
    }

    #[must_use]
    pub fn is_reviewer_role_allowed(self, role: &str) -> bool {
        let trimmed = role.trim();
        self.allowed_reviewer_roles().contains(&trimmed)
    }

    #[must_use]
    pub const fn linked_external_gate(self) -> Option<&'static str> {
        match self {
            Self::SanctionsAndExportClearance => Some("EXT-LEGAL-01"),
            Self::TaxAndInvoicingClearance => Some("EXT-TAX-COMPLIANCE-01"),
            Self::PrivacyConsumerLawAndLegalClearance => Some("EXT-LEGAL-01"),
            Self::CurrencyAndPrecisionVerification => None,
            Self::PaymentRailAvailability => Some("EXT-STRIPE-LIVE-01"),
            Self::ShippingAddressAndLocalizationBaseline => None,
            Self::SecurityAndOperationalReadiness => Some("EXT-PENTEST-01"),
        }
    }
}

/// Auditable evidence entry for one of the 7 country promotion gates.
///
/// Under `P5-12G-00-R1` / `P5-12G-02`, a bare `passed: true` boolean or generic `reviewer_role`
/// NEVER satisfies a country promotion gate. Authoritative enforcement lives in Migration `0018`
/// (`readiness_evidence_records` + PostgreSQL triggers) and is mirrored fail-closed here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountryGateEvidence {
    pub gate: CountryPromotionGate,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewer_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewer_identifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readiness_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Platform-level country commercial readiness state (`A6-B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CountryReadinessState {
    Supported,
    Conditional,
    PendingReview,
    Blocked,
}

impl CountryReadinessState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::Conditional => "conditional",
            Self::PendingReview => "pending_review",
            Self::Blocked => "blocked",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "supported" => Ok(Self::Supported),
            "conditional" => Ok(Self::Conditional),
            "pending_review" => Ok(Self::PendingReview),
            "blocked" => Ok(Self::Blocked),
            other => Err(DomainError::Validation {
                code: "INVALID_COUNTRY_READINESS_STATE",
                message: format!(
                    "Invalid readiness state '{other}'; expected supported, conditional, pending_review, or blocked"
                ),
            }),
        }
    }
}

/// Authoritative platform-level country readiness record (`platform_country_readiness`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformCountryReadinessRecord {
    pub country_code: String,
    pub readiness_state: CountryReadinessState,
    pub policy_version: i64,
    pub policy_source: String,
    /// Explicit conditions required when `readiness_state == Conditional`.
    #[serde(default)]
    pub required_conditions: Vec<String>,
    /// Evidence for the exact 7 country promotion gates.
    #[serde(default)]
    pub gate_evidence: Vec<CountryGateEvidence>,
    /// Written owner authorization reference required before `Supported`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_authorization_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub updated_at: DateTime<Utc>,
}

impl PlatformCountryReadinessRecord {
    /// Deterministic R1-hardened promotion validator against an explicit evaluation timestamp.
    ///
    /// Preserves Migration `0018` as authoritative database enforcement while ensuring Rust
    /// callers also fail closed on:
    /// - Missing owner `A6-B` authorization reference
    /// - Duplicate gate records (`DUPLICATE_GATE_EVIDENCE`)
    /// - Missing canonical `evidence_id` linkage
    /// - Generic or unauthorized `reviewer_role` (`GATE_REVIEWER_ROLE_NOT_AUTHORIZED`)
    /// - Empty `reviewer_identifier`, `evidence_ref`, or invalid 64-char hex `artifact_sha256`
    /// - Missing or future `verified_at` (`verified_at > now`)
    /// - Missing or expired `expires_at` (`expires_at <= now`)
    /// - Non-verified status or `revoked_at IS NOT NULL`
    /// - Cross-country or cross-scope evidence mismatch
    /// - Fewer than all 7 distinct `CountryPromotionGate::ALL` gates
    pub fn validate_promotion_to_supported_at(
        &self,
        now: DateTime<Utc>,
    ) -> Result<(), DomainError> {
        if self
            .owner_authorization_ref
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty)
        {
            return Err(DomainError::Forbidden {
                code: "COUNTRY_ACTIVATION_OWNER_AUTH_REQUIRED",
                message: "Promoting a country to SUPPORTED requires explicit written owner A6-B authorization".to_string(),
            });
        }

        let mut seen_gates = BTreeSet::new();
        for ev in &self.gate_evidence {
            if !seen_gates.insert(ev.gate) {
                return Err(DomainError::Forbidden {
                    code: "DUPLICATE_GATE_EVIDENCE",
                    message: format!(
                        "Duplicate promotion gate '{}' supplied for country '{}'",
                        ev.gate.as_str(),
                        self.country_code
                    ),
                });
            }
            if !ev.passed || ev.status.as_deref() != Some("verified") || ev.revoked_at.is_some() {
                return Err(DomainError::Forbidden {
                    code: "GATE_EVIDENCE_NOT_VERIFIED",
                    message: format!(
                        "Promotion gate '{}' for '{}' must be active verified and non-revoked",
                        ev.gate.as_str(),
                        self.country_code
                    ),
                });
            }
            if ev.evidence_id.is_none() {
                return Err(DomainError::Forbidden {
                    code: "GATE_EVIDENCE_ID_REQUIRED",
                    message: format!(
                        "Promotion gate '{}' for '{}' requires canonical readiness_evidence_records UUID linkage",
                        ev.gate.as_str(),
                        self.country_code
                    ),
                });
            }
            if ev.readiness_scope.as_deref() != Some("platform_country")
                || !ev
                    .country_code
                    .as_deref()
                    .is_some_and(|cc| cc.eq_ignore_ascii_case(&self.country_code))
            {
                return Err(DomainError::Forbidden {
                    code: "GATE_SCOPE_OR_COUNTRY_MISMATCH",
                    message: format!(
                        "Promotion gate '{}' evidence must match readiness_scope='platform_country' and country_code='{}'",
                        ev.gate.as_str(),
                        self.country_code
                    ),
                });
            }
            let role = ev.reviewer_role.as_deref().map(str::trim).unwrap_or("");
            if !ev.gate.is_reviewer_role_allowed(role) {
                return Err(DomainError::Forbidden {
                    code: "GATE_REVIEWER_ROLE_NOT_AUTHORIZED",
                    message: format!(
                        "Reviewer role '{role}' is not authorized for gate '{}'",
                        ev.gate.as_str()
                    ),
                });
            }
            if ev
                .reviewer_identifier
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            {
                return Err(DomainError::Forbidden {
                    code: "GATE_REVIEWER_IDENTIFIER_REQUIRED",
                    message: format!(
                        "Promotion gate '{}' requires a non-empty reviewer_identifier",
                        ev.gate.as_str()
                    ),
                });
            }
            if ev
                .evidence_ref
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
            {
                return Err(DomainError::Forbidden {
                    code: "GATE_ARTIFACT_REF_REQUIRED",
                    message: format!(
                        "Promotion gate '{}' requires a non-empty artifact evidence_ref",
                        ev.gate.as_str()
                    ),
                });
            }
            let sha_ok = ev.artifact_sha256.as_deref().is_some_and(|h| {
                h.len() == 64 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            });
            if !sha_ok {
                return Err(DomainError::Forbidden {
                    code: "GATE_ARTIFACT_SHA256_REQUIRED",
                    message: format!(
                        "Promotion gate '{}' requires a valid 64-char lowercase hex artifact_sha256",
                        ev.gate.as_str()
                    ),
                });
            }
            let Some(verified_at) = ev.verified_at else {
                return Err(DomainError::Forbidden {
                    code: "GATE_VERIFIED_AT_REQUIRED",
                    message: format!(
                        "Promotion gate '{}' requires verified_at timestamp",
                        ev.gate.as_str()
                    ),
                });
            };
            if verified_at > now {
                return Err(DomainError::Forbidden {
                    code: "GATE_VERIFIED_AT_IN_FUTURE",
                    message: format!(
                        "Promotion gate '{}' verified_at cannot be in the future",
                        ev.gate.as_str()
                    ),
                });
            }
            let Some(expires_at) = ev.expires_at else {
                return Err(DomainError::Forbidden {
                    code: "GATE_EXPIRES_AT_REQUIRED",
                    message: format!(
                        "Promotion gate '{}' requires a valid expires_at timestamp",
                        ev.gate.as_str()
                    ),
                });
            };
            if expires_at <= now || expires_at <= verified_at {
                return Err(DomainError::Forbidden {
                    code: "GATE_EVIDENCE_EXPIRED",
                    message: format!(
                        "Promotion gate '{}' evidence is expired or invalid",
                        ev.gate.as_str()
                    ),
                });
            }
        }

        let missing: Vec<&str> = CountryPromotionGate::ALL
            .iter()
            .filter(|g| !seen_gates.contains(g))
            .map(|g| g.as_str())
            .collect();
        if !missing.is_empty() {
            return Err(DomainError::Forbidden {
                code: "COUNTRY_PROMOTION_GATES_INCOMPLETE",
                message: format!(
                    "Cannot mark '{}' as SUPPORTED; incomplete mandatory promotion gates: {}",
                    self.country_code,
                    missing.join(", ")
                ),
            });
        }
        Ok(())
    }

    /// Convenience wrapper delegating to `validate_promotion_to_supported_at(Utc::now())`.
    pub fn validate_promotion_to_supported(&self) -> Result<(), DomainError> {
        self.validate_promotion_to_supported_at(Utc::now())
    }
}

// =============================================================================
// 2. MERCHANT SALES-REGION & PRODUCT/VARIANT ELIGIBILITY MODELS
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProductKind {
    Physical,
    Digital,
    Service,
}

impl ProductKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Physical => "physical",
            Self::Digital => "digital",
            Self::Service => "service",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "physical" => Ok(Self::Physical),
            "digital" => Ok(Self::Digital),
            "service" => Ok(Self::Service),
            other => Err(DomainError::Validation {
                code: "INVALID_PRODUCT_KIND",
                message: format!(
                    "Invalid product_kind '{other}'; expected physical, digital, or service"
                ),
            }),
        }
    }
}

/// Merchant default behavior when a country is not explicitly listed in allowed/blocked lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MerchantDefaultRegionPolicy {
    /// Only countries explicitly present in `allowed_countries` are permitted (recommended default).
    AllowListedOnly,
    /// Any country permitted by platform readiness and not in `blocked_countries` is allowed.
    AllowPlatformPermitted,
    /// Deny all sales until explicitly configured.
    DenyAll,
}

impl MerchantDefaultRegionPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowListedOnly => "allow_listed_only",
            Self::AllowPlatformPermitted => "allow_platform_permitted",
            Self::DenyAll => "deny_all",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "allow_listed_only" => Ok(Self::AllowListedOnly),
            "allow_platform_permitted" => Ok(Self::AllowPlatformPermitted),
            "deny_all" => Ok(Self::DenyAll),
            other => Err(DomainError::Validation {
                code: "INVALID_MERCHANT_DEFAULT_POLICY",
                message: format!("Invalid default_policy '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubdivisionRestrictionRule {
    /// Canonical ISO 3166-2 subdivision code (e.g., `"US-AK"`, `"CA-QC"`).
    pub subdivision_code: String,
    /// `"allow"` or `"block"`.
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Central merchant sales-region policy (`store_market_access_policies`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerchantSalesRegionPolicy {
    pub store_id: StoreId,
    pub policy_version: i64,
    pub default_policy: MerchantDefaultRegionPolicy,
    #[serde(default)]
    pub allowed_countries: Vec<String>,
    #[serde(default)]
    pub blocked_countries: Vec<String>,
    #[serde(default)]
    pub subdivision_restrictions: Vec<SubdivisionRestrictionRule>,
    /// Optional conditions the merchant requires (e.g., `"written_merchant_disclaimer_accepted"`).
    #[serde(default)]
    pub required_conditions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_from: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_until: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

/// Optional per-product or per-variant market eligibility restriction (`product_market_restrictions`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProductMarketRestriction {
    pub id: Uuid,
    pub store_id: StoreId,
    pub product_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant_id: Option<Uuid>,
    pub product_kind: ProductKind,
    /// When non-empty, only these canonical ISO 3166-1 countries are eligible for this product/variant.
    #[serde(default)]
    pub allowed_countries: Vec<String>,
    #[serde(default)]
    pub blocked_countries: Vec<String>,
    #[serde(default)]
    pub blocked_subdivisions: Vec<String>,
    #[serde(default)]
    pub required_conditions: Vec<String>,
    pub active: bool,
    pub policy_version: i64,
}

// =============================================================================
// 3. SANCTIONS & RESTRICTED-MARKET CONTROLS BOUNDARY (SECTION 9)
// =============================================================================

/// Distinguishes geographic market restrictions from individual/entity sanctions screening.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreeningProviderBehavior {
    FailClosedDeny,
    FailClosedReview,
}

/// Provenance and freshness metadata for a sanctions or restricted-geography policy feed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanctionsPolicyMetadata {
    pub provider_id: String,
    pub policy_source: String,
    pub version: String,
    pub updated_at: DateTime<Utc>,
    pub max_staleness_secs: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance_note: Option<String>,
}

/// Explicit, data-minimized party screening input (never stores raw unnecessary personal data).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartyScreeningRequest {
    pub correlation_id: String,
    pub country_code: String,
    pub entity_kind: String,
    /// Optional SHA-256 hash of normalized party reference when an external adapter is wired in a future phase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_digest_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreeningOutcome {
    /// Explicitly cleared by an authoritative configured provider.
    Clear,
    /// Explicit mandatory restriction match — MUST fail closed.
    MandatoryBlock,
    /// Requires manual legal/compliance review before proceeding.
    ReviewRequired,
    /// Provider unreachable or returning transport error — MUST fail closed.
    ProviderUnavailable,
    /// Provider dataset exceeds `max_staleness_secs` — MUST fail closed.
    StalePolicyData,
    /// Provider returned a malformed or unparseable response — MUST fail closed.
    InvalidResponse,
    /// Provider request exceeded timeout budget — MUST fail closed.
    ProviderTimeout,
    /// Required provider configuration is missing or incomplete — MUST fail closed.
    MissingConfiguration,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SanctionsScreeningResult {
    pub outcome: ScreeningOutcome,
    pub decision_code: String,
    pub policy_source: String,
    pub policy_version: String,
    pub updated_at: DateTime<Utc>,
    pub scope: String,
}

/// Typed adapter boundary for future authoritative sanctions-data providers.
///
/// P5-12B provides ONLY the typed boundary and offline fail-closed behavior:
/// - ZERO external paid screening API calls.
/// - ZERO home-grown OFAC/UN/EU/UK claims.
/// - ZERO hardcoded sanctioned country lists without authoritative legal counsel review.
pub trait SanctionsScreeningAdapter: Send + Sync {
    fn metadata(&self) -> SanctionsPolicyMetadata;

    /// Evaluates geographic mandatory restrictions (separate from individual/entity party screening).
    fn check_restricted_geography(
        &self,
        country: CountryCode,
        subdivision: Option<&str>,
        now: DateTime<Utc>,
    ) -> SanctionsScreeningResult;

    /// Evaluates individual/entity party screening boundary (strictly separate from geographic filtering).
    fn screen_party(
        &self,
        request: &PartyScreeningRequest,
        now: DateTime<Utc>,
    ) -> SanctionsScreeningResult;
}

/// Default P5-12B offline sanctions boundary adapter.
///
/// - Enforces any explicitly configured mandatory geographic blocks fail-closed.
/// - Detects stale policy data (`now - updated_at > max_staleness_secs`) and fails closed.
/// - Never calls external APIs, never invents a home-grown OFAC/UN/EU/UK list, and explicitly
///   reports `ProviderUnavailable` / `ReviewRequired` for party screening until a legal-counsel-approved
///   provider is integrated in a separately authorized phase.
#[derive(Debug, Clone)]
pub struct ConfiguredGeographyBoundaryAdapter {
    pub metadata: SanctionsPolicyMetadata,
    pub mandatory_blocked_countries: BTreeSet<String>,
    pub mandatory_blocked_subdivisions: BTreeSet<String>,
    pub stale_behavior: ScreeningProviderBehavior,
    pub unavailable_party_behavior: ScreeningProviderBehavior,
    pub require_party_screening: bool,
    pub provider_available: bool,
}

impl ConfiguredGeographyBoundaryAdapter {
    #[must_use]
    pub fn default_unconfigured(now: DateTime<Utc>) -> Self {
        Self {
            metadata: SanctionsPolicyMetadata {
                provider_id: "ferqora_boundary_unconfigured_v1".to_string(),
                policy_source: "platform_restricted_geography_boundary".to_string(),
                version: "p5-12b-boundary-v1".to_string(),
                updated_at: now,
                max_staleness_secs: 86_400 * 30,
                provenance_note: Some(
                    "Offline architecture boundary only; no external sanctions provider configured and no OFAC/UN/EU/UK compliance claimed"
                        .to_string(),
                ),
            },
            mandatory_blocked_countries: BTreeSet::new(),
            mandatory_blocked_subdivisions: BTreeSet::new(),
            stale_behavior: ScreeningProviderBehavior::FailClosedReview,
            unavailable_party_behavior: ScreeningProviderBehavior::FailClosedReview,
            require_party_screening: false,
            provider_available: true,
        }
    }

    fn is_stale(&self, now: DateTime<Utc>) -> bool {
        self.metadata.max_staleness_secs >= 0
            && (now - self.metadata.updated_at).num_seconds() > self.metadata.max_staleness_secs
    }
}

impl SanctionsScreeningAdapter for ConfiguredGeographyBoundaryAdapter {
    fn metadata(&self) -> SanctionsPolicyMetadata {
        self.metadata.clone()
    }

    fn check_restricted_geography(
        &self,
        country: CountryCode,
        subdivision: Option<&str>,
        now: DateTime<Utc>,
    ) -> SanctionsScreeningResult {
        if !self.provider_available {
            return SanctionsScreeningResult {
                outcome: ScreeningOutcome::ProviderUnavailable,
                decision_code: "RESTRICTED_GEOGRAPHY_PROVIDER_UNAVAILABLE".to_string(),
                policy_source: self.metadata.policy_source.clone(),
                policy_version: self.metadata.version.clone(),
                updated_at: self.metadata.updated_at,
                scope: "restricted_geography".to_string(),
            };
        }
        if self.is_stale(now) {
            return SanctionsScreeningResult {
                outcome: ScreeningOutcome::StalePolicyData,
                decision_code: "RESTRICTED_GEOGRAPHY_POLICY_STALE".to_string(),
                policy_source: self.metadata.policy_source.clone(),
                policy_version: self.metadata.version.clone(),
                updated_at: self.metadata.updated_at,
                scope: "restricted_geography".to_string(),
            };
        }
        if self.mandatory_blocked_countries.contains(country.as_str()) {
            return SanctionsScreeningResult {
                outcome: ScreeningOutcome::MandatoryBlock,
                decision_code: "MANDATORY_RESTRICTED_COUNTRY_BLOCK".to_string(),
                policy_source: self.metadata.policy_source.clone(),
                policy_version: self.metadata.version.clone(),
                updated_at: self.metadata.updated_at,
                scope: "restricted_geography".to_string(),
            };
        }
        if let Some(sub) = subdivision {
            if self.mandatory_blocked_subdivisions.contains(sub) {
                return SanctionsScreeningResult {
                    outcome: ScreeningOutcome::MandatoryBlock,
                    decision_code: "MANDATORY_RESTRICTED_SUBDIVISION_BLOCK".to_string(),
                    policy_source: self.metadata.policy_source.clone(),
                    policy_version: self.metadata.version.clone(),
                    updated_at: self.metadata.updated_at,
                    scope: "restricted_geography".to_string(),
                };
            }
        }
        SanctionsScreeningResult {
            outcome: ScreeningOutcome::Clear,
            decision_code: "RESTRICTED_GEOGRAPHY_CLEAR".to_string(),
            policy_source: self.metadata.policy_source.clone(),
            policy_version: self.metadata.version.clone(),
            updated_at: self.metadata.updated_at,
            scope: "restricted_geography".to_string(),
        }
    }

    fn screen_party(
        &self,
        _request: &PartyScreeningRequest,
        _now: DateTime<Utc>,
    ) -> SanctionsScreeningResult {
        // P5-12B NEVER fakes party screening or claims OFAC/UN/EU/UK party clearance!
        SanctionsScreeningResult {
            outcome: if self.require_party_screening {
                match self.unavailable_party_behavior {
                    ScreeningProviderBehavior::FailClosedDeny => ScreeningOutcome::MandatoryBlock,
                    ScreeningProviderBehavior::FailClosedReview => {
                        ScreeningOutcome::ProviderUnavailable
                    }
                }
            } else {
                ScreeningOutcome::ReviewRequired
            },
            decision_code: "PARTY_SANCTIONS_PROVIDER_NOT_CONFIGURED".to_string(),
            policy_source: self.metadata.policy_source.clone(),
            policy_version: self.metadata.version.clone(),
            updated_at: self.metadata.updated_at,
            scope: "party_sanctions_screening".to_string(),
        }
    }
}

// =============================================================================
// 4. CENTRAL DETERMINISTIC MARKET-ACCESS POLICY ENGINE (SECTION 8)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MarketAccessOutcome {
    Allow,
    Deny,
    RequiresReview,
    Conditional,
}

impl MarketAccessOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Deny => "DENY",
            Self::RequiresReview => "REQUIRES_REVIEW",
            Self::Conditional => "CONDITIONAL",
        }
    }

    #[must_use]
    pub const fn is_permitted(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Evaluation mode for market-access checks (`P5-12B-R1`).
///
/// Strictly commercial-only: `PENDING_REVIEW` NEVER silently authorizes final order placement,
/// order confirmation, payment-intent creation, payment capture/settlement, or fulfillment.
/// Zero production bypass flags or compatibility loopholes exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MarketEvaluationMode {
    /// Strict commercial evaluation: `PENDING_REVIEW` ALWAYS yields `REQUIRES_REVIEW` (never allowed).
    StrictCommercial,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketAccessEvaluationInput {
    pub store_id: StoreId,
    pub country_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subdivision_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant_id: Option<Uuid>,
    pub product_kind: ProductKind,
    /// Conditions explicitly satisfied and verified server-side (never trusted blindly from browser flags).
    #[serde(default)]
    pub satisfied_conditions: BTreeSet<String>,
    pub evaluation_mode: MarketEvaluationMode,
    pub trace_id: String,
    pub now: DateTime<Utc>,
}

/// Authoritative context loaded server-side from PostgreSQL for deterministic evaluation.
#[derive(Debug, Clone)]
pub struct MarketAccessPolicyContext {
    pub platform_hard_blocked_countries: BTreeSet<String>,
    pub platform_hard_blocked_subdivisions: BTreeSet<String>,
    pub platform_readiness: Option<PlatformCountryReadinessRecord>,
    pub merchant_policy: Option<MerchantSalesRegionPolicy>,
    pub product_restrictions: Vec<ProductMarketRestriction>,
}

/// Structured, auditable policy decision returned by `MarketAccessPolicyEngine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarketAccessDecision {
    pub outcome: MarketAccessOutcome,
    pub decision_code: String,
    pub reason_code: String,
    pub policy_source: String,
    pub country_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subdivision_code: Option<String>,
    pub store_id: StoreId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant_id: Option<Uuid>,
    pub product_kind: ProductKind,
    pub policy_version: String,
    #[serde(default)]
    pub required_conditions: Vec<String>,
    pub decided_at: DateTime<Utc>,
    pub trace_id: String,
    /// Customer-safe message that NEVER leaks internal screening rules or sensitive policy details.
    pub customer_safe_message: String,
}

impl MarketAccessDecision {
    /// Converts a non-`ALLOW` decision into a stable, customer-safe `DomainError` distinguishing
    /// prohibited sales from review-required destinations without leaking internal screening internals.
    pub fn into_enforcement_error(self) -> DomainError {
        match self.outcome {
            MarketAccessOutcome::Allow => DomainError::Validation {
                code: "UNEXPECTED_ALLOW_ERROR",
                message: "into_enforcement_error called on ALLOW decision".to_string(),
            },
            MarketAccessOutcome::Deny => DomainError::Forbidden {
                code: match self.reason_code.as_str() {
                    "PRODUCT_REGION_RESTRICTED" | "VARIANT_REGION_RESTRICTED" => {
                        "PRODUCT_NOT_AVAILABLE_IN_REGION"
                    }
                    "MERCHANT_REGION_NOT_ALLOWED"
                    | "MERCHANT_REGION_BLOCKED"
                    | "MERCHANT_SUBDIVISION_BLOCKED" => "SALES_PROHIBITED_IN_REGION",
                    _ => "MARKET_ACCESS_DENIED",
                },
                message: self.customer_safe_message,
            },
            MarketAccessOutcome::RequiresReview => DomainError::Validation {
                code: "MARKET_ACCESS_REQUIRES_REVIEW",
                message: self.customer_safe_message,
            },
            MarketAccessOutcome::Conditional => DomainError::Validation {
                code: "MARKET_ACCESS_CONDITIONS_UNMET",
                message: self.customer_safe_message,
            },
        }
    }

    /// Produces a data-minimized JSON snapshot safe to persist on `orders` and `market_access_decision_audits`
    /// with ZERO customer personal address/name/email/phone PII.
    #[must_use]
    pub fn to_minimized_evidence_json(&self) -> serde_json::Value {
        serde_json::json!({
            "outcome": self.outcome.as_str(),
            "decision_code": self.decision_code,
            "reason_code": self.reason_code,
            "policy_source": self.policy_source,
            "country_code": self.country_code,
            "subdivision_code": self.subdivision_code,
            "store_id": self.store_id.as_uuid(),
            "product_id": self.product_id,
            "variant_id": self.variant_id,
            "product_kind": self.product_kind.as_str(),
            "policy_version": self.policy_version,
            "required_conditions": self.required_conditions,
            "decided_at": self.decided_at,
            "trace_id": self.trace_id,
        })
    }
}

pub struct MarketAccessPolicyEngine;

impl MarketAccessPolicyEngine {
    /// Deterministically evaluates market access using the exact mandatory 7-level precedence:
    /// 1. Platform-wide hard block
    /// 2. Platform country-readiness state
    /// 3. Applicable mandatory restrictions (sanctions / restricted-geography boundary)
    /// 4. Merchant explicit block (country / subdivision)
    /// 5. Product / variant restriction
    /// 6. Merchant allowlist or default policy
    /// 7. Conditional restrictions & required conditions
    pub fn evaluate(
        input: &MarketAccessEvaluationInput,
        ctx: &MarketAccessPolicyContext,
        sanctions_boundary: &dyn SanctionsScreeningAdapter,
    ) -> Result<MarketAccessDecision, DomainError> {
        let country = CountryCode::parse_canonical(&input.country_code)?;
        let country_str = country.as_str().to_string();

        // Normalize & verify subdivision ownership (reject forged cross-country subdivisions!)
        let normalized_sub = match input
            .subdivision_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw_sub) => match resolve_subdivision_for_country(&country_str, raw_sub) {
                SubdivisionResolution::Canonical { code, .. } => Some(code),
                SubdivisionResolution::UserEntered { raw_value } => Some(raw_value),
                SubdivisionResolution::CountryMismatch {
                    expected_country,
                    actual_country,
                    ..
                } => {
                    return Err(DomainError::Validation {
                        code: "SUBDIVISION_COUNTRY_MISMATCH",
                        message: format!(
                            "Subdivision '{raw_sub}' belongs to country '{actual_country}', not '{expected_country}'"
                        ),
                    });
                }
            },
            None => None,
        };

        let platform_ver = ctx
            .platform_readiness
            .as_ref()
            .map_or(0, |r| r.policy_version);
        let merchant_ver = ctx.merchant_policy.as_ref().map_or(0, |m| m.policy_version);
        let product_ver = ctx
            .product_restrictions
            .iter()
            .filter(|r| r.active)
            .map(|r| r.policy_version)
            .max()
            .unwrap_or(0);
        let boundary_meta = sanctions_boundary.metadata();
        let composite_policy_version = format!(
            "p{platform_ver}:m{merchant_ver}:r{product_ver}:s{}",
            boundary_meta.version
        );

        let make_decision = |outcome: MarketAccessOutcome,
                             decision_code: &str,
                             reason_code: &str,
                             policy_source: &str,
                             required_conditions: Vec<String>,
                             customer_safe_message: &str| {
            MarketAccessDecision {
                outcome,
                decision_code: decision_code.to_string(),
                reason_code: reason_code.to_string(),
                policy_source: policy_source.to_string(),
                country_code: country_str.clone(),
                subdivision_code: normalized_sub.clone(),
                store_id: input.store_id,
                product_id: input.product_id,
                variant_id: input.variant_id,
                product_kind: input.product_kind,
                policy_version: composite_policy_version.clone(),
                required_conditions,
                decided_at: input.now,
                trace_id: input.trace_id.clone(),
                customer_safe_message: customer_safe_message.to_string(),
            }
        };

        // ---------------------------------------------------------------------
        // LEVEL 1: Platform-wide hard block (NEVER overridable)
        // ---------------------------------------------------------------------
        if ctx.platform_hard_blocked_countries.contains(&country_str)
            || normalized_sub
                .as_deref()
                .is_some_and(|s| ctx.platform_hard_blocked_subdivisions.contains(s))
        {
            return Ok(make_decision(
                MarketAccessOutcome::Deny,
                "MARKET_DENY_PLATFORM_HARD_BLOCK",
                "PLATFORM_HARD_BLOCK",
                "platform_hard_block",
                vec![],
                "Sales to this destination are not permitted.",
            ));
        }

        // ---------------------------------------------------------------------
        // LEVEL 2: Platform country-readiness state
        // ---------------------------------------------------------------------
        let mut collected_conditions: BTreeSet<String> = BTreeSet::new();

        match ctx.platform_readiness.as_ref() {
            None => {
                // Missing platform readiness record fails closed into REQUIRES_REVIEW
                return Ok(make_decision(
                    MarketAccessOutcome::RequiresReview,
                    "MARKET_REVIEW_MISSING_PLATFORM_READINESS",
                    "PLATFORM_READINESS_MISSING",
                    "platform_country_readiness",
                    vec![],
                    "Sales to this destination are currently unavailable pending regional availability review.",
                ));
            }
            Some(pr) => match pr.readiness_state {
                CountryReadinessState::Blocked => {
                    // NEVER overridable by merchant configuration!
                    return Ok(make_decision(
                        MarketAccessOutcome::Deny,
                        "MARKET_DENY_PLATFORM_COUNTRY_BLOCKED",
                        "PLATFORM_COUNTRY_BLOCKED",
                        &pr.policy_source,
                        vec![],
                        "Sales to this destination are not permitted.",
                    ));
                }
                CountryReadinessState::PendingReview => {
                    // P5-12B-R1 invariant: PENDING_REVIEW NEVER authorizes commercial orders,
                    // confirmation, payment-intent creation, capture/settlement, or fulfillment!
                    let MarketEvaluationMode::StrictCommercial = input.evaluation_mode;
                    return Ok(make_decision(
                        MarketAccessOutcome::RequiresReview,
                        "MARKET_REVIEW_PLATFORM_PENDING_REVIEW",
                        "PLATFORM_COUNTRY_PENDING_REVIEW",
                        &pr.policy_source,
                        vec![],
                        "Sales to this destination are currently unavailable pending regional availability review.",
                    ));
                }
                CountryReadinessState::Conditional => {
                    for cond in &pr.required_conditions {
                        collected_conditions.insert(cond.clone());
                    }
                }
                CountryReadinessState::Supported => {}
            },
        }

        // ---------------------------------------------------------------------
        // LEVEL 3: Applicable mandatory restrictions (sanctions / restricted geography boundary)
        // ---------------------------------------------------------------------
        let geo_screen = sanctions_boundary.check_restricted_geography(
            country,
            normalized_sub.as_deref(),
            input.now,
        );
        match geo_screen.outcome {
            ScreeningOutcome::Clear => {}
            ScreeningOutcome::MandatoryBlock => {
                return Ok(make_decision(
                    MarketAccessOutcome::Deny,
                    &geo_screen.decision_code,
                    "MANDATORY_RESTRICTION_BLOCKED",
                    &geo_screen.policy_source,
                    vec![],
                    "Sales to this destination are not permitted.",
                ));
            }
            ScreeningOutcome::StalePolicyData => {
                return Ok(make_decision(
                    MarketAccessOutcome::RequiresReview,
                    &geo_screen.decision_code,
                    "MANDATORY_POLICY_DATA_STALE",
                    &geo_screen.policy_source,
                    vec![],
                    "Sales to this destination are temporarily unavailable while regional eligibility is verified.",
                ));
            }
            ScreeningOutcome::InvalidResponse => {
                return Ok(make_decision(
                    MarketAccessOutcome::RequiresReview,
                    &geo_screen.decision_code,
                    "MANDATORY_PROVIDER_INVALID_RESPONSE",
                    &geo_screen.policy_source,
                    vec![],
                    "Sales to this destination are temporarily unavailable while regional eligibility is verified.",
                ));
            }
            ScreeningOutcome::ProviderTimeout => {
                return Ok(make_decision(
                    MarketAccessOutcome::RequiresReview,
                    &geo_screen.decision_code,
                    "MANDATORY_PROVIDER_TIMEOUT",
                    &geo_screen.policy_source,
                    vec![],
                    "Sales to this destination are temporarily unavailable while regional eligibility is verified.",
                ));
            }
            ScreeningOutcome::MissingConfiguration => {
                return Ok(make_decision(
                    MarketAccessOutcome::RequiresReview,
                    &geo_screen.decision_code,
                    "MANDATORY_PROVIDER_MISSING_CONFIG",
                    &geo_screen.policy_source,
                    vec![],
                    "Sales to this destination are temporarily unavailable while regional eligibility is verified.",
                ));
            }
            ScreeningOutcome::ProviderUnavailable | ScreeningOutcome::ReviewRequired => {
                return Ok(make_decision(
                    MarketAccessOutcome::RequiresReview,
                    &geo_screen.decision_code,
                    "MANDATORY_RESTRICTION_REVIEW_REQUIRED",
                    &geo_screen.policy_source,
                    vec![],
                    "Sales to this destination are temporarily unavailable while regional eligibility is verified.",
                ));
            }
        }

        // ---------------------------------------------------------------------
        // LEVEL 4: Merchant explicit block (country or subdivision)
        // ---------------------------------------------------------------------
        let active_merchant_policy = ctx.merchant_policy.as_ref().filter(|mp| {
            let after_start = mp.effective_from.is_none_or(|start| input.now >= start);
            let before_end = mp.effective_until.is_none_or(|end| input.now <= end);
            after_start && before_end
        });

        if let Some(mp) = active_merchant_policy {
            if mp.blocked_countries.iter().any(|c| c == &country_str) {
                return Ok(make_decision(
                    MarketAccessOutcome::Deny,
                    "MARKET_DENY_MERCHANT_COUNTRY_BLOCKED",
                    "MERCHANT_REGION_BLOCKED",
                    "merchant_sales_region_policy",
                    vec![],
                    "This store does not offer sales to the selected country or territory.",
                ));
            }
            if let Some(ref sub) = normalized_sub {
                if mp
                    .subdivision_restrictions
                    .iter()
                    .any(|r| r.action.eq_ignore_ascii_case("block") && r.subdivision_code == *sub)
                {
                    return Ok(make_decision(
                        MarketAccessOutcome::Deny,
                        "MARKET_DENY_MERCHANT_SUBDIVISION_BLOCKED",
                        "MERCHANT_SUBDIVISION_BLOCKED",
                        "merchant_sales_region_policy",
                        vec![],
                        "This store does not offer sales to the selected region.",
                    ));
                }
            }
        }

        // ---------------------------------------------------------------------
        // LEVEL 5: Product / variant restriction (physical, digital, service)
        // ---------------------------------------------------------------------
        for rule in ctx.product_restrictions.iter().filter(|r| r.active) {
            let matches_product = input.product_id.is_some_and(|pid| pid == rule.product_id);
            let matches_variant = match (rule.variant_id, input.variant_id) {
                (None, _) => matches_product,
                (Some(rv), Some(iv)) => matches_product && rv == iv,
                (Some(_), None) => false,
            };
            if !matches_variant {
                continue;
            }
            let reason = if rule.variant_id.is_some() {
                "VARIANT_REGION_RESTRICTED"
            } else {
                "PRODUCT_REGION_RESTRICTED"
            };
            if rule.blocked_countries.iter().any(|c| c == &country_str) {
                return Ok(make_decision(
                    MarketAccessOutcome::Deny,
                    "MARKET_DENY_PRODUCT_COUNTRY_BLOCKED",
                    reason,
                    "product_market_restriction",
                    vec![],
                    "One or more items in your selection are not available for sale in this destination.",
                ));
            }
            if let Some(ref sub) = normalized_sub {
                if rule.blocked_subdivisions.iter().any(|s| s == sub) {
                    return Ok(make_decision(
                        MarketAccessOutcome::Deny,
                        "MARKET_DENY_PRODUCT_SUBDIVISION_BLOCKED",
                        reason,
                        "product_market_restriction",
                        vec![],
                        "One or more items in your selection are not available for sale in this region.",
                    ));
                }
            }
            if !rule.allowed_countries.is_empty()
                && !rule.allowed_countries.iter().any(|c| c == &country_str)
            {
                return Ok(make_decision(
                    MarketAccessOutcome::Deny,
                    "MARKET_DENY_PRODUCT_COUNTRY_NOT_ELIGIBLE",
                    reason,
                    "product_market_restriction",
                    vec![],
                    "One or more items in your selection are not available for sale in this destination.",
                ));
            }
            for cond in &rule.required_conditions {
                collected_conditions.insert(cond.clone());
            }
        }

        // ---------------------------------------------------------------------
        // LEVEL 6: Merchant allowlist or default policy
        // ---------------------------------------------------------------------
        if let Some(mp) = active_merchant_policy {
            let explicit_sub_allows: Vec<&SubdivisionRestrictionRule> = mp
                .subdivision_restrictions
                .iter()
                .filter(|r| {
                    r.action.eq_ignore_ascii_case("allow")
                        && r.subdivision_code.starts_with(&format!("{country_str}-"))
                })
                .collect();

            match mp.default_policy {
                MerchantDefaultRegionPolicy::DenyAll => {
                    return Ok(make_decision(
                        MarketAccessOutcome::Deny,
                        "MARKET_DENY_MERCHANT_DEFAULT_DENY_ALL",
                        "MERCHANT_REGION_NOT_ALLOWED",
                        "merchant_sales_region_policy",
                        vec![],
                        "This store does not offer sales to the selected country or territory.",
                    ));
                }
                MerchantDefaultRegionPolicy::AllowListedOnly => {
                    if !mp.allowed_countries.iter().any(|c| c == &country_str) {
                        return Ok(make_decision(
                            MarketAccessOutcome::Deny,
                            "MARKET_DENY_MERCHANT_NOT_IN_ALLOWLIST",
                            "MERCHANT_REGION_NOT_ALLOWED",
                            "merchant_sales_region_policy",
                            vec![],
                            "This store does not offer sales to the selected country or territory.",
                        ));
                    }
                }
                MerchantDefaultRegionPolicy::AllowPlatformPermitted => {}
            }

            // If merchant configured an explicit subdivision allowlist for this country, require membership
            if !explicit_sub_allows.is_empty() {
                let matched_sub = normalized_sub
                    .as_deref()
                    .is_some_and(|s| explicit_sub_allows.iter().any(|r| r.subdivision_code == s));
                if !matched_sub {
                    return Ok(make_decision(
                        MarketAccessOutcome::Deny,
                        "MARKET_DENY_MERCHANT_SUBDIVISION_NOT_IN_ALLOWLIST",
                        "MERCHANT_SUBDIVISION_BLOCKED",
                        "merchant_sales_region_policy",
                        vec![],
                        "This store does not offer sales to the selected region.",
                    ));
                }
            }

            for cond in &mp.required_conditions {
                collected_conditions.insert(cond.clone());
            }
        }

        // ---------------------------------------------------------------------
        // LEVEL 7: Conditional restrictions and required conditions
        // ---------------------------------------------------------------------
        let missing_conditions: Vec<String> = collected_conditions
            .iter()
            .filter(|c| !input.satisfied_conditions.contains(*c))
            .cloned()
            .collect();

        if !missing_conditions.is_empty() {
            return Ok(make_decision(
                MarketAccessOutcome::Conditional,
                "MARKET_CONDITIONAL_REQUIREMENTS_UNMET",
                "CONDITIONS_NOT_SATISFIED",
                "conditional_market_policy",
                missing_conditions,
                "Additional regional eligibility requirements must be completed before ordering to this destination.",
            ));
        }

        // All applicable precedence levels passed!
        Ok(make_decision(
            MarketAccessOutcome::Allow,
            "MARKET_ACCESS_ALLOWED",
            "POLICY_ALLOWED",
            "market_access_policy_engine",
            collected_conditions.into_iter().collect(),
            "Destination is eligible for purchase.",
        ))
    }

    /// Computes a deterministic policy version map useful for quoting fingerprints.
    #[must_use]
    pub fn policy_fingerprint_components(
        decision: &MarketAccessDecision,
    ) -> BTreeMap<&'static str, String> {
        let mut map = BTreeMap::new();
        map.insert("outcome", decision.outcome.as_str().to_string());
        map.insert("policy_version", decision.policy_version.clone());
        map.insert("country_code", decision.country_code.clone());
        map.insert(
            "subdivision_code",
            decision.subdivision_code.clone().unwrap_or_default(),
        );
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_readiness(cc: &str, state: CountryReadinessState) -> PlatformCountryReadinessRecord {
        PlatformCountryReadinessRecord {
            country_code: cc.to_string(),
            readiness_state: state,
            policy_version: 1,
            policy_source: "test_synthetic_ledger".to_string(),
            required_conditions: if state == CountryReadinessState::Conditional {
                vec!["written_pilot_disclaimer_accepted".to_string()]
            } else {
                vec![]
            },
            gate_evidence: vec![],
            owner_authorization_ref: None,
            notes: None,
            updated_at: Utc::now(),
        }
    }

    fn base_input(cc: &str, sub: Option<&str>) -> MarketAccessEvaluationInput {
        MarketAccessEvaluationInput {
            store_id: StoreId::new(),
            country_code: cc.to_string(),
            subdivision_code: sub.map(str::to_string),
            product_id: Some(Uuid::new_v4()),
            variant_id: Some(Uuid::new_v4()),
            product_kind: ProductKind::Digital,
            satisfied_conditions: BTreeSet::new(),
            evaluation_mode: MarketEvaluationMode::StrictCommercial,
            trace_id: "trace-unit-01".to_string(),
            now: Utc::now(),
        }
    }

    #[test]
    fn seven_promotion_gates_required_before_supported() {
        let now = Utc::now();
        let make_valid_gate = |gate: CountryPromotionGate, cc: &str| CountryGateEvidence {
            gate,
            passed: true,
            evidence_id: Some(Uuid::new_v4()),
            evidence_ref: Some(format!("ref://synthetic/{}", gate.as_str())),
            artifact_sha256: Some("a".repeat(64)),
            reviewer_role: Some(gate.allowed_reviewer_roles()[0].to_string()),
            reviewer_identifier: Some("synth_reviewer".to_string()),
            verified_at: Some(now - chrono::Duration::minutes(5)),
            expires_at: Some(now + chrono::Duration::days(90)),
            country_code: Some(cc.to_string()),
            readiness_scope: Some("platform_country".to_string()),
            status: Some("verified".to_string()),
            revoked_at: None,
        };

        let mut rec = sample_readiness("US", CountryReadinessState::PendingReview);
        assert!(rec.validate_promotion_to_supported_at(now).is_err());

        rec.owner_authorization_ref = Some("A6-B-TEST-SYNTHETIC".to_string());
        // Generic reviewer_role ("specialist") MUST fail closed
        rec.gate_evidence = CountryPromotionGate::ALL
            .iter()
            .map(|g| {
                let mut ev = make_valid_gate(*g, "US");
                ev.reviewer_role = Some("specialist".to_string());
                ev
            })
            .collect();
        assert!(matches!(
            rec.validate_promotion_to_supported_at(now).unwrap_err(),
            DomainError::Forbidden {
                code: "GATE_REVIEWER_ROLE_NOT_AUTHORIZED",
                ..
            }
        ));

        // Only 6 valid gates -> still blocked
        rec.gate_evidence = CountryPromotionGate::ALL[..6]
            .iter()
            .map(|g| make_valid_gate(*g, "US"))
            .collect();
        assert!(matches!(
            rec.validate_promotion_to_supported_at(now).unwrap_err(),
            DomainError::Forbidden {
                code: "COUNTRY_PROMOTION_GATES_INCOMPLETE",
                ..
            }
        ));

        // Expired 7th gate -> BLOCKED
        let mut exp_g7 = make_valid_gate(CountryPromotionGate::ALL[6], "US");
        exp_g7.expires_at = Some(now - chrono::Duration::seconds(1));
        rec.gate_evidence.push(exp_g7);
        assert!(matches!(
            rec.validate_promotion_to_supported_at(now).unwrap_err(),
            DomainError::Forbidden {
                code: "GATE_EVIDENCE_EXPIRED",
                ..
            }
        ));

        // Wrong country (EU DE applied to US) -> BLOCKED
        rec.gate_evidence.pop();
        rec.gate_evidence
            .push(make_valid_gate(CountryPromotionGate::ALL[6], "DE"));
        assert!(matches!(
            rec.validate_promotion_to_supported_at(now).unwrap_err(),
            DomainError::Forbidden {
                code: "GATE_SCOPE_OR_COUNTRY_MISMATCH",
                ..
            }
        ));

        // All 7 valid gates + owner auth -> valid
        rec.gate_evidence.pop();
        rec.gate_evidence
            .push(make_valid_gate(CountryPromotionGate::ALL[6], "US"));
        assert!(rec.validate_promotion_to_supported_at(now).is_ok());

        // Duplicate gate -> BLOCKED
        rec.gate_evidence
            .push(make_valid_gate(CountryPromotionGate::ALL[0], "US"));
        assert!(matches!(
            rec.validate_promotion_to_supported_at(now).unwrap_err(),
            DomainError::Forbidden {
                code: "DUPLICATE_GATE_EVIDENCE",
                ..
            }
        ));
    }

    #[test]
    fn platform_hard_block_and_blocked_state_override_merchant_allowlist() {
        let inp = base_input("US", None);
        let adapter = ConfiguredGeographyBoundaryAdapter::default_unconfigured(inp.now);

        let merchant_allows_us = MerchantSalesRegionPolicy {
            store_id: inp.store_id,
            policy_version: 2,
            default_policy: MerchantDefaultRegionPolicy::AllowListedOnly,
            allowed_countries: vec!["US".to_string()],
            blocked_countries: vec![],
            subdivision_restrictions: vec![],
            required_conditions: vec![],
            effective_from: None,
            effective_until: None,
            updated_at: inp.now,
        };

        // Level 1: Platform hard block overrides even synthetic SUPPORTED + merchant allowlist
        let ctx_hard = MarketAccessPolicyContext {
            platform_hard_blocked_countries: BTreeSet::from(["US".to_string()]),
            platform_hard_blocked_subdivisions: BTreeSet::new(),
            platform_readiness: Some(sample_readiness("US", CountryReadinessState::Supported)),
            merchant_policy: Some(merchant_allows_us.clone()),
            product_restrictions: vec![],
        };
        let dec = MarketAccessPolicyEngine::evaluate(&inp, &ctx_hard, &adapter).expect("eval");
        assert_eq!(dec.outcome, MarketAccessOutcome::Deny);
        assert_eq!(dec.reason_code, "PLATFORM_HARD_BLOCK");

        // Level 2: BLOCKED never overridable by merchant allowlist
        let ctx_blocked = MarketAccessPolicyContext {
            platform_hard_blocked_countries: BTreeSet::new(),
            platform_hard_blocked_subdivisions: BTreeSet::new(),
            platform_readiness: Some(sample_readiness("US", CountryReadinessState::Blocked)),
            merchant_policy: Some(merchant_allows_us),
            product_restrictions: vec![],
        };
        let dec2 = MarketAccessPolicyEngine::evaluate(&inp, &ctx_blocked, &adapter).expect("eval");
        assert_eq!(dec2.outcome, MarketAccessOutcome::Deny);
        assert_eq!(dec2.reason_code, "PLATFORM_COUNTRY_BLOCKED");
    }

    #[test]
    fn pending_review_requires_review_and_conditional_enforces_conditions() {
        let mut inp = base_input("DE", None);
        let adapter = ConfiguredGeographyBoundaryAdapter::default_unconfigured(inp.now);

        let ctx_pending = MarketAccessPolicyContext {
            platform_hard_blocked_countries: BTreeSet::new(),
            platform_hard_blocked_subdivisions: BTreeSet::new(),
            platform_readiness: Some(sample_readiness("DE", CountryReadinessState::PendingReview)),
            merchant_policy: None,
            product_restrictions: vec![],
        };
        let dec = MarketAccessPolicyEngine::evaluate(&inp, &ctx_pending, &adapter).expect("eval");
        assert_eq!(dec.outcome, MarketAccessOutcome::RequiresReview);

        let ctx_cond = MarketAccessPolicyContext {
            platform_hard_blocked_countries: BTreeSet::new(),
            platform_hard_blocked_subdivisions: BTreeSet::new(),
            platform_readiness: Some(sample_readiness("DE", CountryReadinessState::Conditional)),
            merchant_policy: None,
            product_restrictions: vec![],
        };
        let dec_unmet =
            MarketAccessPolicyEngine::evaluate(&inp, &ctx_cond, &adapter).expect("eval");
        assert_eq!(dec_unmet.outcome, MarketAccessOutcome::Conditional);
        assert_eq!(
            dec_unmet.required_conditions,
            vec!["written_pilot_disclaimer_accepted"]
        );

        inp.satisfied_conditions
            .insert("written_pilot_disclaimer_accepted".to_string());
        let dec_met = MarketAccessPolicyEngine::evaluate(&inp, &ctx_cond, &adapter).expect("eval");
        assert_eq!(dec_met.outcome, MarketAccessOutcome::Allow);
    }

    #[test]
    fn sanctions_boundary_stale_and_mandatory_block_fail_closed() {
        let inp = base_input("FR", Some("FR-75C"));
        let mut adapter = ConfiguredGeographyBoundaryAdapter::default_unconfigured(inp.now);
        adapter.metadata.updated_at = inp.now - chrono::Duration::days(60);
        adapter.metadata.max_staleness_secs = 86_400;

        let ctx = MarketAccessPolicyContext {
            platform_hard_blocked_countries: BTreeSet::new(),
            platform_hard_blocked_subdivisions: BTreeSet::new(),
            platform_readiness: Some(sample_readiness("FR", CountryReadinessState::Supported)),
            merchant_policy: None,
            product_restrictions: vec![],
        };
        let dec_stale = MarketAccessPolicyEngine::evaluate(&inp, &ctx, &adapter).expect("eval");
        assert_eq!(dec_stale.outcome, MarketAccessOutcome::RequiresReview);
        assert_eq!(dec_stale.reason_code, "MANDATORY_POLICY_DATA_STALE");

        // Fresh adapter with explicit subdivision mandatory block
        adapter.metadata.updated_at = inp.now;
        adapter
            .mandatory_blocked_subdivisions
            .insert("FR-75C".to_string());
        let dec_block = MarketAccessPolicyEngine::evaluate(&inp, &ctx, &adapter).expect("eval");
        assert_eq!(dec_block.outcome, MarketAccessOutcome::Deny);
        assert_eq!(dec_block.reason_code, "MANDATORY_RESTRICTION_BLOCKED");

        // Party screening stays separate and NEVER claims clearance when unconfigured
        let party = adapter.screen_party(
            &PartyScreeningRequest {
                correlation_id: "corr-1".to_string(),
                country_code: "FR".to_string(),
                entity_kind: "individual".to_string(),
                subject_digest_sha256: None,
            },
            inp.now,
        );
        assert_eq!(party.outcome, ScreeningOutcome::ReviewRequired);
        assert_eq!(party.scope, "party_sanctions_screening");
    }

    #[test]
    fn product_and_subdivision_restrictions_and_digital_goods_enforced() {
        let mut inp = base_input("US", Some("CA"));
        let prod_id = inp.product_id.expect("pid");
        let var_id = inp.variant_id.expect("vid");
        let adapter = ConfiguredGeographyBoundaryAdapter::default_unconfigured(inp.now);

        let ctx = MarketAccessPolicyContext {
            platform_hard_blocked_countries: BTreeSet::new(),
            platform_hard_blocked_subdivisions: BTreeSet::new(),
            platform_readiness: Some(sample_readiness("US", CountryReadinessState::Supported)),
            merchant_policy: Some(MerchantSalesRegionPolicy {
                store_id: inp.store_id,
                policy_version: 3,
                default_policy: MerchantDefaultRegionPolicy::AllowListedOnly,
                allowed_countries: vec!["US".to_string()],
                blocked_countries: vec![],
                subdivision_restrictions: vec![],
                required_conditions: vec![],
                effective_from: None,
                effective_until: None,
                updated_at: inp.now,
            }),
            product_restrictions: vec![ProductMarketRestriction {
                id: Uuid::new_v4(),
                store_id: inp.store_id,
                product_id: prod_id,
                variant_id: Some(var_id),
                product_kind: ProductKind::Digital,
                allowed_countries: vec![],
                blocked_countries: vec![],
                blocked_subdivisions: vec!["US-CA".to_string()],
                required_conditions: vec![],
                active: true,
                policy_version: 1,
            }],
        };

        let dec = MarketAccessPolicyEngine::evaluate(&inp, &ctx, &adapter).expect("eval");
        assert_eq!(dec.outcome, MarketAccessOutcome::Deny);
        assert_eq!(dec.reason_code, "VARIANT_REGION_RESTRICTED");
        assert_eq!(dec.subdivision_code.as_deref(), Some("US-CA"));

        // Different subdivision in same country passes
        inp.subdivision_code = Some("US-NY".to_string());
        let dec_ny = MarketAccessPolicyEngine::evaluate(&inp, &ctx, &adapter).expect("eval");
        assert_eq!(dec_ny.outcome, MarketAccessOutcome::Allow);
    }

    /// Deterministic offline test adapter exercising ALL 7 Section 5 failure & success modes.
    struct DeterministicFixtureSanctionsAdapter {
        outcome: ScreeningOutcome,
        decision_code: &'static str,
    }

    impl SanctionsScreeningAdapter for DeterministicFixtureSanctionsAdapter {
        fn metadata(&self) -> SanctionsPolicyMetadata {
            SanctionsPolicyMetadata {
                provider_id: "deterministic_fixture_v1".to_string(),
                policy_source: "synthetic_sanctions_fixture".to_string(),
                version: "fixture-v1".to_string(),
                updated_at: Utc::now(),
                max_staleness_secs: 3600,
                provenance_note: Some(
                    "Offline deterministic fixture only; zero real screening".to_string(),
                ),
            }
        }

        fn check_restricted_geography(
            &self,
            _country: CountryCode,
            _subdivision: Option<&str>,
            now: DateTime<Utc>,
        ) -> SanctionsScreeningResult {
            SanctionsScreeningResult {
                outcome: self.outcome.clone(),
                decision_code: self.decision_code.to_string(),
                policy_source: "synthetic_sanctions_fixture".to_string(),
                policy_version: "fixture-v1".to_string(),
                updated_at: now,
                scope: "restricted_geography".to_string(),
            }
        }

        fn screen_party(
            &self,
            _request: &PartyScreeningRequest,
            now: DateTime<Utc>,
        ) -> SanctionsScreeningResult {
            SanctionsScreeningResult {
                outcome: self.outcome.clone(),
                decision_code: self.decision_code.to_string(),
                policy_source: "synthetic_sanctions_fixture".to_string(),
                policy_version: "fixture-v1".to_string(),
                updated_at: now,
                scope: "party_sanctions_screening".to_string(),
            }
        }
    }

    #[test]
    fn sanctions_adapter_all_seven_deterministic_fixture_modes_fail_closed() {
        let inp = base_input("DE", None);
        let ctx = MarketAccessPolicyContext {
            platform_hard_blocked_countries: BTreeSet::new(),
            platform_hard_blocked_subdivisions: BTreeSet::new(),
            platform_readiness: Some(sample_readiness("DE", CountryReadinessState::Supported)),
            merchant_policy: None,
            product_restrictions: vec![],
        };

        let cases = [
            // 1. Match -> DENY
            (
                ScreeningOutcome::MandatoryBlock,
                "FIXTURE_MATCH",
                MarketAccessOutcome::Deny,
                "MANDATORY_RESTRICTION_BLOCKED",
            ),
            // 2. No match -> ALLOW
            (
                ScreeningOutcome::Clear,
                "FIXTURE_CLEAR",
                MarketAccessOutcome::Allow,
                "POLICY_ALLOWED",
            ),
            // 3. Provider unavailable -> REQUIRES_REVIEW (fail-closed)
            (
                ScreeningOutcome::ProviderUnavailable,
                "FIXTURE_UNAVAILABLE",
                MarketAccessOutcome::RequiresReview,
                "MANDATORY_RESTRICTION_REVIEW_REQUIRED",
            ),
            // 4. Stale provider data -> REQUIRES_REVIEW (fail-closed)
            (
                ScreeningOutcome::StalePolicyData,
                "FIXTURE_STALE",
                MarketAccessOutcome::RequiresReview,
                "MANDATORY_POLICY_DATA_STALE",
            ),
            // 5. Invalid response -> REQUIRES_REVIEW (fail-closed)
            (
                ScreeningOutcome::InvalidResponse,
                "FIXTURE_INVALID_RESP",
                MarketAccessOutcome::RequiresReview,
                "MANDATORY_PROVIDER_INVALID_RESPONSE",
            ),
            // 6. Timeout -> REQUIRES_REVIEW (fail-closed)
            (
                ScreeningOutcome::ProviderTimeout,
                "FIXTURE_TIMEOUT",
                MarketAccessOutcome::RequiresReview,
                "MANDATORY_PROVIDER_TIMEOUT",
            ),
            // 7. Missing configuration -> REQUIRES_REVIEW (fail-closed)
            (
                ScreeningOutcome::MissingConfiguration,
                "FIXTURE_MISSING_CFG",
                MarketAccessOutcome::RequiresReview,
                "MANDATORY_PROVIDER_MISSING_CONFIG",
            ),
        ];

        for (fixture_outcome, code, expected_outcome, expected_reason) in cases {
            let adapter = DeterministicFixtureSanctionsAdapter {
                outcome: fixture_outcome,
                decision_code: code,
            };
            let dec = MarketAccessPolicyEngine::evaluate(&inp, &ctx, &adapter).expect("eval");
            assert_eq!(dec.outcome, expected_outcome, "case={code}");
            assert_eq!(dec.reason_code, expected_reason, "case={code}");
            assert_eq!(
                dec.outcome.is_permitted(),
                expected_outcome == MarketAccessOutcome::Allow
            );
        }
    }

    #[test]
    fn conditional_requires_every_configured_condition_to_be_satisfied() {
        let mut inp = base_input("DE", None);
        let adapter = ConfiguredGeographyBoundaryAdapter::default_unconfigured(inp.now);
        let mut readiness = sample_readiness("DE", CountryReadinessState::Conditional);
        readiness.required_conditions = vec![
            "cond_a_legal_disclaimer".to_string(),
            "cond_b_tax_id_verified".to_string(),
        ];
        let ctx = MarketAccessPolicyContext {
            platform_hard_blocked_countries: BTreeSet::new(),
            platform_hard_blocked_subdivisions: BTreeSet::new(),
            platform_readiness: Some(readiness),
            merchant_policy: None,
            product_restrictions: vec![],
        };

        // 0/2 satisfied -> CONDITIONAL
        let d0 = MarketAccessPolicyEngine::evaluate(&inp, &ctx, &adapter).expect("eval");
        assert_eq!(d0.outcome, MarketAccessOutcome::Conditional);
        assert_eq!(d0.required_conditions.len(), 2);

        // 1/2 satisfied -> still CONDITIONAL (only missing condition listed)
        inp.satisfied_conditions
            .insert("cond_a_legal_disclaimer".to_string());
        let d1 = MarketAccessPolicyEngine::evaluate(&inp, &ctx, &adapter).expect("eval");
        assert_eq!(d1.outcome, MarketAccessOutcome::Conditional);
        assert_eq!(d1.required_conditions, vec!["cond_b_tax_id_verified"]);

        // 2/2 satisfied -> ALLOW
        inp.satisfied_conditions
            .insert("cond_b_tax_id_verified".to_string());
        let d2 = MarketAccessPolicyEngine::evaluate(&inp, &ctx, &adapter).expect("eval");
        assert_eq!(d2.outcome, MarketAccessOutcome::Allow);
    }
}
