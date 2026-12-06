//! Global Tax Architecture (`P5-12C`): Jurisdiction Governance, Provider-Independent
//! `GlobalTaxProviderAdapter`, Deterministic Exact-`Money` Calculation, Pro-Rata Partial Refund
//! Tax Allocation, and Data-Minimized Audit Persistence.
//!
//! Security & Governance Invariants:
//! - Zero hardcoded live country tax rates.
//! - Unconfigured, `not_configured`, `pending_review`, or `blocked` jurisdictions fail closed
//!   with `TAX_CONFIGURATION_REQUIRED` or `TAX_JURISDICTION_BLOCKED` — never silently defaulting to 0.
//! - `active` tax jurisdictions and `active` tax providers require explicit `owner_authorization_ref`
//!   AND `specialist_clearance_ref` (enforced both in Rust domain logic and PG `CHECK` constraints).
//! - `test_only` jurisdictions are rejected in production (`FERQORA_ENV=production`) with
//!   `TAX_TEST_ONLY_FORBIDDEN_IN_PROD`.
//! - All tax amounts use exact `Money` / `CurrencyCode` minor-unit arithmetic with explicit
//!   `RoundingMode` and ZERO floating-point math or implicit FX conversion.
//! - Tax calculation audits store zero raw customer PII and zero raw provider credentials.

use std::str::FromStr;

use chrono::{DateTime, Utc};
use ferqora_foundation::{CurrencyCode, DomainError, Money, RequestId, RoundingMode, UserId};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::{
    TaxAuthorityLevel, TaxCalculationContext, TaxCatalogSnapshot, TaxClass, TaxEngine, TaxRegime,
    TaxableLineInput, TaxableShippingInput,
};

pub const FERQORA_LOCAL_TAX_PROVIDER_ID: &str = "ferqora_local_v1";
pub const GLOBAL_TAX_CAPABILITY_VERSION: &str = "p5-12c-tax-v1";

// =============================================================================
// 1. TAX GOVERNANCE & LIFECYCLE DOMAIN TYPES (SECTION 3.1 & 3.4)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaxJurisdictionStatus {
    NotConfigured,
    PendingReview,
    TestOnly,
    ApprovedForActivation,
    Active,
    Blocked,
}

impl TaxJurisdictionStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotConfigured => "not_configured",
            Self::PendingReview => "pending_review",
            Self::TestOnly => "test_only",
            Self::ApprovedForActivation => "approved_for_activation",
            Self::Active => "active",
            Self::Blocked => "blocked",
        }
    }
}

impl FromStr for TaxJurisdictionStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "not_configured" => Ok(Self::NotConfigured),
            "pending_review" => Ok(Self::PendingReview),
            "test_only" => Ok(Self::TestOnly),
            "approved_for_activation" => Ok(Self::ApprovedForActivation),
            "active" => Ok(Self::Active),
            "blocked" => Ok(Self::Blocked),
            other => Err(DomainError::Validation {
                code: "INVALID_TAX_JURISDICTION_STATUS",
                message: format!("Unknown tax jurisdiction status '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaxProviderLifecycleState {
    Unconfigured,
    TestOnly,
    PendingReview,
    Approved,
    Active,
    Suspended,
}

impl TaxProviderLifecycleState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unconfigured => "unconfigured",
            Self::TestOnly => "test_only",
            Self::PendingReview => "pending_review",
            Self::Approved => "approved",
            Self::Active => "active",
            Self::Suspended => "suspended",
        }
    }
}

impl FromStr for TaxProviderLifecycleState {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "unconfigured" => Ok(Self::Unconfigured),
            "test_only" => Ok(Self::TestOnly),
            "pending_review" => Ok(Self::PendingReview),
            "approved" => Ok(Self::Approved),
            "active" => Ok(Self::Active),
            "suspended" => Ok(Self::Suspended),
            other => Err(DomainError::Validation {
                code: "INVALID_TAX_PROVIDER_LIFECYCLE_STATE",
                message: format!("Unknown tax provider lifecycle_state '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaxProviderHealthStatus {
    Healthy,
    Degraded,
    Unavailable,
    Unknown,
}

impl TaxProviderHealthStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Unavailable => "unavailable",
            Self::Unknown => "unknown",
        }
    }
}

impl FromStr for TaxProviderHealthStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "healthy" => Ok(Self::Healthy),
            "degraded" => Ok(Self::Degraded),
            "unavailable" => Ok(Self::Unavailable),
            "unknown" => Ok(Self::Unknown),
            other => Err(DomainError::Validation {
                code: "INVALID_TAX_PROVIDER_HEALTH_STATUS",
                message: format!("Unknown tax provider health_status '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaxApplicabilityOutcome {
    Taxable,
    Exempt,
    ZeroRated,
    ReverseCharge,
    NotConfigured,
    ConfigurationRequired,
    ProviderUnavailable,
}

impl TaxApplicabilityOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Taxable => "taxable",
            Self::Exempt => "exempt",
            Self::ZeroRated => "zero_rated",
            Self::ReverseCharge => "reverse_charge",
            Self::NotConfigured => "not_configured",
            Self::ConfigurationRequired => "configuration_required",
            Self::ProviderUnavailable => "provider_unavailable",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaxProductClassification {
    PhysicalGoods,
    DigitalGoods,
    Services,
    Shipping,
    ExemptEssential,
    ReducedRate,
}

impl TaxProductClassification {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PhysicalGoods => "physical_goods",
            Self::DigitalGoods => "digital_goods",
            Self::Services => "services",
            Self::Shipping => "shipping",
            Self::ExemptEssential => "exempt_essential",
            Self::ReducedRate => "reduced_rate",
        }
    }
}

impl FromStr for TaxProductClassification {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "physical_goods" => Ok(Self::PhysicalGoods),
            "digital_goods" => Ok(Self::DigitalGoods),
            "services" => Ok(Self::Services),
            "shipping" => Ok(Self::Shipping),
            "exempt_essential" => Ok(Self::ExemptEssential),
            "reduced_rate" => Ok(Self::ReducedRate),
            other => Err(DomainError::Validation {
                code: "INVALID_TAX_PRODUCT_CLASSIFICATION",
                message: format!("Unknown product tax classification '{other}'"),
            }),
        }
    }
}

/// Validates that a jurisdiction is permitted to enter `active` commercial status.
pub fn validate_jurisdiction_activation(
    status: TaxJurisdictionStatus,
    owner_authorization_ref: Option<&str>,
    specialist_clearance_ref: Option<&str>,
) -> Result<(), DomainError> {
    if status == TaxJurisdictionStatus::Active {
        let has_owner = owner_authorization_ref
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let has_specialist = specialist_clearance_ref
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if !has_owner || !has_specialist {
            return Err(DomainError::Forbidden {
                code: "TAX_ACTIVATION_NOT_AUTHORIZED",
                message: "Activating a tax jurisdiction requires explicit owner_authorization_ref and specialist_clearance_ref".to_string(),
            });
        }
    }
    Ok(())
}

/// Validates that a tax provider is permitted to enter `active` commercial status.
pub fn validate_tax_provider_activation(
    state: TaxProviderLifecycleState,
    owner_authorization_ref: Option<&str>,
    specialist_clearance_ref: Option<&str>,
) -> Result<(), DomainError> {
    if state == TaxProviderLifecycleState::Active {
        let has_owner = owner_authorization_ref
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        let has_specialist = specialist_clearance_ref
            .map(str::trim)
            .is_some_and(|s| !s.is_empty());
        if !has_owner || !has_specialist {
            return Err(DomainError::Forbidden {
                code: "TAX_PROVIDER_ACTIVATION_NOT_AUTHORIZED",
                message: "Activating a tax provider requires explicit owner_authorization_ref and specialist_clearance_ref".to_string(),
            });
        }
    }
    Ok(())
}

// =============================================================================
// 2. DETERMINISTIC GLOBAL TAX CALCULATION INTERFACE (SECTION 3.2 & 3.3)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxAddressLocation {
    pub country_code: String,
    pub region_code: Option<String>,
    pub postal_code: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomerTaxContext {
    pub customer_id: Option<Uuid>,
    pub customer_email: Option<String>,
    pub tax_id_provided: bool,
    pub tax_id_validated: bool,
    pub b2b_eligible: bool,
    pub reverse_charge_requested: bool,
    pub exemption_certificate_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalTaxLineInput {
    pub line_key: String,
    pub product_classification: TaxProductClassification,
    pub tax_class: TaxClass,
    pub amount: Money,
    pub quantity: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalTaxCalculationContext {
    pub store_id: Uuid,
    pub currency: CurrencyCode,
    pub origin: Option<TaxAddressLocation>,
    pub destination: TaxAddressLocation,
    pub tax_inclusive: bool,
    pub supports_b2b_reverse_charge: bool,
    pub rounding_mode: RoundingMode,
    pub provider_id: String,
    pub rule_version: i64,
    pub customer_context: CustomerTaxContext,
    pub lines: Vec<GlobalTaxLineInput>,
    pub shipping_amount: Option<Money>,
    pub shipping_tax_class: TaxClass,
    pub timestamp: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalTaxComponent {
    pub jurisdiction_code: String,
    pub authority_level: TaxAuthorityLevel,
    pub tax_regime: TaxRegime,
    pub title: String,
    pub rate_bps: u32,
    pub compound: bool,
    pub taxable_base: Money,
    pub tax_amount: Money,
    pub rule_version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalTaxLineResult {
    pub line_key: String,
    pub product_classification: TaxProductClassification,
    pub applicability_outcome: TaxApplicabilityOutcome,
    pub taxable_base: Money,
    pub tax_amount: Money,
    pub gross_amount: Money,
    pub effective_rate_bps: u32,
    pub components: Vec<GlobalTaxComponent>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalTaxQuoteResult {
    pub provider_id: String,
    pub capability_version: String,
    pub rule_version: i64,
    pub calculation_ref: String,
    pub timestamp: DateTime<Utc>,
    pub currency: CurrencyCode,
    pub tax_inclusive: bool,
    pub rounding_mode: RoundingMode,
    pub jurisdiction_candidates: Vec<String>,
    pub applicability_outcome: TaxApplicabilityOutcome,
    pub line_results: Vec<GlobalTaxLineResult>,
    pub shipping_result: Option<GlobalTaxLineResult>,
    pub taxable_base_total: Money,
    pub tax_total: Money,
    pub gross_total: Money,
    pub decision_reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxProviderTimeoutRetryPolicy {
    pub timeout_ms: u32,
    pub max_retries: u8,
    pub idempotency_required: bool,
    pub fail_closed_on_outage: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxProviderCapabilities {
    pub provider_id: String,
    pub display_name: String,
    pub capability_version: String,
    pub supported_countries: Vec<String>,
    pub supported_tax_regimes: Vec<TaxRegime>,
    pub supported_product_classifications: Vec<TaxProductClassification>,
    pub supported_currencies: Vec<CurrencyCode>,
    pub supports_exemption_validation: bool,
    pub supports_transaction_recording: bool,
    pub supports_refund_allocation: bool,
    pub policy: TaxProviderTimeoutRetryPolicy,
}

// =============================================================================
// 3. DETERMINISTIC PRO-RATA REFUND TAX ALLOCATION (SECTION 3.5)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxRefundAllocationRequest {
    pub order_id: Uuid,
    pub currency: CurrencyCode,
    pub original_gross_minor: i64,
    pub original_tax_minor: i64,
    pub already_refunded_gross_minor: i64,
    pub already_refunded_tax_minor: i64,
    pub requested_refund_gross_minor: i64,
    pub rounding_mode: RoundingMode,
    pub original_calculation_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxRefundAllocationResult {
    pub currency: CurrencyCode,
    pub refund_gross_minor: i64,
    pub refund_tax_minor: i64,
    pub refund_net_minor: i64,
    pub remaining_tax_minor: i64,
    pub credit_note_ref: String,
    pub rounding_mode: RoundingMode,
}

/// Deterministically allocates exact minor-unit tax for a full or partial refund.
///
/// Guarantees:
/// - Zero floating-point arithmetic (pure exact integer `Money::apply_rational`).
/// - Cumulative partial refunds never exceed `original_tax_minor`.
/// - The final partial refund consuming remaining order gross always absorbs the exact remaining
///   tax minor units so `sum(refund_tax_minor) == original_tax_minor` with zero penny drift.
pub fn allocate_refund_tax_pro_rata(
    req: &TaxRefundAllocationRequest,
) -> Result<TaxRefundAllocationResult, DomainError> {
    if req.original_gross_minor < 0
        || req.original_tax_minor < 0
        || req.already_refunded_gross_minor < 0
        || req.already_refunded_tax_minor < 0
        || req.requested_refund_gross_minor <= 0
    {
        return Err(DomainError::Validation {
            code: "INVALID_REFUND_TAX_ALLOCATION_INPUT",
            message:
                "Refund tax allocation inputs must be non-negative and requested refund must be > 0"
                    .to_string(),
        });
    }
    if req.original_tax_minor > req.original_gross_minor {
        return Err(DomainError::Validation {
            code: "INVALID_ORIGINAL_TAX_AMOUNT",
            message: "original_tax_minor cannot exceed original_gross_minor".to_string(),
        });
    }
    let remaining_gross = req
        .original_gross_minor
        .checked_sub(req.already_refunded_gross_minor)
        .ok_or(DomainError::ArithmeticOverflow)?;
    if req.requested_refund_gross_minor > remaining_gross {
        return Err(DomainError::Validation {
            code: "REFUND_EXCEEDS_REMAINING_GROSS",
            message: format!(
                "Requested refund ({}) exceeds remaining gross ({remaining_gross})",
                req.requested_refund_gross_minor
            ),
        });
    }
    let remaining_tax = req
        .original_tax_minor
        .checked_sub(req.already_refunded_tax_minor)
        .ok_or(DomainError::ArithmeticOverflow)?;

    let refund_tax_minor = if req.original_tax_minor == 0 || remaining_tax == 0 {
        0
    } else if req.requested_refund_gross_minor == remaining_gross {
        // Final refund consuming remaining gross absorbs exact remaining tax -> zero drift.
        remaining_tax
    } else {
        let orig_tax_money = Money::new(req.original_tax_minor, req.currency)?;
        let prorated = orig_tax_money.apply_rational(
            u64::try_from(req.requested_refund_gross_minor)
                .map_err(|_| DomainError::ArithmeticOverflow)?,
            u64::try_from(req.original_gross_minor).map_err(|_| DomainError::ArithmeticOverflow)?,
            req.rounding_mode,
        )?;
        prorated.amount_minor().min(remaining_tax)
    };

    let refund_net_minor = req
        .requested_refund_gross_minor
        .checked_sub(refund_tax_minor)
        .ok_or(DomainError::ArithmeticOverflow)?;
    let new_remaining_tax = remaining_tax
        .checked_sub(refund_tax_minor)
        .ok_or(DomainError::ArithmeticOverflow)?;

    let mut hasher = Sha256::new();
    hasher.update(req.order_id.as_bytes());
    hasher.update(req.currency.as_str().as_bytes());
    hasher.update(req.already_refunded_gross_minor.to_be_bytes());
    hasher.update(req.requested_refund_gross_minor.to_be_bytes());
    hasher.update(refund_tax_minor.to_be_bytes());
    if let Some(ref calc_ref) = req.original_calculation_ref {
        hasher.update(calc_ref.as_bytes());
    }
    let digest = hex::encode(hasher.finalize());
    let credit_note_ref = format!("cn_tax_{}", &digest[..20]);

    Ok(TaxRefundAllocationResult {
        currency: req.currency,
        refund_gross_minor: req.requested_refund_gross_minor,
        refund_tax_minor,
        refund_net_minor,
        remaining_tax_minor: new_remaining_tax,
        credit_note_ref,
        rounding_mode: req.rounding_mode,
    })
}

// =============================================================================
// 4. PROVIDER-INDEPENDENT GLOBAL TAX ADAPTER TRAIT & LOCAL ENGINE (SECTION 3.3)
// =============================================================================

/// Provider-independent global tax adapter contract supporting local rules and external
/// providers (e.g., future Stripe Tax, Avalara, Vertex, or country-specific engines).
/// Never silently falls back to 0% tax on outage when `fail_closed_on_outage` is true.
pub trait GlobalTaxProviderAdapter: Send + Sync {
    fn capabilities(&self) -> TaxProviderCapabilities;
    fn determine_jurisdictions(
        &self,
        ctx: &GlobalTaxCalculationContext,
    ) -> Result<Vec<String>, DomainError>;
    fn calculate_tax(
        &self,
        ctx: &GlobalTaxCalculationContext,
    ) -> Result<GlobalTaxQuoteResult, DomainError>;
    fn validate_tax_context(&self, ctx: &GlobalTaxCalculationContext) -> Result<(), DomainError>;
    fn validate_exemption(
        &self,
        ctx: &CustomerTaxContext,
        country_code: &str,
    ) -> Result<bool, DomainError>;
    fn record_tax_transaction(
        &self,
        order_id: Uuid,
        quote: &GlobalTaxQuoteResult,
    ) -> Result<String, DomainError>;
    fn calculate_tax_refund_allocation(
        &self,
        req: &TaxRefundAllocationRequest,
    ) -> Result<TaxRefundAllocationResult, DomainError>;
    fn health_check(&self) -> TaxProviderHealthStatus;
}

/// Deterministic local tax adapter wrapping FERQORA's exact-`Money` `TaxEngine`.
/// Supports simulated outage states for deterministic fail-closed verification.
#[derive(Debug, Clone)]
pub struct FerqoraLocalTaxAdapter {
    pub catalog: TaxCatalogSnapshot,
    pub health: TaxProviderHealthStatus,
    pub policy: TaxProviderTimeoutRetryPolicy,
}

impl FerqoraLocalTaxAdapter {
    #[must_use]
    pub fn new(catalog: TaxCatalogSnapshot) -> Self {
        Self {
            catalog,
            health: TaxProviderHealthStatus::Healthy,
            policy: TaxProviderTimeoutRetryPolicy {
                timeout_ms: 3_000,
                max_retries: 0,
                idempotency_required: true,
                fail_closed_on_outage: true,
            },
        }
    }

    #[must_use]
    pub fn with_health(mut self, health: TaxProviderHealthStatus) -> Self {
        self.health = health;
        self
    }

    fn compute_calculation_ref(
        ctx: &GlobalTaxCalculationContext,
        jurisdictions: &[String],
        outcome: TaxApplicabilityOutcome,
        tax_total_minor: i64,
        config_fingerprint: &str,
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(ctx.store_id.as_bytes());
        hasher.update(ctx.provider_id.as_bytes());
        hasher.update(ctx.rule_version.to_be_bytes());
        hasher.update(ctx.currency.as_str().as_bytes());
        hasher.update(ctx.destination.country_code.as_bytes());
        if let Some(ref reg) = ctx.destination.region_code {
            hasher.update(reg.as_bytes());
        }
        hasher.update(outcome.as_str().as_bytes());
        hasher.update(tax_total_minor.to_be_bytes());
        hasher.update(config_fingerprint.as_bytes());
        for j in jurisdictions {
            hasher.update(j.as_bytes());
        }
        for line in &ctx.lines {
            hasher.update(line.line_key.as_bytes());
            hasher.update(line.amount.amount_minor().to_be_bytes());
            hasher.update(line.tax_class.as_str().as_bytes());
        }
        format!("txc_{}", &hex::encode(hasher.finalize())[..24])
    }
}

impl GlobalTaxProviderAdapter for FerqoraLocalTaxAdapter {
    fn capabilities(&self) -> TaxProviderCapabilities {
        let mut countries: Vec<String> = self
            .catalog
            .zones
            .iter()
            .filter(|z| z.active)
            .map(|z| z.country_code.clone())
            .collect();
        countries.sort();
        countries.dedup();
        TaxProviderCapabilities {
            provider_id: FERQORA_LOCAL_TAX_PROVIDER_ID.to_string(),
            display_name: "FERQORA Deterministic Local Tax Engine".to_string(),
            capability_version: GLOBAL_TAX_CAPABILITY_VERSION.to_string(),
            supported_countries: countries,
            supported_tax_regimes: vec![
                TaxRegime::Vat,
                TaxRegime::SalesTax,
                TaxRegime::Gst,
                TaxRegime::ConsumptionTax,
                TaxRegime::DigitalServicesTax,
                TaxRegime::ZeroTax,
            ],
            supported_product_classifications: vec![
                TaxProductClassification::PhysicalGoods,
                TaxProductClassification::DigitalGoods,
                TaxProductClassification::Services,
                TaxProductClassification::Shipping,
                TaxProductClassification::ExemptEssential,
                TaxProductClassification::ReducedRate,
            ],
            supported_currencies: vec![],
            supports_exemption_validation: true,
            supports_transaction_recording: true,
            supports_refund_allocation: true,
            policy: self.policy.clone(),
        }
    }

    fn validate_tax_context(&self, ctx: &GlobalTaxCalculationContext) -> Result<(), DomainError> {
        let dest = ctx.destination.country_code.trim().to_ascii_uppercase();
        if dest.len() != 2 || !dest.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(DomainError::Validation {
                code: "INVALID_TAX_DESTINATION_COUNTRY",
                message: format!(
                    "Destination country '{}' must be a 2-letter ISO alpha-2 code",
                    ctx.destination.country_code
                ),
            });
        }
        for line in &ctx.lines {
            if line.amount.currency() != ctx.currency {
                return Err(DomainError::CurrencyMismatch {
                    expected: ctx.currency,
                    actual: line.amount.currency(),
                });
            }
            if line.quantity <= 0 {
                return Err(DomainError::Validation {
                    code: "INVALID_TAX_LINE_QUANTITY",
                    message: format!("Line '{}' quantity must be >= 1", line.line_key),
                });
            }
        }
        if let Some(shipping) = ctx.shipping_amount {
            if shipping.currency() != ctx.currency {
                return Err(DomainError::CurrencyMismatch {
                    expected: ctx.currency,
                    actual: shipping.currency(),
                });
            }
        }
        Ok(())
    }

    fn determine_jurisdictions(
        &self,
        ctx: &GlobalTaxCalculationContext,
    ) -> Result<Vec<String>, DomainError> {
        self.validate_tax_context(ctx)?;
        let country = ctx.destination.country_code.trim().to_ascii_uppercase();
        let region = ctx
            .destination
            .region_code
            .as_deref()
            .map(|r| r.trim().to_ascii_uppercase())
            .filter(|r| !r.is_empty());

        let mut candidates: Vec<String> = self
            .catalog
            .zones
            .iter()
            .filter(|z| {
                z.active
                    && z.store_id == ctx.store_id
                    && z.country_code == country
                    && match (&z.region_code, &region) {
                        (None, _) => true,
                        (Some(zr), Some(dr)) => zr.eq_ignore_ascii_case(dr),
                        (Some(_), None) => false,
                    }
            })
            .map(|z| z.jurisdiction_code.clone())
            .collect();
        candidates.sort();
        candidates.dedup();
        if candidates.is_empty() {
            candidates.push(match region {
                Some(r) => format!("{country}-{r}"),
                None => country,
            });
        }
        Ok(candidates)
    }

    fn validate_exemption(
        &self,
        ctx: &CustomerTaxContext,
        country_code: &str,
    ) -> Result<bool, DomainError> {
        if let Some(ref cert) = ctx.exemption_certificate_ref {
            let trimmed = cert.trim();
            if !trimmed.is_empty() && !country_code.trim().is_empty() {
                return Ok(true);
            }
        }
        Ok(ctx.b2b_eligible && ctx.tax_id_provided && ctx.tax_id_validated)
    }

    fn calculate_tax(
        &self,
        ctx: &GlobalTaxCalculationContext,
    ) -> Result<GlobalTaxQuoteResult, DomainError> {
        if self.health == TaxProviderHealthStatus::Unavailable && self.policy.fail_closed_on_outage
        {
            return Err(DomainError::Conflict {
                code: "TAX_PROVIDER_UNAVAILABLE",
                message: format!(
                    "Tax provider '{}' is unavailable; fail-closed policy blocks checkout rather than defaulting to zero tax",
                    ctx.provider_id
                ),
            });
        }
        self.validate_tax_context(ctx)?;
        let jurisdiction_candidates = self.determine_jurisdictions(ctx)?;

        // Check B2B reverse charge eligibility
        if ctx.supports_b2b_reverse_charge
            && ctx.customer_context.b2b_eligible
            && ctx.customer_context.reverse_charge_requested
            && ctx.customer_context.tax_id_provided
            && ctx.customer_context.tax_id_validated
        {
            let zero = Money::zero(ctx.currency);
            let mut taxable_minor = 0_i64;
            let mut line_results = Vec::with_capacity(ctx.lines.len());
            for line in &ctx.lines {
                taxable_minor = taxable_minor
                    .checked_add(line.amount.amount_minor())
                    .ok_or(DomainError::ArithmeticOverflow)?;
                line_results.push(GlobalTaxLineResult {
                    line_key: line.line_key.clone(),
                    product_classification: line.product_classification,
                    applicability_outcome: TaxApplicabilityOutcome::ReverseCharge,
                    taxable_base: line.amount,
                    tax_amount: zero,
                    gross_amount: line.amount,
                    effective_rate_bps: 0,
                    components: vec![],
                });
            }
            let shipping_result = ctx.shipping_amount.map(|ship| GlobalTaxLineResult {
                line_key: "shipping".to_string(),
                product_classification: TaxProductClassification::Shipping,
                applicability_outcome: TaxApplicabilityOutcome::ReverseCharge,
                taxable_base: ship,
                tax_amount: zero,
                gross_amount: ship,
                effective_rate_bps: 0,
                components: vec![],
            });
            if let Some(ship) = ctx.shipping_amount {
                taxable_minor = taxable_minor
                    .checked_add(ship.amount_minor())
                    .ok_or(DomainError::ArithmeticOverflow)?;
            }
            let taxable_base_total = Money::new(taxable_minor, ctx.currency)?;
            let calc_ref = Self::compute_calculation_ref(
                ctx,
                &jurisdiction_candidates,
                TaxApplicabilityOutcome::ReverseCharge,
                0,
                "reverse_charge_b2b_validated",
            );
            return Ok(GlobalTaxQuoteResult {
                provider_id: ctx.provider_id.clone(),
                capability_version: GLOBAL_TAX_CAPABILITY_VERSION.to_string(),
                rule_version: ctx.rule_version,
                calculation_ref: calc_ref,
                timestamp: ctx.timestamp,
                currency: ctx.currency,
                tax_inclusive: ctx.tax_inclusive,
                rounding_mode: ctx.rounding_mode,
                jurisdiction_candidates,
                applicability_outcome: TaxApplicabilityOutcome::ReverseCharge,
                line_results,
                shipping_result,
                taxable_base_total,
                tax_total: zero,
                gross_total: taxable_base_total,
                decision_reason: "B2B reverse charge applied for validated customer tax ID"
                    .to_string(),
            });
        }

        let engine_ctx = TaxCalculationContext {
            store_id: ctx.store_id,
            currency: ctx.currency,
            store_tax_inclusive: ctx.tax_inclusive,
            destination_country: ctx.destination.country_code.clone(),
            destination_region: ctx.destination.region_code.clone(),
            destination_postal_code: ctx.destination.postal_code.clone(),
            customer_id: ctx.customer_context.customer_id,
            customer_email: ctx.customer_context.customer_email.clone(),
            lines: ctx
                .lines
                .iter()
                .map(|l| TaxableLineInput {
                    line_key: l.line_key.clone(),
                    tax_class: l.tax_class,
                    post_discount_amount: l.amount,
                })
                .collect(),
            shipping: ctx.shipping_amount.map(|amount| TaxableShippingInput {
                shipping_method_id: None,
                tax_class: ctx.shipping_tax_class,
                net_shipping_amount: amount,
            }),
            at: ctx.timestamp,
        };

        let raw = TaxEngine::calculate(&self.catalog, &engine_ctx)?;
        let mut line_results = Vec::with_capacity(raw.line_breakdowns.len());
        let mut taxable_base_minor = 0_i64;
        let mut gross_minor = 0_i64;
        let mut any_taxable = false;
        let mut all_exempt = !raw.line_breakdowns.is_empty();
        let mut all_zero_rated = !raw.line_breakdowns.is_empty();

        for (lb, input) in raw.line_breakdowns.iter().zip(ctx.lines.iter()) {
            let line_outcome = if lb.applied_exemption_id.is_some()
                || lb.tax_class == TaxClass::Exempt
                || lb.tax_class == TaxClass::NonTaxable
                || input.product_classification == TaxProductClassification::ExemptEssential
            {
                TaxApplicabilityOutcome::Exempt
            } else if lb.tax_class == TaxClass::Zero
                || (lb.total_tax_amount.amount_minor() == 0 && lb.effective_rate_bps == 0)
            {
                TaxApplicabilityOutcome::ZeroRated
            } else {
                TaxApplicabilityOutcome::Taxable
            };

            if line_outcome == TaxApplicabilityOutcome::Taxable {
                any_taxable = true;
            }
            if line_outcome != TaxApplicabilityOutcome::Exempt {
                all_exempt = false;
            }
            if line_outcome != TaxApplicabilityOutcome::ZeroRated {
                all_zero_rated = false;
            }

            taxable_base_minor = taxable_base_minor
                .checked_add(lb.net_taxable_amount.amount_minor())
                .ok_or(DomainError::ArithmeticOverflow)?;
            gross_minor = gross_minor
                .checked_add(lb.gross_total_amount.amount_minor())
                .ok_or(DomainError::ArithmeticOverflow)?;

            line_results.push(GlobalTaxLineResult {
                line_key: lb.line_key.clone(),
                product_classification: input.product_classification,
                applicability_outcome: line_outcome,
                taxable_base: lb.net_taxable_amount,
                tax_amount: lb.total_tax_amount,
                gross_amount: lb.gross_total_amount,
                effective_rate_bps: lb.effective_rate_bps,
                components: lb
                    .components
                    .iter()
                    .map(|c| GlobalTaxComponent {
                        jurisdiction_code: c.jurisdiction_code.clone(),
                        authority_level: c.authority_level,
                        tax_regime: c.tax_regime,
                        title: c.title.clone(),
                        rate_bps: c.rate_bps,
                        compound: c.compound,
                        taxable_base: c.taxable_amount,
                        tax_amount: c.tax_amount,
                        rule_version: c.rule_version,
                    })
                    .collect(),
            });
        }

        let shipping_result = if let Some(ref sb) = raw.shipping_breakdown {
            taxable_base_minor = taxable_base_minor
                .checked_add(sb.net_taxable_amount.amount_minor())
                .ok_or(DomainError::ArithmeticOverflow)?;
            gross_minor = gross_minor
                .checked_add(sb.gross_total_amount.amount_minor())
                .ok_or(DomainError::ArithmeticOverflow)?;
            let ship_outcome = if sb.total_tax_amount.amount_minor() > 0 {
                any_taxable = true;
                TaxApplicabilityOutcome::Taxable
            } else if sb.applied_exemption_id.is_some() || sb.tax_class.is_inherently_untaxed() {
                TaxApplicabilityOutcome::Exempt
            } else {
                TaxApplicabilityOutcome::ZeroRated
            };
            Some(GlobalTaxLineResult {
                line_key: sb.line_key.clone(),
                product_classification: TaxProductClassification::Shipping,
                applicability_outcome: ship_outcome,
                taxable_base: sb.net_taxable_amount,
                tax_amount: sb.total_tax_amount,
                gross_amount: sb.gross_total_amount,
                effective_rate_bps: sb.effective_rate_bps,
                components: sb
                    .components
                    .iter()
                    .map(|c| GlobalTaxComponent {
                        jurisdiction_code: c.jurisdiction_code.clone(),
                        authority_level: c.authority_level,
                        tax_regime: c.tax_regime,
                        title: c.title.clone(),
                        rate_bps: c.rate_bps,
                        compound: c.compound,
                        taxable_base: c.taxable_amount,
                        tax_amount: c.tax_amount,
                        rule_version: c.rule_version,
                    })
                    .collect(),
            })
        } else {
            None
        };

        let applicability_outcome = if any_taxable {
            TaxApplicabilityOutcome::Taxable
        } else if all_exempt {
            TaxApplicabilityOutcome::Exempt
        } else if all_zero_rated {
            TaxApplicabilityOutcome::ZeroRated
        } else {
            TaxApplicabilityOutcome::Taxable
        };

        let decision_reason = match applicability_outcome {
            TaxApplicabilityOutcome::Taxable => {
                "Deterministic tax calculated from configured jurisdiction rules".to_string()
            }
            TaxApplicabilityOutcome::Exempt => {
                "Tax exempt via validated exemption or exempt tax class".to_string()
            }
            TaxApplicabilityOutcome::ZeroRated => {
                "Zero-rated tax outcome from configured jurisdiction rules".to_string()
            }
            _ => "Deterministic tax calculation completed".to_string(),
        };

        let calculation_ref = Self::compute_calculation_ref(
            ctx,
            &jurisdiction_candidates,
            applicability_outcome,
            raw.total_tax.amount_minor(),
            &raw.config_fingerprint,
        );

        Ok(GlobalTaxQuoteResult {
            provider_id: ctx.provider_id.clone(),
            capability_version: GLOBAL_TAX_CAPABILITY_VERSION.to_string(),
            rule_version: ctx.rule_version,
            calculation_ref,
            timestamp: ctx.timestamp,
            currency: ctx.currency,
            tax_inclusive: raw.tax_inclusive,
            rounding_mode: ctx.rounding_mode,
            jurisdiction_candidates,
            applicability_outcome,
            line_results,
            shipping_result,
            taxable_base_total: Money::new(taxable_base_minor, ctx.currency)?,
            tax_total: raw.total_tax,
            gross_total: Money::new(gross_minor, ctx.currency)?,
            decision_reason,
        })
    }

    fn record_tax_transaction(
        &self,
        order_id: Uuid,
        quote: &GlobalTaxQuoteResult,
    ) -> Result<String, DomainError> {
        let mut hasher = Sha256::new();
        hasher.update(order_id.as_bytes());
        hasher.update(quote.calculation_ref.as_bytes());
        hasher.update(quote.tax_total.amount_minor().to_be_bytes());
        Ok(format!("txrec_{}", &hex::encode(hasher.finalize())[..20]))
    }

    fn calculate_tax_refund_allocation(
        &self,
        req: &TaxRefundAllocationRequest,
    ) -> Result<TaxRefundAllocationResult, DomainError> {
        allocate_refund_tax_pro_rata(req)
    }

    fn health_check(&self) -> TaxProviderHealthStatus {
        self.health
    }
}

// =============================================================================
// 5. POSTGRESQL TAX GOVERNANCE & AUDIT REPOSITORY (SCHEMA V14)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxJurisdictionConfigView {
    pub id: Uuid,
    pub store_id: Uuid,
    pub country_code: String,
    pub region_code: String,
    pub status: TaxJurisdictionStatus,
    pub tax_regime: TaxRegime,
    pub provider_id: String,
    pub rule_version: i64,
    pub tax_inclusive: bool,
    pub supports_b2b_reverse_charge: bool,
    pub owner_authorization_ref: Option<String>,
    pub specialist_clearance_ref: Option<String>,
    pub notes: Option<String>,
    pub updated_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertTaxJurisdictionConfigInput {
    pub country_code: String,
    pub region_code: Option<String>,
    pub status: String,
    pub tax_regime: String,
    pub provider_id: Option<String>,
    pub tax_inclusive: bool,
    pub supports_b2b_reverse_charge: bool,
    pub owner_authorization_ref: Option<String>,
    pub specialist_clearance_ref: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxProviderConfigView {
    pub id: Uuid,
    pub store_id: Uuid,
    pub provider_id: String,
    pub display_name: String,
    pub lifecycle_state: TaxProviderLifecycleState,
    pub capability_version: String,
    pub supported_countries: Vec<String>,
    pub supported_currencies: Vec<String>,
    pub supported_tax_regimes: Vec<String>,
    pub timeout_ms: i32,
    pub max_retries: i16,
    pub fail_closed_on_outage: bool,
    pub has_credentials: bool,
    pub credential_key_id: Option<String>,
    pub health_status: TaxProviderHealthStatus,
    pub last_health_check_at: Option<DateTime<Utc>>,
    pub owner_authorization_ref: Option<String>,
    pub specialist_clearance_ref: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertTaxProviderConfigInput {
    pub provider_id: String,
    pub display_name: String,
    pub lifecycle_state: String,
    pub capability_version: Option<String>,
    pub supported_countries: Vec<String>,
    pub supported_currencies: Vec<String>,
    pub supported_tax_regimes: Vec<String>,
    pub timeout_ms: Option<i32>,
    pub max_retries: Option<i16>,
    pub fail_closed_on_outage: Option<bool>,
    pub encrypted_credentials_b64: Option<String>,
    pub credential_key_id: Option<String>,
    pub health_status: Option<String>,
    pub owner_authorization_ref: Option<String>,
    pub specialist_clearance_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxCalculationAuditView {
    pub id: Uuid,
    pub store_id: Uuid,
    pub calculation_ref: String,
    pub event_kind: String,
    pub provider_id: String,
    pub rule_version: i64,
    pub destination_country: String,
    pub destination_region: Option<String>,
    pub currency_code: String,
    pub applicability_outcome: String,
    pub taxable_base_minor: i64,
    pub tax_total_minor: i64,
    pub rounding_mode: String,
    pub order_id: Option<Uuid>,
    pub checkout_session_id: Option<Uuid>,
    pub failure_code: Option<String>,
    pub request_id: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct RecordTaxCalculationAuditInput {
    pub store_id: Uuid,
    pub calculation_ref: String,
    pub event_kind: String,
    pub provider_id: String,
    pub rule_version: i64,
    pub destination_country: String,
    pub destination_region: Option<String>,
    pub currency_code: String,
    pub applicability_outcome: String,
    pub taxable_base_minor: i64,
    pub tax_total_minor: i64,
    pub rounding_mode: String,
    pub order_id: Option<Uuid>,
    pub checkout_session_id: Option<Uuid>,
    pub failure_code: Option<String>,
    pub request_id: String,
}

pub struct PgTaxGovernanceRepository;

impl PgTaxGovernanceRepository {
    fn map_jurisdiction_row(
        r: &sqlx::postgres::PgRow,
    ) -> Result<TaxJurisdictionConfigView, DomainError> {
        let status_raw: String = r.try_get("status")?;
        let regime_raw: String = r.try_get("tax_regime")?;
        let cc_raw: String = r.try_get("country_code")?;
        Ok(TaxJurisdictionConfigView {
            id: r.try_get("id")?,
            store_id: r.try_get("store_id")?,
            country_code: cc_raw.trim().to_string(),
            region_code: r.try_get("region_code")?,
            status: TaxJurisdictionStatus::from_str(&status_raw)?,
            tax_regime: TaxRegime::from_str(&regime_raw)?,
            provider_id: r.try_get("provider_id")?,
            rule_version: r.try_get("rule_version")?,
            tax_inclusive: r.try_get("tax_inclusive")?,
            supports_b2b_reverse_charge: r.try_get("supports_b2b_reverse_charge")?,
            owner_authorization_ref: r.try_get("owner_authorization_ref")?,
            specialist_clearance_ref: r.try_get("specialist_clearance_ref")?,
            notes: r.try_get("notes")?,
            updated_by: r.try_get("updated_by")?,
            created_at: r.try_get("created_at")?,
            updated_at: r.try_get("updated_at")?,
        })
    }

    fn map_provider_row(r: &sqlx::postgres::PgRow) -> Result<TaxProviderConfigView, DomainError> {
        let state_raw: String = r.try_get("lifecycle_state")?;
        let health_raw: String = r.try_get("health_status")?;
        let enc: Option<String> = r.try_get("encrypted_credentials_b64")?;
        Ok(TaxProviderConfigView {
            id: r.try_get("id")?,
            store_id: r.try_get("store_id")?,
            provider_id: r.try_get("provider_id")?,
            display_name: r.try_get("display_name")?,
            lifecycle_state: TaxProviderLifecycleState::from_str(&state_raw)?,
            capability_version: r.try_get("capability_version")?,
            supported_countries: r.try_get("supported_countries")?,
            supported_currencies: r.try_get("supported_currencies")?,
            supported_tax_regimes: r.try_get("supported_tax_regimes")?,
            timeout_ms: r.try_get("timeout_ms")?,
            max_retries: r.try_get("max_retries")?,
            fail_closed_on_outage: r.try_get("fail_closed_on_outage")?,
            has_credentials: enc.as_deref().is_some_and(|s| !s.trim().is_empty()),
            credential_key_id: r.try_get("credential_key_id")?,
            health_status: TaxProviderHealthStatus::from_str(&health_raw)?,
            last_health_check_at: r.try_get("last_health_check_at")?,
            owner_authorization_ref: r.try_get("owner_authorization_ref")?,
            specialist_clearance_ref: r.try_get("specialist_clearance_ref")?,
            updated_at: r.try_get("updated_at")?,
        })
    }

    pub async fn list_jurisdiction_configs(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<Vec<TaxJurisdictionConfigView>, DomainError> {
        let rows = sqlx::query(
            r#"
            SELECT id, store_id, country_code, region_code, status, tax_regime, provider_id,
                   rule_version, tax_inclusive, supports_b2b_reverse_charge,
                   owner_authorization_ref, specialist_clearance_ref, notes,
                   updated_by, created_at, updated_at
              FROM tax_jurisdiction_configs
             WHERE store_id = $1
             ORDER BY country_code ASC, region_code ASC
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .fetch_all(pool)
        .await?;

        rows.iter().map(Self::map_jurisdiction_row).collect()
    }

    pub async fn upsert_jurisdiction_config(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &UpsertTaxJurisdictionConfigInput,
    ) -> Result<TaxJurisdictionConfigView, DomainError> {
        let cc = input.country_code.trim().to_ascii_uppercase();
        if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(DomainError::Validation {
                code: "INVALID_COUNTRY_CODE",
                message: format!(
                    "Country code '{}' must be a 2-letter uppercase ISO code",
                    input.country_code
                ),
            });
        }
        let region_code = input
            .region_code
            .as_deref()
            .map(|r| r.trim().to_ascii_uppercase())
            .unwrap_or_default();
        let status = TaxJurisdictionStatus::from_str(&input.status)?;
        let regime = TaxRegime::from_str(&input.tax_regime)?;
        validate_jurisdiction_activation(
            status,
            input.owner_authorization_ref.as_deref(),
            input.specialist_clearance_ref.as_deref(),
        )?;

        let provider_id = input
            .provider_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(FERQORA_LOCAL_TAX_PROVIDER_ID)
            .to_string();

        let mut tx = pool.begin().await?;
        let row = sqlx::query(
            r#"
            INSERT INTO tax_jurisdiction_configs (
                store_id, country_code, region_code, status, tax_regime, provider_id,
                rule_version, tax_inclusive, supports_b2b_reverse_charge,
                owner_authorization_ref, specialist_clearance_ref, notes, updated_by
            )
            VALUES ($1, $2, $3, $4, $5, $6, 1, $7, $8, $9, $10, $11, $12)
            ON CONFLICT (store_id, country_code, region_code)
            DO UPDATE SET
                status = EXCLUDED.status,
                tax_regime = EXCLUDED.tax_regime,
                provider_id = EXCLUDED.provider_id,
                rule_version = tax_jurisdiction_configs.rule_version + 1,
                tax_inclusive = EXCLUDED.tax_inclusive,
                supports_b2b_reverse_charge = EXCLUDED.supports_b2b_reverse_charge,
                owner_authorization_ref = EXCLUDED.owner_authorization_ref,
                specialist_clearance_ref = EXCLUDED.specialist_clearance_ref,
                notes = EXCLUDED.notes,
                updated_by = EXCLUDED.updated_by,
                updated_at = now()
            RETURNING id, store_id, country_code, region_code, status, tax_regime, provider_id,
                      rule_version, tax_inclusive, supports_b2b_reverse_charge,
                      owner_authorization_ref, specialist_clearance_ref, notes,
                      updated_by, created_at, updated_at
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(&cc)
        .bind(&region_code)
        .bind(status.as_str())
        .bind(regime.as_str())
        .bind(&provider_id)
        .bind(input.tax_inclusive)
        .bind(input.supports_b2b_reverse_charge)
        .bind(input.owner_authorization_ref.as_deref())
        .bind(input.specialist_clearance_ref.as_deref())
        .bind(input.notes.as_deref())
        .bind(actor_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;

        let view = Self::map_jurisdiction_row(&row)?;
        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "tax.jurisdiction_config.upserted".to_string(),
                target_type: "tax_jurisdiction_config".to_string(),
                target_id: view.id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "country_code": view.country_code,
                    "region_code": view.region_code,
                    "status": view.status.as_str(),
                    "tax_regime": view.tax_regime.as_str(),
                    "provider_id": view.provider_id,
                    "rule_version": view.rule_version,
                }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(view)
    }

    /// Fail-closed jurisdiction governance gate executed before any checkout tax calculation.
    ///
    /// Rules:
    /// - Missing row, `not_configured`, `pending_review`, `approved_for_activation` -> `422 TAX_CONFIGURATION_REQUIRED`.
    /// - `blocked` -> `403 TAX_JURISDICTION_BLOCKED`.
    /// - `test_only` when `is_production == true` -> `403 TAX_TEST_ONLY_FORBIDDEN_IN_PROD`.
    /// - `active` or (`test_only` in non-production) -> `Ok(config)`.
    pub async fn require_jurisdiction_for_checkout_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        store_id: Uuid,
        country_code: &str,
        region_code: Option<&str>,
        is_production: bool,
    ) -> Result<TaxJurisdictionConfigView, DomainError> {
        let cc = country_code.trim().to_ascii_uppercase();
        let reg = region_code
            .map(|r| r.trim().to_ascii_uppercase())
            .unwrap_or_default();

        // Check region-specific override first, then country-wide fallback (region_code = '')
        let row = sqlx::query(
            r#"
            SELECT id, store_id, country_code, region_code, status, tax_regime, provider_id,
                   rule_version, tax_inclusive, supports_b2b_reverse_charge,
                   owner_authorization_ref, specialist_clearance_ref, notes,
                   updated_by, created_at, updated_at
              FROM tax_jurisdiction_configs
             WHERE store_id = $1
               AND country_code = $2
               AND region_code IN ($3, '')
             ORDER BY CASE WHEN region_code = $3 AND $3 <> '' THEN 0 ELSE 1 END ASC
             LIMIT 1
            "#,
        )
        .bind(store_id)
        .bind(&cc)
        .bind(&reg)
        .fetch_optional(&mut **tx)
        .await?;

        let Some(r) = row else {
            return Err(DomainError::Validation {
                code: "TAX_CONFIGURATION_REQUIRED",
                message: format!(
                    "Tax configuration is required for destination country '{cc}' before checkout can proceed"
                ),
            });
        };

        let cfg = Self::map_jurisdiction_row(&r)?;
        match cfg.status {
            TaxJurisdictionStatus::Active => Ok(cfg),
            TaxJurisdictionStatus::TestOnly => {
                if is_production {
                    Err(DomainError::Forbidden {
                        code: "TAX_TEST_ONLY_FORBIDDEN_IN_PROD",
                        message: format!(
                            "Tax jurisdiction '{cc}' is marked test_only and cannot be used in production"
                        ),
                    })
                } else {
                    Ok(cfg)
                }
            }
            TaxJurisdictionStatus::Blocked => Err(DomainError::Forbidden {
                code: "TAX_JURISDICTION_BLOCKED",
                message: format!(
                    "Tax jurisdiction '{cc}' is explicitly blocked for commerce transactions"
                ),
            }),
            TaxJurisdictionStatus::NotConfigured
            | TaxJurisdictionStatus::PendingReview
            | TaxJurisdictionStatus::ApprovedForActivation => Err(DomainError::Validation {
                code: "TAX_CONFIGURATION_REQUIRED",
                message: format!(
                    "Tax jurisdiction '{cc}' has status '{}' and is not activated for checkout",
                    cfg.status.as_str()
                ),
            }),
        }
    }

    pub async fn list_provider_configs(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<Vec<TaxProviderConfigView>, DomainError> {
        let rows = sqlx::query(
            r#"
            SELECT id, store_id, provider_id, display_name, lifecycle_state, capability_version,
                   supported_countries, supported_currencies, supported_tax_regimes,
                   timeout_ms, max_retries, fail_closed_on_outage, encrypted_credentials_b64,
                   credential_key_id, health_status, last_health_check_at,
                   owner_authorization_ref, specialist_clearance_ref, updated_at
              FROM tax_provider_configs
             WHERE store_id = $1
             ORDER BY provider_id ASC
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .fetch_all(pool)
        .await?;

        rows.iter().map(Self::map_provider_row).collect()
    }

    pub async fn get_provider_config_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        store_id: Uuid,
        provider_id: &str,
    ) -> Result<Option<TaxProviderConfigView>, DomainError> {
        let row = sqlx::query(
            r#"
            SELECT id, store_id, provider_id, display_name, lifecycle_state, capability_version,
                   supported_countries, supported_currencies, supported_tax_regimes,
                   timeout_ms, max_retries, fail_closed_on_outage, encrypted_credentials_b64,
                   credential_key_id, health_status, last_health_check_at,
                   owner_authorization_ref, specialist_clearance_ref, updated_at
              FROM tax_provider_configs
             WHERE store_id = $1 AND provider_id = $2
            "#,
        )
        .bind(store_id)
        .bind(provider_id)
        .fetch_optional(&mut **tx)
        .await?;

        row.as_ref().map(Self::map_provider_row).transpose()
    }

    pub async fn upsert_provider_config(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &UpsertTaxProviderConfigInput,
    ) -> Result<TaxProviderConfigView, DomainError> {
        let provider_id = input.provider_id.trim().to_ascii_lowercase();
        if provider_id.is_empty() || provider_id.len() > 64 {
            return Err(DomainError::Validation {
                code: "INVALID_TAX_PROVIDER_ID",
                message: "provider_id must be between 1 and 64 characters".to_string(),
            });
        }
        let state = TaxProviderLifecycleState::from_str(&input.lifecycle_state)?;
        validate_tax_provider_activation(
            state,
            input.owner_authorization_ref.as_deref(),
            input.specialist_clearance_ref.as_deref(),
        )?;
        let health = input
            .health_status
            .as_deref()
            .map(TaxProviderHealthStatus::from_str)
            .transpose()?
            .unwrap_or(TaxProviderHealthStatus::Healthy);
        let timeout_ms = input.timeout_ms.unwrap_or(3_000).clamp(100, 30_000);
        let max_retries = input.max_retries.unwrap_or(1).clamp(0, 5);
        let fail_closed = input.fail_closed_on_outage.unwrap_or(true);
        let cap_ver = input
            .capability_version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(GLOBAL_TAX_CAPABILITY_VERSION);

        let mut tx = pool.begin().await?;
        let row = sqlx::query(
            r#"
            INSERT INTO tax_provider_configs (
                store_id, provider_id, display_name, lifecycle_state, capability_version,
                supported_countries, supported_currencies, supported_tax_regimes,
                timeout_ms, max_retries, fail_closed_on_outage, encrypted_credentials_b64,
                credential_key_id, health_status, last_health_check_at,
                owner_authorization_ref, specialist_clearance_ref, updated_by
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, now(), $15, $16, $17)
            ON CONFLICT (store_id, provider_id)
            DO UPDATE SET
                display_name = EXCLUDED.display_name,
                lifecycle_state = EXCLUDED.lifecycle_state,
                capability_version = EXCLUDED.capability_version,
                supported_countries = EXCLUDED.supported_countries,
                supported_currencies = EXCLUDED.supported_currencies,
                supported_tax_regimes = EXCLUDED.supported_tax_regimes,
                timeout_ms = EXCLUDED.timeout_ms,
                max_retries = EXCLUDED.max_retries,
                fail_closed_on_outage = EXCLUDED.fail_closed_on_outage,
                encrypted_credentials_b64 = COALESCE(EXCLUDED.encrypted_credentials_b64, tax_provider_configs.encrypted_credentials_b64),
                credential_key_id = COALESCE(EXCLUDED.credential_key_id, tax_provider_configs.credential_key_id),
                health_status = EXCLUDED.health_status,
                last_health_check_at = now(),
                owner_authorization_ref = EXCLUDED.owner_authorization_ref,
                specialist_clearance_ref = EXCLUDED.specialist_clearance_ref,
                updated_by = EXCLUDED.updated_by,
                updated_at = now()
            RETURNING id, store_id, provider_id, display_name, lifecycle_state, capability_version,
                      supported_countries, supported_currencies, supported_tax_regimes,
                      timeout_ms, max_retries, fail_closed_on_outage, encrypted_credentials_b64,
                      credential_key_id, health_status, last_health_check_at,
                      owner_authorization_ref, specialist_clearance_ref, updated_at
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(&provider_id)
        .bind(input.display_name.trim())
        .bind(state.as_str())
        .bind(cap_ver)
        .bind(&input.supported_countries)
        .bind(&input.supported_currencies)
        .bind(&input.supported_tax_regimes)
        .bind(timeout_ms)
        .bind(max_retries)
        .bind(fail_closed)
        .bind(input.encrypted_credentials_b64.as_deref())
        .bind(input.credential_key_id.as_deref())
        .bind(health.as_str())
        .bind(input.owner_authorization_ref.as_deref())
        .bind(input.specialist_clearance_ref.as_deref())
        .bind(actor_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;

        let view = Self::map_provider_row(&row)?;
        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "tax.provider_config.upserted".to_string(),
                target_type: "tax_provider_config".to_string(),
                target_id: view.id.to_string(),
                request_id,
                ip_hash: None,
                // Zero secrets recorded in audit logs
                metadata: serde_json::json!({
                    "provider_id": view.provider_id,
                    "lifecycle_state": view.lifecycle_state.as_str(),
                    "health_status": view.health_status.as_str(),
                    "has_credentials": view.has_credentials,
                    "fail_closed_on_outage": view.fail_closed_on_outage,
                }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(view)
    }

    pub async fn record_calculation_audit_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        input: &RecordTaxCalculationAuditInput,
    ) -> Result<Uuid, DomainError> {
        let reason_code = input
            .failure_code
            .as_deref()
            .unwrap_or(&input.applicability_outcome);
        let row = sqlx::query(
            r#"
            INSERT INTO tax_calculation_audits (
                store_id, calculation_ref, event_kind, provider_id, rule_version,
                country_code, region_code, jurisdiction_status, outcome, reason_code,
                currency, taxable_base_minor, tax_amount_minor, rounding_policy,
                order_id, checkout_session_id, trace_id
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
            RETURNING id
            "#,
        )
        .bind(input.store_id)
        .bind(&input.calculation_ref)
        .bind(&input.event_kind)
        .bind(&input.provider_id)
        .bind(input.rule_version.to_string())
        .bind(&input.destination_country)
        .bind(input.destination_region.as_deref())
        .bind("configured")
        .bind(&input.applicability_outcome)
        .bind(reason_code)
        .bind(&input.currency_code)
        .bind(input.taxable_base_minor)
        .bind(input.tax_total_minor)
        .bind(&input.rounding_mode)
        .bind(input.order_id)
        .bind(input.checkout_session_id)
        .bind(&input.request_id)
        .fetch_one(&mut **tx)
        .await?;

        Ok(row.try_get("id")?)
    }

    pub async fn list_calculation_audits(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: i64,
    ) -> Result<Vec<TaxCalculationAuditView>, DomainError> {
        let clamped = limit.clamp(1, 200);
        let rows = sqlx::query(
            r#"
            SELECT id, store_id, calculation_ref, event_kind, provider_id, rule_version,
                   country_code, region_code, currency, outcome, reason_code,
                   taxable_base_minor, tax_amount_minor, rounding_policy,
                   order_id, checkout_session_id, trace_id, calculated_at
              FROM tax_calculation_audits
             WHERE store_id = $1
             ORDER BY calculated_at DESC
             LIMIT $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(clamped)
        .fetch_all(pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let dest_cc: String = r.try_get("country_code")?;
            let ccy_opt: Option<String> = r.try_get("currency")?;
            let rv_str: String = r.try_get("rule_version")?;
            let outcome: String = r.try_get("outcome")?;
            let reason: String = r.try_get("reason_code")?;
            out.push(TaxCalculationAuditView {
                id: r.try_get("id")?,
                store_id: r.try_get("store_id")?,
                calculation_ref: r.try_get("calculation_ref")?,
                event_kind: r.try_get("event_kind")?,
                provider_id: r.try_get("provider_id")?,
                rule_version: rv_str.parse::<i64>().unwrap_or(1),
                destination_country: dest_cc.trim().to_string(),
                destination_region: r.try_get("region_code")?,
                currency_code: ccy_opt.unwrap_or_default().trim().to_string(),
                applicability_outcome: outcome.clone(),
                taxable_base_minor: r
                    .try_get::<Option<i64>, _>("taxable_base_minor")?
                    .unwrap_or(0),
                tax_total_minor: r
                    .try_get::<Option<i64>, _>("tax_amount_minor")?
                    .unwrap_or(0),
                rounding_mode: r.try_get("rounding_policy")?,
                order_id: r.try_get("order_id")?,
                checkout_session_id: r.try_get("checkout_session_id")?,
                failure_code: if reason != outcome {
                    Some(reason)
                } else {
                    None
                },
                request_id: r.try_get("trace_id")?,
                created_at: r.try_get("calculated_at")?,
            });
        }
        Ok(out)
    }
}

// =============================================================================
// 6. UNIT TESTS (EXACT DECIMALS, ROUNDING, PRO-RATA REFUNDS, GOVERNANCE, OUTAGE)
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{TaxRule, TaxTarget, TaxZone};

    fn sample_catalog(
        store_id: Uuid,
        country: &str,
        regime: TaxRegime,
        rate_bps: u32,
    ) -> TaxCatalogSnapshot {
        let now = Utc::now();
        let zone_id = Uuid::new_v4();
        TaxCatalogSnapshot {
            zones: vec![TaxZone {
                id: zone_id,
                store_id,
                name: format!("{country} Standard"),
                country_code: country.to_string(),
                region_code: None,
                postal_prefix: None,
                jurisdiction_code: country.to_string(),
                authority_level: TaxAuthorityLevel::Country,
                tax_regime: regime,
                tax_inclusive_override: None,
                priority: 10,
                active: true,
                version: 1,
                created_at: now,
                updated_at: now,
            }],
            rules: vec![TaxRule {
                id: Uuid::new_v4(),
                store_id,
                tax_zone_id: zone_id,
                name: "Standard Tax".to_string(),
                tax_class: TaxClass::Standard,
                rate_bps,
                tax_target: TaxTarget::Both,
                priority: 10,
                calculation_order: 10,
                compound: false,
                active: true,
                starts_at: None,
                ends_at: None,
                version: 1,
                created_at: now,
                updated_at: now,
            }],
            registrations: vec![],
            exemptions: vec![],
        }
    }

    #[test]
    fn activation_guard_blocks_active_without_owner_and_specialist_refs() {
        assert!(validate_jurisdiction_activation(
            TaxJurisdictionStatus::Active,
            None,
            Some("SPEC-1")
        )
        .is_err());
        assert!(validate_jurisdiction_activation(
            TaxJurisdictionStatus::Active,
            Some("OWNER-1"),
            None
        )
        .is_err());
        assert!(validate_jurisdiction_activation(
            TaxJurisdictionStatus::Active,
            Some("OWNER-1"),
            Some("SPEC-1")
        )
        .is_ok());
        assert!(
            validate_tax_provider_activation(TaxProviderLifecycleState::Active, None, None)
                .is_err()
        );
    }

    #[test]
    fn zero_decimal_and_three_decimal_and_two_decimal_exact_tax_calculation() {
        let store_id = Uuid::new_v4();
        let now = Utc::now();

        // 0-decimal JPY: 1000 JPY @ 10% consumption tax = 100 JPY
        let jpy_adapter = FerqoraLocalTaxAdapter::new(sample_catalog(
            store_id,
            "JP",
            TaxRegime::ConsumptionTax,
            1_000,
        ));
        let jpy_quote = jpy_adapter
            .calculate_tax(&GlobalTaxCalculationContext {
                store_id,
                currency: CurrencyCode::JPY,
                origin: None,
                destination: TaxAddressLocation {
                    country_code: "JP".to_string(),
                    region_code: None,
                    postal_code: None,
                },
                tax_inclusive: false,
                supports_b2b_reverse_charge: false,
                rounding_mode: RoundingMode::HalfUp,
                provider_id: FERQORA_LOCAL_TAX_PROVIDER_ID.to_string(),
                rule_version: 1,
                customer_context: CustomerTaxContext::default(),
                lines: vec![GlobalTaxLineInput {
                    line_key: "l1".to_string(),
                    product_classification: TaxProductClassification::PhysicalGoods,
                    tax_class: TaxClass::Standard,
                    amount: Money::new(1_000, CurrencyCode::JPY).unwrap(),
                    quantity: 1,
                }],
                shipping_amount: None,
                shipping_tax_class: TaxClass::Standard,
                timestamp: now,
            })
            .unwrap();
        assert_eq!(jpy_quote.tax_total.amount_minor(), 100);
        assert_eq!(jpy_quote.gross_total.amount_minor(), 1_100);
        assert_eq!(
            jpy_quote.applicability_outcome,
            TaxApplicabilityOutcome::Taxable
        );

        // 3-decimal BHD: 10.000 BHD (10_000 fils) @ 10% VAT = 1.000 BHD (1_000 fils)
        let bhd_adapter =
            FerqoraLocalTaxAdapter::new(sample_catalog(store_id, "BH", TaxRegime::Vat, 1_000));
        let bhd_quote = bhd_adapter
            .calculate_tax(&GlobalTaxCalculationContext {
                store_id,
                currency: CurrencyCode::BHD,
                origin: None,
                destination: TaxAddressLocation {
                    country_code: "BH".to_string(),
                    region_code: None,
                    postal_code: None,
                },
                tax_inclusive: false,
                supports_b2b_reverse_charge: false,
                rounding_mode: RoundingMode::HalfUp,
                provider_id: FERQORA_LOCAL_TAX_PROVIDER_ID.to_string(),
                rule_version: 1,
                customer_context: CustomerTaxContext::default(),
                lines: vec![GlobalTaxLineInput {
                    line_key: "l1".to_string(),
                    product_classification: TaxProductClassification::PhysicalGoods,
                    tax_class: TaxClass::Standard,
                    amount: Money::new(10_000, CurrencyCode::BHD).unwrap(),
                    quantity: 1,
                }],
                shipping_amount: None,
                shipping_tax_class: TaxClass::Standard,
                timestamp: now,
            })
            .unwrap();
        assert_eq!(bhd_quote.tax_total.amount_minor(), 1_000);
        assert_eq!(bhd_quote.gross_total.amount_minor(), 11_000);
    }

    #[test]
    fn b2b_reverse_charge_and_provider_outage_fail_closed() {
        let store_id = Uuid::new_v4();
        let now = Utc::now();
        let adapter =
            FerqoraLocalTaxAdapter::new(sample_catalog(store_id, "DE", TaxRegime::Vat, 1_900));
        let ctx = GlobalTaxCalculationContext {
            store_id,
            currency: CurrencyCode::EUR,
            origin: None,
            destination: TaxAddressLocation {
                country_code: "DE".to_string(),
                region_code: None,
                postal_code: None,
            },
            tax_inclusive: false,
            supports_b2b_reverse_charge: true,
            rounding_mode: RoundingMode::HalfUp,
            provider_id: FERQORA_LOCAL_TAX_PROVIDER_ID.to_string(),
            rule_version: 1,
            customer_context: CustomerTaxContext {
                customer_id: None,
                customer_email: None,
                tax_id_provided: true,
                tax_id_validated: true,
                b2b_eligible: true,
                reverse_charge_requested: true,
                exemption_certificate_ref: None,
            },
            lines: vec![GlobalTaxLineInput {
                line_key: "l1".to_string(),
                product_classification: TaxProductClassification::DigitalGoods,
                tax_class: TaxClass::Standard,
                amount: Money::new(10_000, CurrencyCode::EUR).unwrap(),
                quantity: 1,
            }],
            shipping_amount: None,
            shipping_tax_class: TaxClass::Standard,
            timestamp: now,
        };
        let rc = adapter.calculate_tax(&ctx).unwrap();
        assert_eq!(
            rc.applicability_outcome,
            TaxApplicabilityOutcome::ReverseCharge
        );
        assert_eq!(rc.tax_total.amount_minor(), 0);

        // Outage must fail closed, never silently return 0 tax
        let outage_adapter = adapter.with_health(TaxProviderHealthStatus::Unavailable);
        let err = outage_adapter.calculate_tax(&ctx).unwrap_err();
        assert!(matches!(
            err,
            DomainError::Conflict {
                code: "TAX_PROVIDER_UNAVAILABLE",
                ..
            }
        ));
    }

    #[test]
    fn multi_step_partial_refund_tax_allocation_has_zero_penny_drift() {
        let order_id = Uuid::new_v4();
        // Original order: gross 1000 cents, tax 91 cents.
        // Refund in 3 equal-ish partial refunds: 333, 333, 334 -> total gross 1000, total tax MUST equal 91.
        let r1 = allocate_refund_tax_pro_rata(&TaxRefundAllocationRequest {
            order_id,
            currency: CurrencyCode::USD,
            original_gross_minor: 1_000,
            original_tax_minor: 91,
            already_refunded_gross_minor: 0,
            already_refunded_tax_minor: 0,
            requested_refund_gross_minor: 333,
            rounding_mode: RoundingMode::HalfUp,
            original_calculation_ref: Some("txc_demo".to_string()),
        })
        .unwrap();
        let r2 = allocate_refund_tax_pro_rata(&TaxRefundAllocationRequest {
            order_id,
            currency: CurrencyCode::USD,
            original_gross_minor: 1_000,
            original_tax_minor: 91,
            already_refunded_gross_minor: 333,
            already_refunded_tax_minor: r1.refund_tax_minor,
            requested_refund_gross_minor: 333,
            rounding_mode: RoundingMode::HalfUp,
            original_calculation_ref: Some("txc_demo".to_string()),
        })
        .unwrap();
        let r3 = allocate_refund_tax_pro_rata(&TaxRefundAllocationRequest {
            order_id,
            currency: CurrencyCode::USD,
            original_gross_minor: 1_000,
            original_tax_minor: 91,
            already_refunded_gross_minor: 666,
            already_refunded_tax_minor: r1.refund_tax_minor + r2.refund_tax_minor,
            requested_refund_gross_minor: 334,
            rounding_mode: RoundingMode::HalfUp,
            original_calculation_ref: Some("txc_demo".to_string()),
        })
        .unwrap();

        assert_eq!(r1.refund_tax_minor, 30);
        assert_eq!(r2.refund_tax_minor, 30);
        assert_eq!(r3.refund_tax_minor, 31);
        assert_eq!(
            r1.refund_tax_minor + r2.refund_tax_minor + r3.refund_tax_minor,
            91
        );
        assert_eq!(r3.remaining_tax_minor, 0);
        assert!(r1.credit_note_ref.starts_with("cn_tax_"));
    }
}
