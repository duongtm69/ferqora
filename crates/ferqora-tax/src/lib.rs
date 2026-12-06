//! `ferqora-tax` — Layer 2 (`L2`) deterministic multi-jurisdiction & compound tax engine,
//! inclusive/exclusive VAT & Sales Tax extraction (`ADR-011`), customer tax exemptions,
//! provider-neutral external tax adapter contract, and PostgreSQL persistence.
//!
//! Ownership (`docs/02-architecture.md`):
//! - Tables: `tax_zones`, `tax_rules`, `tax_registrations`, `tax_exemptions`
//! - Allowed internal crate dependencies: `L0`, `ferqora-store`, `ferqora-catalog`, `ferqora-shipping`

use std::{collections::BTreeMap, str::FromStr};

use chrono::{DateTime, Utc};
use ferqora_foundation::{
    CurrencyCode, DomainError, Money, OutboxEventId, PaginationLimit, RequestId, UserId,
};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

pub mod einvoicing;
pub mod global_tax;
pub use einvoicing::*;

pub use global_tax::{
    allocate_refund_tax_pro_rata, validate_jurisdiction_activation,
    validate_tax_provider_activation, CustomerTaxContext, FerqoraLocalTaxAdapter,
    GlobalTaxCalculationContext, GlobalTaxComponent, GlobalTaxLineInput, GlobalTaxLineResult,
    GlobalTaxProviderAdapter, GlobalTaxQuoteResult, PgTaxGovernanceRepository,
    RecordTaxCalculationAuditInput, TaxAddressLocation, TaxApplicabilityOutcome,
    TaxCalculationAuditView, TaxJurisdictionConfigView, TaxJurisdictionStatus,
    TaxProductClassification, TaxProviderCapabilities, TaxProviderConfigView,
    TaxProviderHealthStatus, TaxProviderLifecycleState, TaxProviderTimeoutRetryPolicy,
    TaxRefundAllocationRequest, TaxRefundAllocationResult, UpsertTaxJurisdictionConfigInput,
    UpsertTaxProviderConfigInput, FERQORA_LOCAL_TAX_PROVIDER_ID, GLOBAL_TAX_CAPABILITY_VERSION,
};

// =============================================================================
// 1. TAX DOMAIN MODEL (P3-05-01 & P5-12C)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaxRegime {
    SalesTax,
    Vat,
    Gst,
    ConsumptionTax,
    DigitalServicesTax,
    ZeroTax,
}

impl TaxRegime {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SalesTax => "sales_tax",
            Self::Vat => "vat",
            Self::Gst => "gst",
            Self::ConsumptionTax => "consumption_tax",
            Self::DigitalServicesTax => "digital_services_tax",
            Self::ZeroTax => "zero_tax",
        }
    }
}

impl FromStr for TaxRegime {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sales_tax" => Ok(Self::SalesTax),
            "vat" => Ok(Self::Vat),
            "gst" => Ok(Self::Gst),
            "consumption_tax" => Ok(Self::ConsumptionTax),
            "digital_services_tax" => Ok(Self::DigitalServicesTax),
            "zero_tax" => Ok(Self::ZeroTax),
            other => Err(DomainError::Validation {
                code: "INVALID_TAX_REGIME",
                message: format!(
                    "Unknown tax_regime '{other}' (expected sales_tax, vat, gst, consumption_tax, digital_services_tax, or zero_tax)"
                ),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaxClass {
    Standard,
    Reduced,
    Zero,
    Exempt,
    NonTaxable,
}

impl TaxClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Reduced => "reduced",
            Self::Zero => "zero",
            Self::Exempt => "exempt",
            Self::NonTaxable => "non_taxable",
        }
    }

    #[must_use]
    pub const fn is_inherently_untaxed(self) -> bool {
        matches!(self, Self::Exempt | Self::NonTaxable)
    }
}

impl FromStr for TaxClass {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "standard" => Ok(Self::Standard),
            "reduced" => Ok(Self::Reduced),
            "zero" => Ok(Self::Zero),
            "exempt" => Ok(Self::Exempt),
            "non_taxable" => Ok(Self::NonTaxable),
            other => Err(DomainError::Validation {
                code: "INVALID_TAX_CLASS",
                message: format!(
                    "Unknown tax_class '{other}' (expected standard, reduced, zero, exempt, or non_taxable)"
                ),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaxAuthorityLevel {
    Country,
    StateRegion,
    CountyDistrict,
    CityLocal,
}

impl TaxAuthorityLevel {
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Country => 1,
            Self::StateRegion => 2,
            Self::CountyDistrict => 3,
            Self::CityLocal => 4,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Country => "country",
            Self::StateRegion => "state_region",
            Self::CountyDistrict => "county_district",
            Self::CityLocal => "city_local",
        }
    }
}

impl FromStr for TaxAuthorityLevel {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "country" => Ok(Self::Country),
            "state_region" => Ok(Self::StateRegion),
            "county_district" => Ok(Self::CountyDistrict),
            "city_local" => Ok(Self::CityLocal),
            other => Err(DomainError::Validation {
                code: "INVALID_TAX_AUTHORITY_LEVEL",
                message: format!(
                    "Unknown authority_level '{other}' (expected country, state_region, county_district, or city_local)"
                ),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaxTarget {
    Merchandise,
    Shipping,
    Both,
}

impl TaxTarget {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Merchandise => "merchandise",
            Self::Shipping => "shipping",
            Self::Both => "both",
        }
    }

    #[must_use]
    pub const fn applies_to_merchandise(self) -> bool {
        matches!(self, Self::Merchandise | Self::Both)
    }

    #[must_use]
    pub const fn applies_to_shipping(self) -> bool {
        matches!(self, Self::Shipping | Self::Both)
    }
}

impl FromStr for TaxTarget {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "merchandise" => Ok(Self::Merchandise),
            "shipping" => Ok(Self::Shipping),
            "both" => Ok(Self::Both),
            other => Err(DomainError::Validation {
                code: "INVALID_TAX_TARGET",
                message: format!(
                    "Unknown tax_target '{other}' (expected merchandise, shipping, or both)"
                ),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxJurisdiction {
    pub country_code: String,
    pub region_code: Option<String>,
    pub postal_prefix: Option<String>,
    pub jurisdiction_code: String,
    pub authority_level: TaxAuthorityLevel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxZone {
    pub id: Uuid,
    pub store_id: Uuid,
    pub name: String,
    pub country_code: String,
    pub region_code: Option<String>,
    pub postal_prefix: Option<String>,
    pub jurisdiction_code: String,
    pub authority_level: TaxAuthorityLevel,
    pub tax_regime: TaxRegime,
    pub tax_inclusive_override: Option<bool>,
    pub priority: i32,
    pub active: bool,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxRate {
    pub rate_bps: u32,
}

impl TaxRate {
    pub fn new(rate_bps: u32) -> Result<Self, DomainError> {
        if rate_bps > 10_000 {
            return Err(DomainError::Validation {
                code: "INVALID_TAX_RATE_BPS",
                message: format!("Tax rate_bps ({rate_bps}) must be between 0 and 10000"),
            });
        }
        Ok(Self { rate_bps })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxRule {
    pub id: Uuid,
    pub store_id: Uuid,
    pub tax_zone_id: Uuid,
    pub name: String,
    pub tax_class: TaxClass,
    pub rate_bps: u32,
    pub tax_target: TaxTarget,
    pub priority: i32,
    pub calculation_order: i32,
    pub compound: bool,
    pub starts_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
    pub active: bool,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxRegistration {
    pub id: Uuid,
    pub store_id: Uuid,
    pub country_code: String,
    pub region_code: Option<String>,
    pub tax_regime: TaxRegime,
    pub registration_reference: String,
    pub collect_tax: bool,
    pub effective_from: DateTime<Utc>,
    pub effective_to: Option<DateTime<Utc>>,
    pub active: bool,
    pub version: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExemptionCategory {
    Resale,
    Government,
    Diplomatic,
    NonProfit,
    B2bReverseCharge,
    Educational,
}

impl ExemptionCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Resale => "resale",
            Self::Government => "government",
            Self::Diplomatic => "diplomatic",
            Self::NonProfit => "non_profit",
            Self::B2bReverseCharge => "b2b_reverse_charge",
            Self::Educational => "educational",
        }
    }
}

impl FromStr for ExemptionCategory {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "resale" => Ok(Self::Resale),
            "government" => Ok(Self::Government),
            "diplomatic" => Ok(Self::Diplomatic),
            "non_profit" => Ok(Self::NonProfit),
            "b2b_reverse_charge" => Ok(Self::B2bReverseCharge),
            "educational" => Ok(Self::Educational),
            other => Err(DomainError::Validation {
                code: "INVALID_EXEMPTION_CATEGORY",
                message: format!("Unknown exemption_category '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExemptionValidationStatus {
    Pending,
    Approved,
    Rejected,
    Revoked,
    Expired,
}

impl ExemptionValidationStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
        }
    }
}

impl FromStr for ExemptionValidationStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "rejected" => Ok(Self::Rejected),
            "revoked" => Ok(Self::Revoked),
            "expired" => Ok(Self::Expired),
            other => Err(DomainError::Validation {
                code: "INVALID_EXEMPTION_STATUS",
                message: format!("Unknown exemption validation_status '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxExemption {
    pub id: Uuid,
    pub store_id: Uuid,
    pub customer_id: Option<Uuid>,
    pub customer_email: Option<String>,
    pub country_code: String,
    pub region_code: Option<String>,
    pub exemption_category: ExemptionCategory,
    pub certificate_reference: String,
    pub tax_identifier_sha256: Option<String>,
    pub validation_status: ExemptionValidationStatus,
    pub approved_by: Option<Uuid>,
    pub approved_at: Option<DateTime<Utc>>,
    pub starts_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxableLineInput {
    pub line_key: String,
    pub tax_class: TaxClass,
    pub post_discount_amount: Money,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxableShippingInput {
    pub shipping_method_id: Option<Uuid>,
    pub tax_class: TaxClass,
    pub net_shipping_amount: Money,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxCalculationContext {
    pub store_id: Uuid,
    pub currency: CurrencyCode,
    pub store_tax_inclusive: bool,
    pub destination_country: String,
    pub destination_region: Option<String>,
    pub destination_postal_code: Option<String>,
    pub customer_id: Option<Uuid>,
    pub customer_email: Option<String>,
    pub lines: Vec<TaxableLineInput>,
    pub shipping: Option<TaxableShippingInput>,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxComponentSnapshot {
    pub tax_zone_id: Uuid,
    pub tax_rule_id: Uuid,
    pub title: String,
    pub jurisdiction_code: String,
    pub tax_regime: TaxRegime,
    pub authority_level: TaxAuthorityLevel,
    pub tax_class: TaxClass,
    pub rate_bps: u32,
    pub compound: bool,
    pub tax_inclusive: bool,
    pub taxable_amount: Money,
    pub tax_amount: Money,
    pub rule_version: i64,
    pub exemption_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxLineBreakdown {
    pub line_key: String,
    pub tax_class: TaxClass,
    pub tax_inclusive: bool,
    pub input_amount: Money,
    pub net_taxable_amount: Money,
    pub total_tax_amount: Money,
    pub gross_total_amount: Money,
    pub effective_rate_bps: u32,
    pub primary_title: String,
    pub primary_jurisdiction_code: String,
    pub applied_exemption_id: Option<Uuid>,
    pub components: Vec<TaxComponentSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxCalculationResult {
    pub currency: CurrencyCode,
    pub tax_inclusive: bool,
    pub line_breakdowns: Vec<TaxLineBreakdown>,
    pub shipping_breakdown: Option<TaxLineBreakdown>,
    pub merchandise_tax_total: Money,
    pub shipping_tax_total: Money,
    pub total_tax: Money,
    pub applied_exemption_id: Option<Uuid>,
    pub config_fingerprint: String,
}

pub type TaxSnapshot = TaxCalculationResult;
pub type TaxCalculationError = DomainError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaxCatalogSnapshot {
    pub zones: Vec<TaxZone>,
    pub rules: Vec<TaxRule>,
    pub registrations: Vec<TaxRegistration>,
    pub exemptions: Vec<TaxExemption>,
}

// =============================================================================
// 2. PROVIDER-NEUTRAL EXTERNAL TAX ADAPTER CONTRACT (P3-05-11)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "provider_type", rename_all = "snake_case")]
pub enum TaxProvider {
    InternalDeterministicV1,
    ExternalAdapterV1 {
        provider_code: String,
        timeout_ms: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalTaxProviderResponse {
    pub provider_code: String,
    pub provider_calculation_ref: String,
    pub result: TaxCalculationResult,
}

/// Provider-neutral contract for external tax providers (e.g., Stripe Tax / Avalara).
/// Never falls back to unvalidated local rates or zero tax when an external provider fails.
pub trait TaxProviderAdapter: Send + Sync {
    fn provider_code(&self) -> &str;
    fn calculate_external(
        &self,
        ctx: &TaxCalculationContext,
    ) -> Result<ExternalTaxProviderResponse, DomainError>;
}

// Backwards-compatible single-line helper preserved for existing unit tests & callers
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaxLineQuote {
    pub title: String,
    pub jurisdiction_code: String,
    pub rate_bps: u32,
    pub taxable_amount: Money,
    pub tax_amount: Money,
    pub tax_inclusive: bool,
}

pub struct TaxCalculator;

impl TaxCalculator {
    pub fn calculate_line_tax(
        amount: Money,
        rate_bps: u32,
        tax_inclusive: bool,
        title: impl Into<String>,
        jurisdiction_code: impl Into<String>,
    ) -> Result<TaxLineQuote, DomainError> {
        if rate_bps > 10_000 {
            return Err(DomainError::Validation {
                code: "INVALID_TAX_RATE_BPS",
                message: format!("Tax rate_bps ({rate_bps}) cannot exceed 10000 (100%)"),
            });
        }

        let tax_amount = if !tax_inclusive {
            amount.apply_bps_half_up(rate_bps)?
        } else {
            let denom = 10_000_i128 + i128::from(rate_bps);
            let numer = i128::from(amount.amount_minor()) * i128::from(rate_bps) + (denom / 2);
            let extracted =
                i64::try_from(numer / denom).map_err(|_| DomainError::ArithmeticOverflow)?;
            Money::new(extracted, amount.currency())?
        };

        let taxable_amount = if tax_inclusive {
            amount.checked_sub(tax_amount)?
        } else {
            amount
        };

        Ok(TaxLineQuote {
            title: title.into(),
            jurisdiction_code: jurisdiction_code.into(),
            rate_bps,
            taxable_amount,
            tax_amount,
            tax_inclusive,
        })
    }
}

// =============================================================================
// 3. DETERMINISTIC MULTI-JURISDICTION & COMPOUND TAX ENGINE (P3-05-02 .. P3-05-06)
// =============================================================================

pub fn normalize_postal_prefix(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

pub struct TaxEngine;

impl TaxEngine {
    /// Evaluates authoritative multi-jurisdiction, compound/non-compound, inclusive/exclusive
    /// taxes across merchandise lines and shipping (`P3-05-02` through `P3-05-06`).
    pub fn calculate(
        catalog: &TaxCatalogSnapshot,
        ctx: &TaxCalculationContext,
    ) -> Result<TaxCalculationResult, DomainError> {
        let country = ctx.destination_country.trim().to_ascii_uppercase();
        if country.len() != 2 || !country.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(DomainError::Validation {
                code: "INVALID_COUNTRY_CODE",
                message: format!(
                    "Tax destination_country '{}' must be a 2-letter uppercase ISO code",
                    ctx.destination_country
                ),
            });
        }
        let region = ctx
            .destination_region
            .as_deref()
            .map(|r| r.trim().to_ascii_uppercase())
            .filter(|r| !r.is_empty());
        let postal = ctx
            .destination_postal_code
            .as_deref()
            .map(normalize_postal_prefix)
            .filter(|p| !p.is_empty());

        // Check if an active, staff-approved, non-expired customer tax exemption applies
        let active_exemption = Self::find_applicable_exemption(
            &catalog.exemptions,
            ctx.store_id,
            ctx.customer_id,
            ctx.customer_email.as_deref(),
            &country,
            region.as_deref(),
            ctx.at,
        );
        let applied_exemption_id = active_exemption.map(|e| e.id);

        let mut hasher = Sha256::new();
        hasher.update(ctx.store_id.as_bytes());
        hasher.update(country.as_bytes());
        if let Some(ref reg) = region {
            hasher.update(reg.as_bytes());
        }
        if let Some(ref post) = postal {
            hasher.update(post.as_bytes());
        }
        if let Some(ex_id) = applied_exemption_id {
            hasher.update(ex_id.as_bytes());
        }

        let mut line_breakdowns = Vec::with_capacity(ctx.lines.len());
        let mut merchandise_tax_minor: i64 = 0;

        for line in &ctx.lines {
            if line.post_discount_amount.currency() != ctx.currency {
                return Err(DomainError::CurrencyMismatch {
                    expected: ctx.currency,
                    actual: line.post_discount_amount.currency(),
                });
            }

            let breakdown = Self::calculate_single_target(
                catalog,
                ctx.store_id,
                ctx.currency,
                ctx.store_tax_inclusive,
                &country,
                region.as_deref(),
                postal.as_deref(),
                &line.line_key,
                line.tax_class,
                line.post_discount_amount,
                false,
                applied_exemption_id,
                ctx.at,
                &mut hasher,
            )?;

            merchandise_tax_minor = merchandise_tax_minor
                .checked_add(breakdown.total_tax_amount.amount_minor())
                .ok_or(DomainError::ArithmeticOverflow)?;
            line_breakdowns.push(breakdown);
        }

        let mut shipping_tax_minor: i64 = 0;
        let shipping_breakdown = if let Some(ref ship_in) = ctx.shipping {
            if ship_in.net_shipping_amount.currency() != ctx.currency {
                return Err(DomainError::CurrencyMismatch {
                    expected: ctx.currency,
                    actual: ship_in.net_shipping_amount.currency(),
                });
            }
            if ship_in.net_shipping_amount.amount_minor() > 0 {
                let sb = Self::calculate_single_target(
                    catalog,
                    ctx.store_id,
                    ctx.currency,
                    ctx.store_tax_inclusive,
                    &country,
                    region.as_deref(),
                    postal.as_deref(),
                    "shipping",
                    ship_in.tax_class,
                    ship_in.net_shipping_amount,
                    true,
                    applied_exemption_id,
                    ctx.at,
                    &mut hasher,
                )?;
                shipping_tax_minor = sb.total_tax_amount.amount_minor();
                Some(sb)
            } else {
                None
            }
        } else {
            None
        };

        let merchandise_tax_total = Money::new(merchandise_tax_minor, ctx.currency)?;
        let shipping_tax_total = Money::new(shipping_tax_minor, ctx.currency)?;
        let total_tax = merchandise_tax_total.checked_add(shipping_tax_total)?;
        let config_fingerprint = hex::encode(hasher.finalize());

        Ok(TaxCalculationResult {
            currency: ctx.currency,
            tax_inclusive: ctx.store_tax_inclusive,
            line_breakdowns,
            shipping_breakdown,
            merchandise_tax_total,
            shipping_tax_total,
            total_tax,
            applied_exemption_id,
            config_fingerprint,
        })
    }

    fn find_applicable_exemption<'a>(
        exemptions: &'a [TaxExemption],
        store_id: Uuid,
        customer_id: Option<Uuid>,
        customer_email: Option<&str>,
        country: &str,
        region: Option<&str>,
        at: DateTime<Utc>,
    ) -> Option<&'a TaxExemption> {
        let email_norm = customer_email
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty());

        if customer_id.is_none() && email_norm.is_none() {
            return None;
        }

        let mut matching: Vec<&TaxExemption> = exemptions
            .iter()
            .filter(|ex| {
                if ex.store_id != store_id
                    || ex.validation_status != ExemptionValidationStatus::Approved
                {
                    return false;
                }
                if at < ex.starts_at || ex.expires_at.is_some_and(|exp| at >= exp) {
                    return false;
                }
                if !ex.country_code.trim().eq_ignore_ascii_case(country) {
                    return false;
                }
                if let Some(ref ex_reg) = ex.region_code {
                    if !ex_reg.trim().is_empty() {
                        match region {
                            Some(dest_r) if ex_reg.trim().eq_ignore_ascii_case(dest_r) => {}
                            _ => return false,
                        }
                    }
                }
                let id_match = customer_id.is_some() && ex.customer_id == customer_id;
                let email_match = match (&email_norm, &ex.customer_email) {
                    (Some(a), Some(b)) => a.eq_ignore_ascii_case(b.trim()),
                    _ => false,
                };
                id_match || email_match
            })
            .collect();

        matching.sort_by(|a, b| {
            b.region_code
                .is_some()
                .cmp(&a.region_code.is_some())
                .then_with(|| a.id.cmp(&b.id))
        });
        matching.into_iter().next()
    }

    #[allow(clippy::too_many_arguments)]
    fn calculate_single_target(
        catalog: &TaxCatalogSnapshot,
        store_id: Uuid,
        currency: CurrencyCode,
        store_tax_inclusive: bool,
        country: &str,
        region: Option<&str>,
        postal: Option<&str>,
        line_key: &str,
        tax_class: TaxClass,
        input_amount: Money,
        is_shipping_target: bool,
        applied_exemption_id: Option<Uuid>,
        at: DateTime<Utc>,
        hasher: &mut Sha256,
    ) -> Result<TaxLineBreakdown, DomainError> {
        // Resolve matching zones & active rules for this target
        let mut authority_buckets: BTreeMap<(u8, String), (&TaxZone, &TaxRule, usize, bool)> =
            BTreeMap::new();

        for zone in catalog
            .zones
            .iter()
            .filter(|z| z.store_id == store_id && z.active)
        {
            if !zone.country_code.trim().eq_ignore_ascii_case(country) {
                continue;
            }

            let mut region_matched = false;
            if let Some(ref z_reg) = zone.region_code {
                let z_reg_trim = z_reg.trim();
                if !z_reg_trim.is_empty() {
                    match region {
                        Some(r) if z_reg_trim.eq_ignore_ascii_case(r) => {
                            region_matched = true;
                        }
                        _ => continue,
                    }
                }
            }

            let mut postal_prefix_len: usize = 0;
            if let Some(ref z_post) = zone.postal_prefix {
                let norm_pref = normalize_postal_prefix(z_post);
                if !norm_pref.is_empty() {
                    match postal {
                        Some(p) if p.starts_with(&norm_pref) => {
                            postal_prefix_len = norm_pref.len();
                        }
                        _ => continue,
                    }
                }
            }

            for rule in catalog
                .rules
                .iter()
                .filter(|r| r.store_id == store_id && r.tax_zone_id == zone.id && r.active)
            {
                if rule.tax_class != tax_class {
                    continue;
                }
                if is_shipping_target && !rule.tax_target.applies_to_shipping() {
                    continue;
                }
                if !is_shipping_target && !rule.tax_target.applies_to_merchandise() {
                    continue;
                }
                if rule.starts_at.is_some_and(|s| at < s) || rule.ends_at.is_some_and(|e| at >= e) {
                    continue;
                }

                let bucket_key = (
                    zone.authority_level.rank(),
                    zone.jurisdiction_code.trim().to_ascii_uppercase(),
                );
                let candidate_score = (
                    postal_prefix_len,
                    region_matched,
                    zone.priority,
                    rule.priority,
                );

                let replace = match authority_buckets.get(&bucket_key) {
                    None => true,
                    Some((cur_z, cur_r, cur_plen, cur_rmatch)) => {
                        let cur_score = (*cur_plen, *cur_rmatch, cur_z.priority, cur_r.priority);
                        candidate_score > cur_score
                            || (candidate_score == cur_score && rule.id < cur_r.id)
                    }
                };
                if replace {
                    authority_buckets
                        .insert(bucket_key, (zone, rule, postal_prefix_len, region_matched));
                }
            }
        }

        if authority_buckets.is_empty() {
            if is_shipping_target {
                // No shipping-targeted tax rule configured -> shipping is untaxed (0)
                return Ok(TaxLineBreakdown {
                    line_key: line_key.to_string(),
                    tax_class,
                    tax_inclusive: store_tax_inclusive,
                    input_amount,
                    net_taxable_amount: input_amount,
                    total_tax_amount: Money::zero(currency),
                    gross_total_amount: input_amount,
                    effective_rate_bps: 0,
                    primary_title: "Shipping Untaxed".to_string(),
                    primary_jurisdiction_code: country.to_string(),
                    applied_exemption_id,
                    components: Vec::new(),
                });
            }
            if tax_class == TaxClass::NonTaxable {
                return Ok(TaxLineBreakdown {
                    line_key: line_key.to_string(),
                    tax_class,
                    tax_inclusive: store_tax_inclusive,
                    input_amount,
                    net_taxable_amount: input_amount,
                    total_tax_amount: Money::zero(currency),
                    gross_total_amount: input_amount,
                    effective_rate_bps: 0,
                    primary_title: "Non-Taxable".to_string(),
                    primary_jurisdiction_code: country.to_string(),
                    applied_exemption_id,
                    components: Vec::new(),
                });
            }
            return Err(DomainError::Validation {
                code: "TAX_NOT_CONFIGURED_FOR_JURISDICTION",
                message: format!(
                    "No active tax rule configured for country '{country}' (region: {region:?}, postal: {postal:?}) and tax_class '{}'",
                    tax_class.as_str()
                ),
            });
        }

        // Order selected authority components:
        // 1. Non-compound (`compound == false`) before compound (`compound == true`)
        // 2. Authority level rank (`Country(1) -> StateRegion(2) -> CountyDistrict(3) -> CityLocal(4)`)
        // 3. `calculation_order ASC`
        // 4. `rule.priority DESC`
        // 5. `rule.id ASC`
        let mut selected: Vec<(&TaxZone, &TaxRule)> = authority_buckets
            .into_values()
            .map(|(z, r, _, _)| (z, r))
            .collect();

        selected.sort_by(|(za, ra), (zb, rb)| {
            ra.compound
                .cmp(&rb.compound)
                .then_with(|| za.authority_level.rank().cmp(&zb.authority_level.rank()))
                .then_with(|| ra.calculation_order.cmp(&rb.calculation_order))
                .then_with(|| rb.priority.cmp(&ra.priority))
                .then_with(|| ra.id.cmp(&rb.id))
        });

        let tax_inclusive = selected
            .first()
            .and_then(|(z, _)| z.tax_inclusive_override)
            .unwrap_or(store_tax_inclusive);

        let is_exempt = applied_exemption_id.is_some() || tax_class.is_inherently_untaxed();

        let mut components = Vec::with_capacity(selected.len());
        let mut total_tax_minor: i64 = 0;
        let mut non_compound_tax_minor: i64 = 0;
        let mut effective_rate_bps: u32 = 0;

        if !tax_inclusive {
            // Tax-Exclusive model:
            // - Non-compound rules apply to `input_amount`.
            // - Compound rules apply to `input_amount + non_compound_tax_minor`.
            for (zone, rule) in &selected {
                let eff_rate = if is_exempt { 0 } else { rule.rate_bps };
                effective_rate_bps = effective_rate_bps.saturating_add(eff_rate);

                let basis_minor = if rule.compound {
                    input_amount
                        .amount_minor()
                        .checked_add(non_compound_tax_minor)
                        .ok_or(DomainError::ArithmeticOverflow)?
                } else {
                    input_amount.amount_minor()
                };
                let basis_money = Money::new(basis_minor, currency)?;
                let comp_tax = basis_money.apply_bps_half_up(eff_rate)?;

                if !rule.compound {
                    non_compound_tax_minor = non_compound_tax_minor
                        .checked_add(comp_tax.amount_minor())
                        .ok_or(DomainError::ArithmeticOverflow)?;
                }
                total_tax_minor = total_tax_minor
                    .checked_add(comp_tax.amount_minor())
                    .ok_or(DomainError::ArithmeticOverflow)?;

                let r_ver = zone.version.saturating_add(rule.version);
                hasher.update(rule.id.as_bytes());
                hasher.update(eff_rate.to_le_bytes());
                hasher.update(r_ver.to_le_bytes());

                components.push(TaxComponentSnapshot {
                    tax_zone_id: zone.id,
                    tax_rule_id: rule.id,
                    title: rule.name.clone(),
                    jurisdiction_code: zone.jurisdiction_code.clone(),
                    tax_regime: zone.tax_regime,
                    authority_level: zone.authority_level,
                    tax_class,
                    rate_bps: eff_rate,
                    compound: rule.compound,
                    tax_inclusive: false,
                    taxable_amount: basis_money,
                    tax_amount: comp_tax,
                    rule_version: r_ver,
                    exemption_id: applied_exemption_id,
                });
            }

            let total_tax_amount = Money::new(total_tax_minor, currency)?;
            let gross_total_amount = input_amount.checked_add(total_tax_amount)?;
            let primary_title = components[0].title.clone();
            let primary_jurisdiction_code = components[0].jurisdiction_code.clone();

            Ok(TaxLineBreakdown {
                line_key: line_key.to_string(),
                tax_class,
                tax_inclusive: false,
                input_amount,
                net_taxable_amount: input_amount,
                total_tax_amount,
                gross_total_amount,
                effective_rate_bps,
                primary_title,
                primary_jurisdiction_code,
                applied_exemption_id,
                components,
            })
        } else {
            // Tax-Inclusive model (ADR-011):
            // Extract included tax from `input_amount` (gross) so `net_taxable_amount + total_tax_amount == input_amount`.
            // Never adds inclusive tax onto the payable total again!
            let non_compound_bps: u32 = selected
                .iter()
                .filter(|(_, r)| !r.compound)
                .map(|(_, r)| if is_exempt { 0 } else { r.rate_bps })
                .sum();

            let mut scaled_weights: Vec<u64> = Vec::with_capacity(selected.len());
            let mut total_scaled_bps: u128 = 0;

            for (_, rule) in &selected {
                let eff_rate = if is_exempt { 0 } else { rule.rate_bps };
                let scaled = if rule.compound {
                    u128::from(eff_rate) * (10_000_u128 + u128::from(non_compound_bps))
                } else {
                    u128::from(eff_rate) * 10_000_u128
                };
                total_scaled_bps += scaled;
                scaled_weights.push(u64::try_from(scaled).unwrap_or(0));
            }

            effective_rate_bps = u32::try_from(total_scaled_bps / 10_000_u128).unwrap_or(0);

            let extracted_total_minor = if total_scaled_bps == 0 {
                0
            } else {
                let denom = 100_000_000_i128 + i128::try_from(total_scaled_bps).unwrap_or(0);
                let numer = i128::from(input_amount.amount_minor())
                    * i128::try_from(total_scaled_bps).unwrap_or(0)
                    + (denom / 2);
                i64::try_from(numer / denom).map_err(|_| DomainError::ArithmeticOverflow)?
            };

            let total_tax_amount = Money::new(extracted_total_minor, currency)?;
            let net_taxable_amount = input_amount.checked_sub(total_tax_amount)?;

            let allocated_taxes =
                if extracted_total_minor > 0 && scaled_weights.iter().any(|&w| w > 0) {
                    total_tax_amount.allocate_pro_rata(&scaled_weights)?
                } else {
                    vec![Money::zero(currency); selected.len()]
                };

            for (idx, (zone, rule)) in selected.iter().enumerate() {
                let eff_rate = if is_exempt { 0 } else { rule.rate_bps };
                let comp_tax = allocated_taxes[idx];
                let r_ver = zone.version.saturating_add(rule.version);
                hasher.update(rule.id.as_bytes());
                hasher.update(eff_rate.to_le_bytes());
                hasher.update(r_ver.to_le_bytes());

                components.push(TaxComponentSnapshot {
                    tax_zone_id: zone.id,
                    tax_rule_id: rule.id,
                    title: rule.name.clone(),
                    jurisdiction_code: zone.jurisdiction_code.clone(),
                    tax_regime: zone.tax_regime,
                    authority_level: zone.authority_level,
                    tax_class,
                    rate_bps: eff_rate,
                    compound: rule.compound,
                    tax_inclusive: true,
                    taxable_amount: net_taxable_amount,
                    tax_amount: comp_tax,
                    rule_version: r_ver,
                    exemption_id: applied_exemption_id,
                });
            }

            let primary_title = components[0].title.clone();
            let primary_jurisdiction_code = components[0].jurisdiction_code.clone();

            Ok(TaxLineBreakdown {
                line_key: line_key.to_string(),
                tax_class,
                tax_inclusive: true,
                input_amount,
                net_taxable_amount,
                total_tax_amount,
                gross_total_amount: input_amount,
                effective_rate_bps,
                primary_title,
                primary_jurisdiction_code,
                applied_exemption_id,
                components,
            })
        }
    }
}

// =============================================================================
// 4. POSTGRESQL TAX REPOSITORY (P3-05-07 & P3-05-08)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTaxZoneInput {
    pub name: String,
    pub country_code: String,
    pub region_code: Option<String>,
    pub postal_prefix: Option<String>,
    pub jurisdiction_code: Option<String>,
    #[serde(default = "default_authority_country")]
    pub authority_level: String,
    #[serde(default = "default_regime_sales_tax")]
    pub tax_regime: String,
    pub tax_inclusive_override: Option<bool>,
    #[serde(default)]
    pub priority: i32,
    #[serde(default = "default_active_true")]
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateTaxZoneInput {
    pub name: Option<String>,
    pub region_code: Option<String>,
    pub postal_prefix: Option<String>,
    pub priority: Option<i32>,
    pub tax_inclusive_override: Option<bool>,
    pub active: Option<bool>,
    pub expected_version: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTaxRuleInput {
    pub tax_zone_id: Uuid,
    pub name: String,
    #[serde(default = "default_tax_class_standard")]
    pub tax_class: String,
    pub rate_bps: u32,
    #[serde(default = "default_target_merchandise")]
    pub tax_target: String,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub calculation_order: i32,
    #[serde(default)]
    pub compound: bool,
    pub starts_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
    #[serde(default = "default_active_true")]
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateTaxRuleInput {
    pub name: Option<String>,
    pub rate_bps: Option<u32>,
    pub tax_target: Option<String>,
    pub priority: Option<i32>,
    pub calculation_order: Option<i32>,
    pub compound: Option<bool>,
    pub starts_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
    pub active: Option<bool>,
    pub expected_version: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTaxExemptionInput {
    pub customer_id: Option<Uuid>,
    pub customer_email: Option<String>,
    pub country_code: String,
    pub region_code: Option<String>,
    pub exemption_category: String,
    pub certificate_reference: String,
    pub tax_identifier: Option<String>,
    #[serde(default = "default_status_approved")]
    pub validation_status: String,
    pub starts_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaxPreviewLineInput {
    pub line_key: String,
    #[serde(default = "default_tax_class_standard")]
    pub tax_class: String,
    pub amount_minor: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaxPreviewInput {
    pub currency: String,
    pub destination_country: String,
    pub destination_region: Option<String>,
    pub destination_postal_code: Option<String>,
    pub tax_inclusive: Option<bool>,
    pub customer_id: Option<Uuid>,
    pub customer_email: Option<String>,
    pub lines: Vec<TaxPreviewLineInput>,
    pub shipping_amount_minor: Option<i64>,
    pub shipping_tax_class: Option<String>,
    pub at: Option<DateTime<Utc>>,
}

fn default_authority_country() -> String {
    "country".to_string()
}

fn default_regime_sales_tax() -> String {
    "sales_tax".to_string()
}

fn default_tax_class_standard() -> String {
    "standard".to_string()
}

fn default_target_merchandise() -> String {
    "merchandise".to_string()
}

fn default_status_approved() -> String {
    "approved".to_string()
}

fn default_active_true() -> bool {
    true
}

pub struct PgTaxRepository;

impl PgTaxRepository {
    pub async fn load_catalog_snapshot_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
    ) -> Result<TaxCatalogSnapshot, DomainError> {
        let store_uuid = scope.store_id().as_uuid();

        type ZoneRow = (
            Uuid,
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            String,
            String,
            Option<bool>,
            i32,
            bool,
            i64,
            DateTime<Utc>,
            DateTime<Utc>,
        );
        let zone_rows: Vec<ZoneRow> = sqlx::query_as(
            r#"
            SELECT
                id,
                name,
                trim(country_code),
                region_code,
                postal_prefix,
                jurisdiction_code,
                authority_level,
                tax_regime,
                tax_inclusive_override,
                priority,
                active,
                version,
                created_at,
                updated_at
              FROM tax_zones
             WHERE store_id = $1
             ORDER BY priority DESC, id ASC
            "#,
        )
        .bind(store_uuid)
        .fetch_all(&mut **tx)
        .await?;

        let mut zones = Vec::with_capacity(zone_rows.len());
        for (
            id,
            name,
            cc,
            rc,
            pp,
            jcode_opt,
            auth_str,
            reg_str,
            inc_ovr,
            priority,
            active,
            version,
            created_at,
            updated_at,
        ) in zone_rows
        {
            let jcode = jcode_opt.unwrap_or_else(|| match rc.as_deref() {
                Some(r) if !r.trim().is_empty() => {
                    format!("{cc}-{}", r.trim().to_ascii_uppercase())
                }
                _ => cc.clone(),
            });
            zones.push(TaxZone {
                id,
                store_id: store_uuid,
                name,
                country_code: cc,
                region_code: rc,
                postal_prefix: pp,
                jurisdiction_code: jcode,
                authority_level: TaxAuthorityLevel::from_str(&auth_str)?,
                tax_regime: TaxRegime::from_str(&reg_str)?,
                tax_inclusive_override: inc_ovr,
                priority,
                active,
                version,
                created_at,
                updated_at,
            });
        }

        type RuleRow = (
            Uuid,
            Uuid,
            String,
            String,
            i32,
            String,
            i32,
            i32,
            bool,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            bool,
            i64,
            DateTime<Utc>,
            DateTime<Utc>,
        );
        let rule_rows: Vec<RuleRow> = sqlx::query_as(
            r#"
            SELECT
                id,
                tax_zone_id,
                name,
                tax_class,
                rate_bps,
                tax_target,
                priority,
                calculation_order,
                compound,
                starts_at,
                ends_at,
                active,
                version,
                created_at,
                updated_at
              FROM tax_rules
             WHERE store_id = $1
             ORDER BY priority DESC, id ASC
            "#,
        )
        .bind(store_uuid)
        .fetch_all(&mut **tx)
        .await?;

        let mut rules = Vec::with_capacity(rule_rows.len());
        for (
            id,
            tax_zone_id,
            name,
            tc_str,
            rate_bps_i32,
            tt_str,
            priority,
            calc_order,
            compound,
            starts_at,
            ends_at,
            active,
            version,
            created_at,
            updated_at,
        ) in rule_rows
        {
            rules.push(TaxRule {
                id,
                store_id: store_uuid,
                tax_zone_id,
                name,
                tax_class: TaxClass::from_str(&tc_str)?,
                rate_bps: u32::try_from(rate_bps_i32).unwrap_or(0),
                tax_target: TaxTarget::from_str(&tt_str)?,
                priority,
                calculation_order: calc_order,
                compound,
                starts_at,
                ends_at,
                active,
                version,
                created_at,
                updated_at,
            });
        }

        type ExemptionRow = (
            Uuid,
            Option<Uuid>,
            Option<String>,
            String,
            Option<String>,
            String,
            String,
            Option<String>,
            String,
            Option<Uuid>,
            Option<DateTime<Utc>>,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
            i64,
        );
        let ex_rows: Vec<ExemptionRow> = sqlx::query_as(
            r#"
            SELECT
                id,
                customer_id,
                customer_email,
                trim(country_code),
                region_code,
                exemption_category,
                certificate_reference,
                tax_identifier_sha256,
                validation_status,
                approved_by,
                approved_at,
                starts_at,
                expires_at,
                version
              FROM tax_exemptions
             WHERE store_id = $1
             ORDER BY created_at DESC
            "#,
        )
        .bind(store_uuid)
        .fetch_all(&mut **tx)
        .await?;

        let mut exemptions = Vec::with_capacity(ex_rows.len());
        for (
            id,
            customer_id,
            customer_email,
            country_code,
            region_code,
            cat_str,
            cert_ref,
            tax_id_sha,
            st_str,
            approved_by,
            approved_at,
            starts_at,
            expires_at,
            version,
        ) in ex_rows
        {
            exemptions.push(TaxExemption {
                id,
                store_id: store_uuid,
                customer_id,
                customer_email,
                country_code,
                region_code,
                exemption_category: ExemptionCategory::from_str(&cat_str)?,
                certificate_reference: cert_ref,
                tax_identifier_sha256: tax_id_sha,
                validation_status: ExemptionValidationStatus::from_str(&st_str)?,
                approved_by,
                approved_at,
                starts_at,
                expires_at,
                version,
            });
        }

        Ok(TaxCatalogSnapshot {
            zones,
            rules,
            registrations: Vec::new(),
            exemptions,
        })
    }

    pub async fn list_zones(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: PaginationLimit,
    ) -> Result<Vec<TaxZone>, DomainError> {
        let mut tx = pool.begin().await?;
        let mut snap = Self::load_catalog_snapshot_in_tx(&mut tx, scope).await?;
        tx.commit().await?;
        snap.zones
            .truncate(usize::try_from(limit.get()).unwrap_or(20));
        Ok(snap.zones)
    }

    pub async fn list_rules(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: PaginationLimit,
    ) -> Result<Vec<TaxRule>, DomainError> {
        let mut tx = pool.begin().await?;
        let mut snap = Self::load_catalog_snapshot_in_tx(&mut tx, scope).await?;
        tx.commit().await?;
        snap.rules
            .truncate(usize::try_from(limit.get()).unwrap_or(20));
        Ok(snap.rules)
    }

    pub async fn create_zone_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &CreateTaxZoneInput,
    ) -> Result<TaxZone, DomainError> {
        let name = input.name.trim();
        if name.is_empty() || name.len() > 120 {
            return Err(DomainError::Validation {
                code: "INVALID_TAX_ZONE_NAME",
                message: "Tax zone name must be between 1 and 120 characters".to_string(),
            });
        }
        let cc = input.country_code.trim().to_ascii_uppercase();
        if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(DomainError::Validation {
                code: "INVALID_COUNTRY_CODE",
                message: format!("Invalid 2-letter ISO country_code '{}'", input.country_code),
            });
        }
        let rc = input
            .region_code
            .as_deref()
            .map(|r| r.trim().to_ascii_uppercase())
            .filter(|r| !r.is_empty());
        let pp = input
            .postal_prefix
            .as_deref()
            .map(normalize_postal_prefix)
            .filter(|p| !p.is_empty());

        let authority_level = TaxAuthorityLevel::from_str(&input.authority_level)?;
        let tax_regime = TaxRegime::from_str(&input.tax_regime)?;
        let jcode = input
            .jurisdiction_code
            .as_deref()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| match (&rc, &pp) {
                (Some(r), Some(p)) => format!("{cc}-{r}-{p}"),
                (Some(r), None) => format!("{cc}-{r}"),
                (None, Some(p)) => format!("{cc}-{p}"),
                (None, None) => cc.clone(),
            });

        let id = Uuid::new_v4();
        let store_uuid = scope.store_id().as_uuid();
        let now = Utc::now();

        sqlx::query(
            r#"
            INSERT INTO tax_zones (
                id, store_id, name, country_code, region_code, postal_prefix,
                jurisdiction_code, authority_level, tax_regime, tax_inclusive_override,
                priority, active, version, created_at, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, 1, $13, $13)
            "#,
        )
        .bind(id)
        .bind(store_uuid)
        .bind(name)
        .bind(&cc)
        .bind(&rc)
        .bind(&pp)
        .bind(&jcode)
        .bind(authority_level.as_str())
        .bind(tax_regime.as_str())
        .bind(input.tax_inclusive_override)
        .bind(input.priority)
        .bind(input.active)
        .bind(now)
        .execute(&mut **tx)
        .await?;

        Self::invalidate_store_quoted_checkouts_in_tx(tx, store_uuid).await?;
        Self::record_tax_audit_and_outbox_in_tx(
            tx,
            scope,
            actor_id,
            request_id,
            "tax.zone_created",
            "tax_zone",
            id,
            serde_json::json!({
                "name": name,
                "country_code": cc,
                "region_code": rc,
                "postal_prefix": pp,
                "jurisdiction_code": jcode,
                "authority_level": authority_level.as_str(),
                "tax_regime": tax_regime.as_str()
            }),
        )
        .await?;

        Ok(TaxZone {
            id,
            store_id: store_uuid,
            name: name.to_string(),
            country_code: cc,
            region_code: rc,
            postal_prefix: pp,
            jurisdiction_code: jcode,
            authority_level,
            tax_regime,
            tax_inclusive_override: input.tax_inclusive_override,
            priority: input.priority,
            active: input.active,
            version: 1,
            created_at: now,
            updated_at: now,
        })
    }

    pub async fn update_zone_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        zone_id: Uuid,
        input: &UpdateTaxZoneInput,
    ) -> Result<TaxZone, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type ZoneLockTuple = (
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            String,
            String,
            Option<bool>,
            i32,
            bool,
            i64,
            DateTime<Utc>,
        );
        let row: Option<ZoneLockTuple> = sqlx::query_as(
            r#"
            SELECT
                name, trim(country_code), region_code, postal_prefix, jurisdiction_code,
                authority_level, tax_regime, tax_inclusive_override,
                priority, active, version, created_at
              FROM tax_zones
             WHERE store_id = $1 AND id = $2
               FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(zone_id)
        .fetch_optional(&mut **tx)
        .await?;

        let (
            cur_name,
            cc,
            cur_rc,
            cur_pp,
            cur_jcode,
            auth_str,
            reg_str,
            cur_inc_ovr,
            cur_prio,
            cur_active,
            cur_ver,
            created_at,
        ) = row.ok_or_else(|| DomainError::NotFound {
            code: "TAX_ZONE_NOT_FOUND",
            message: format!("Tax zone {zone_id} not found in store scope"),
        })?;

        if let Some(exp) = input.expected_version {
            if cur_ver != exp {
                return Err(DomainError::Conflict {
                    code: "TAX_ZONE_VERSION_CONFLICT",
                    message: format!(
                        "Tax zone version conflict: expected {exp}, current is {cur_ver}"
                    ),
                });
            }
        }

        let name = input
            .name
            .as_deref()
            .map(str::trim)
            .unwrap_or(&cur_name)
            .to_string();
        let region_code = input
            .region_code
            .as_deref()
            .map(|r| r.trim().to_ascii_uppercase())
            .or(cur_rc);
        let postal_prefix = input
            .postal_prefix
            .as_deref()
            .map(normalize_postal_prefix)
            .or(cur_pp);
        let priority = input.priority.unwrap_or(cur_prio);
        let tax_inclusive_override = input.tax_inclusive_override.or(cur_inc_ovr);
        let active = input.active.unwrap_or(cur_active);
        let next_ver = cur_ver + 1;
        let now = Utc::now();
        let jcode = cur_jcode.unwrap_or_else(|| cc.clone());

        sqlx::query(
            r#"
            UPDATE tax_zones
               SET name = $1,
                   region_code = $2,
                   postal_prefix = $3,
                   priority = $4,
                   tax_inclusive_override = $5,
                   active = $6,
                   version = $7,
                   updated_at = $8
             WHERE store_id = $9 AND id = $10
            "#,
        )
        .bind(&name)
        .bind(&region_code)
        .bind(&postal_prefix)
        .bind(priority)
        .bind(tax_inclusive_override)
        .bind(active)
        .bind(next_ver)
        .bind(now)
        .bind(store_uuid)
        .bind(zone_id)
        .execute(&mut **tx)
        .await?;

        Self::invalidate_store_quoted_checkouts_in_tx(tx, store_uuid).await?;
        Self::record_tax_audit_and_outbox_in_tx(
            tx,
            scope,
            actor_id,
            request_id,
            "tax.zone_updated",
            "tax_zone",
            zone_id,
            serde_json::json!({
                "priority": priority,
                "active": active,
                "version": next_ver
            }),
        )
        .await?;

        Ok(TaxZone {
            id: zone_id,
            store_id: store_uuid,
            name,
            country_code: cc,
            region_code,
            postal_prefix,
            jurisdiction_code: jcode,
            authority_level: TaxAuthorityLevel::from_str(&auth_str)?,
            tax_regime: TaxRegime::from_str(&reg_str)?,
            tax_inclusive_override,
            priority,
            active,
            version: next_ver,
            created_at,
            updated_at: now,
        })
    }

    pub async fn create_rule_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &CreateTaxRuleInput,
    ) -> Result<TaxRule, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let name = input.name.trim();
        if name.is_empty() || name.len() > 120 {
            return Err(DomainError::Validation {
                code: "INVALID_TAX_RULE_NAME",
                message: "Tax rule name must be between 1 and 120 characters".to_string(),
            });
        }
        let _ = TaxRate::new(input.rate_bps)?;
        let tax_class = TaxClass::from_str(&input.tax_class)?;
        let tax_target = TaxTarget::from_str(&input.tax_target)?;

        if let (Some(s), Some(e)) = (input.starts_at, input.ends_at) {
            if e <= s {
                return Err(DomainError::Validation {
                    code: "INVALID_TAX_RULE_SCHEDULE",
                    message: "Tax rule ends_at must be strictly after starts_at".to_string(),
                });
            }
        }

        // Verify zone belongs to store
        let z_exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM tax_zones WHERE store_id = $1 AND id = $2")
                .bind(store_uuid)
                .bind(input.tax_zone_id)
                .fetch_optional(&mut **tx)
                .await?;
        if z_exists.is_none() {
            return Err(DomainError::NotFound {
                code: "TAX_ZONE_NOT_FOUND",
                message: format!("Tax zone {} not found in store scope", input.tax_zone_id),
            });
        }

        let id = Uuid::new_v4();
        let now = Utc::now();

        sqlx::query(
            r#"
            INSERT INTO tax_rules (
                id, store_id, tax_zone_id, name, tax_class, rate_bps,
                tax_target, priority, calculation_order, compound,
                starts_at, ends_at, active, version, created_at, updated_at
            ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, $10,
                $11, $12, $13, 1, $14, $14
            )
            "#,
        )
        .bind(id)
        .bind(store_uuid)
        .bind(input.tax_zone_id)
        .bind(name)
        .bind(tax_class.as_str())
        .bind(i32::try_from(input.rate_bps).unwrap_or(0))
        .bind(tax_target.as_str())
        .bind(input.priority)
        .bind(input.calculation_order)
        .bind(input.compound)
        .bind(input.starts_at)
        .bind(input.ends_at)
        .bind(input.active)
        .bind(now)
        .execute(&mut **tx)
        .await?;

        Self::invalidate_store_quoted_checkouts_in_tx(tx, store_uuid).await?;
        Self::record_tax_audit_and_outbox_in_tx(
            tx,
            scope,
            actor_id,
            request_id,
            "tax.rule_created",
            "tax_rule",
            id,
            serde_json::json!({
                "tax_zone_id": input.tax_zone_id,
                "name": name,
                "tax_class": tax_class.as_str(),
                "rate_bps": input.rate_bps,
                "tax_target": tax_target.as_str(),
                "compound": input.compound
            }),
        )
        .await?;

        Ok(TaxRule {
            id,
            store_id: store_uuid,
            tax_zone_id: input.tax_zone_id,
            name: name.to_string(),
            tax_class,
            rate_bps: input.rate_bps,
            tax_target,
            priority: input.priority,
            calculation_order: input.calculation_order,
            compound: input.compound,
            starts_at: input.starts_at,
            ends_at: input.ends_at,
            active: input.active,
            version: 1,
            created_at: now,
            updated_at: now,
        })
    }

    pub async fn update_rule_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        rule_id: Uuid,
        input: &UpdateTaxRuleInput,
    ) -> Result<TaxRule, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type RuleLockTuple = (
            Uuid,
            String,
            String,
            i32,
            String,
            i32,
            i32,
            bool,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            bool,
            i64,
            DateTime<Utc>,
        );
        let row: Option<RuleLockTuple> = sqlx::query_as(
            r#"
            SELECT
                tax_zone_id, name, tax_class, rate_bps, tax_target,
                priority, calculation_order, compound,
                starts_at, ends_at, active, version, created_at
              FROM tax_rules
             WHERE store_id = $1 AND id = $2
               FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(rule_id)
        .fetch_optional(&mut **tx)
        .await?;

        let (
            tax_zone_id,
            cur_name,
            tc_str,
            cur_rate_i32,
            cur_tt_str,
            cur_prio,
            cur_order,
            cur_compound,
            cur_starts,
            cur_ends,
            cur_active,
            cur_ver,
            created_at,
        ) = row.ok_or_else(|| DomainError::NotFound {
            code: "TAX_RULE_NOT_FOUND",
            message: format!("Tax rule {rule_id} not found in store scope"),
        })?;

        if let Some(exp) = input.expected_version {
            if cur_ver != exp {
                return Err(DomainError::Conflict {
                    code: "TAX_RULE_VERSION_CONFLICT",
                    message: format!(
                        "Tax rule version conflict: expected {exp}, current is {cur_ver}"
                    ),
                });
            }
        }

        let name = input
            .name
            .as_deref()
            .map(str::trim)
            .unwrap_or(&cur_name)
            .to_string();
        let rate_bps = input
            .rate_bps
            .unwrap_or_else(|| u32::try_from(cur_rate_i32).unwrap_or(0));
        let _ = TaxRate::new(rate_bps)?;
        let tax_target = match input.tax_target.as_deref() {
            Some(s) => TaxTarget::from_str(s)?,
            None => TaxTarget::from_str(&cur_tt_str)?,
        };
        let priority = input.priority.unwrap_or(cur_prio);
        let calculation_order = input.calculation_order.unwrap_or(cur_order);
        let compound = input.compound.unwrap_or(cur_compound);
        let starts_at = input.starts_at.or(cur_starts);
        let ends_at = input.ends_at.or(cur_ends);
        let active = input.active.unwrap_or(cur_active);
        let next_ver = cur_ver + 1;
        let now = Utc::now();

        sqlx::query(
            r#"
            UPDATE tax_rules
               SET name = $1,
                   rate_bps = $2,
                   tax_target = $3,
                   priority = $4,
                   calculation_order = $5,
                   compound = $6,
                   starts_at = $7,
                   ends_at = $8,
                   active = $9,
                   version = $10,
                   updated_at = $11
             WHERE store_id = $12 AND id = $13
            "#,
        )
        .bind(&name)
        .bind(i32::try_from(rate_bps).unwrap_or(0))
        .bind(tax_target.as_str())
        .bind(priority)
        .bind(calculation_order)
        .bind(compound)
        .bind(starts_at)
        .bind(ends_at)
        .bind(active)
        .bind(next_ver)
        .bind(now)
        .bind(store_uuid)
        .bind(rule_id)
        .execute(&mut **tx)
        .await?;

        Self::invalidate_store_quoted_checkouts_in_tx(tx, store_uuid).await?;
        Self::record_tax_audit_and_outbox_in_tx(
            tx,
            scope,
            actor_id,
            request_id,
            "tax.rule_updated",
            "tax_rule",
            rule_id,
            serde_json::json!({
                "rate_bps": rate_bps,
                "priority": priority,
                "compound": compound,
                "active": active,
                "version": next_ver
            }),
        )
        .await?;

        Ok(TaxRule {
            id: rule_id,
            store_id: store_uuid,
            tax_zone_id,
            name,
            tax_class: TaxClass::from_str(&tc_str)?,
            rate_bps,
            tax_target,
            priority,
            calculation_order,
            compound,
            starts_at,
            ends_at,
            active,
            version: next_ver,
            created_at,
            updated_at: now,
        })
    }

    pub async fn create_exemption_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &CreateTaxExemptionInput,
    ) -> Result<TaxExemption, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        if input.customer_id.is_none()
            && input
                .customer_email
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            return Err(DomainError::Validation {
                code: "EXEMPTION_CUSTOMER_REQUIRED",
                message: "Tax exemption requires customer_id or customer_email".to_string(),
            });
        }
        let cc = input.country_code.trim().to_ascii_uppercase();
        if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(DomainError::Validation {
                code: "INVALID_COUNTRY_CODE",
                message: format!("Invalid 2-letter ISO country_code '{}'", input.country_code),
            });
        }
        let rc = input
            .region_code
            .as_deref()
            .map(|r| r.trim().to_ascii_uppercase())
            .filter(|r| !r.is_empty());
        let cat = ExemptionCategory::from_str(&input.exemption_category)?;
        let status = ExemptionValidationStatus::from_str(&input.validation_status)?;
        let cert_ref = input.certificate_reference.trim();
        if cert_ref.len() < 3 || cert_ref.len() > 255 {
            return Err(DomainError::Validation {
                code: "INVALID_CERTIFICATE_REFERENCE",
                message: "certificate_reference must be between 3 and 255 characters".to_string(),
            });
        }

        // Hash any raw tax_identifier with SHA-256 so raw tax IDs never appear in logs or plaintext columns
        let tax_id_sha256 = input
            .tax_identifier
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|raw| hex::encode(Sha256::digest(raw.as_bytes())));

        let now = Utc::now();
        let starts_at = input.starts_at.unwrap_or(now);
        if let Some(exp) = input.expires_at {
            if exp <= starts_at {
                return Err(DomainError::Validation {
                    code: "INVALID_EXEMPTION_SCHEDULE",
                    message: "expires_at must be strictly after starts_at".to_string(),
                });
            }
        }

        let id = Uuid::new_v4();
        let email_norm = input
            .customer_email
            .as_deref()
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty());
        let approved_by = if status == ExemptionValidationStatus::Approved {
            Some(actor_id.as_uuid())
        } else {
            None
        };
        let approved_at = if status == ExemptionValidationStatus::Approved {
            Some(now)
        } else {
            None
        };

        sqlx::query(
            r#"
            INSERT INTO tax_exemptions (
                id, store_id, customer_id, customer_email, country_code, region_code,
                exemption_category, certificate_reference, tax_identifier_sha256,
                validation_status, approved_by, approved_at, starts_at, expires_at,
                version, created_at, updated_at
            ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9,
                $10, $11, $12, $13, $14,
                1, $15, $15
            )
            "#,
        )
        .bind(id)
        .bind(store_uuid)
        .bind(input.customer_id)
        .bind(&email_norm)
        .bind(&cc)
        .bind(&rc)
        .bind(cat.as_str())
        .bind(cert_ref)
        .bind(&tax_id_sha256)
        .bind(status.as_str())
        .bind(approved_by)
        .bind(approved_at)
        .bind(starts_at)
        .bind(input.expires_at)
        .bind(now)
        .execute(&mut **tx)
        .await?;

        Self::invalidate_store_quoted_checkouts_in_tx(tx, store_uuid).await?;
        Self::record_tax_audit_and_outbox_in_tx(
            tx,
            scope,
            actor_id,
            request_id,
            "tax.exemption_created",
            "tax_exemption",
            id,
            serde_json::json!({
                "country_code": cc,
                "region_code": rc,
                "exemption_category": cat.as_str(),
                "validation_status": status.as_str(),
                "certificate_reference": cert_ref
            }),
        )
        .await?;

        Ok(TaxExemption {
            id,
            store_id: store_uuid,
            customer_id: input.customer_id,
            customer_email: email_norm,
            country_code: cc,
            region_code: rc,
            exemption_category: cat,
            certificate_reference: cert_ref.to_string(),
            tax_identifier_sha256: tax_id_sha256,
            validation_status: status,
            approved_by,
            approved_at,
            starts_at,
            expires_at: input.expires_at,
            version: 1,
        })
    }

    pub async fn preview_tax(
        pool: &PgPool,
        scope: StoreScopeGuard,
        input: &TaxPreviewInput,
    ) -> Result<TaxCalculationResult, DomainError> {
        let mut tx = pool.begin().await?;
        let store_uuid = scope.store_id().as_uuid();
        let currency = CurrencyCode::from_str(&input.currency)?;

        let (store_tax_inc,): (bool,) =
            sqlx::query_as("SELECT tax_inclusive_pricing FROM stores WHERE id = $1")
                .bind(store_uuid)
                .fetch_one(&mut *tx)
                .await?;

        let snap = Self::load_catalog_snapshot_in_tx(&mut tx, scope).await?;
        tx.commit().await?;

        let mut lines = Vec::with_capacity(input.lines.len());
        for l in &input.lines {
            lines.push(TaxableLineInput {
                line_key: l.line_key.clone(),
                tax_class: TaxClass::from_str(&l.tax_class)?,
                post_discount_amount: Money::new(l.amount_minor, currency)?,
            });
        }

        let shipping = match input.shipping_amount_minor {
            Some(amt) if amt >= 0 => {
                let stc = input
                    .shipping_tax_class
                    .as_deref()
                    .map(TaxClass::from_str)
                    .transpose()?
                    .unwrap_or(TaxClass::Standard);
                Some(TaxableShippingInput {
                    shipping_method_id: None,
                    tax_class: stc,
                    net_shipping_amount: Money::new(amt, currency)?,
                })
            }
            _ => None,
        };

        let ctx = TaxCalculationContext {
            store_id: store_uuid,
            currency,
            store_tax_inclusive: input.tax_inclusive.unwrap_or(store_tax_inc),
            destination_country: input.destination_country.clone(),
            destination_region: input.destination_region.clone(),
            destination_postal_code: input.destination_postal_code.clone(),
            customer_id: input.customer_id,
            customer_email: input.customer_email.clone(),
            lines,
            shipping,
            at: input.at.unwrap_or_else(Utc::now),
        };

        TaxEngine::calculate(&snap, &ctx)
    }

    async fn invalidate_store_quoted_checkouts_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        store_uuid: Uuid,
    ) -> Result<(), DomainError> {
        sqlx::query(
            r#"
            UPDATE checkout_sessions
               SET status = 'open',
                   quote_fingerprint = NULL,
                   version = version + 1,
                   updated_at = now()
             WHERE store_id = $1 AND status = 'quoted'
            "#,
        )
        .bind(store_uuid)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_tax_audit_and_outbox_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        action: &str,
        target_type: &str,
        target_id: Uuid,
        metadata: serde_json::Value,
    ) -> Result<(), DomainError> {
        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: action.to_string(),
                target_type: target_type.to_string(),
                target_id: target_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: metadata.clone(),
            },
        )
        .await?;

        sqlx::query(
            r#"
            INSERT INTO outbox_events (
                id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
            ) VALUES ($1, $2, $3, $4, $5, $6, 10)
            "#,
        )
        .bind(OutboxEventId::new().as_uuid())
        .bind(scope.store_id().as_uuid())
        .bind(format!("{action}.v1"))
        .bind(target_type)
        .bind(target_id)
        .bind(metadata)
        .execute(&mut **tx)
        .await?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn tax_calculator_handles_exclusive_sales_tax_and_inclusive_vat() {
        let usd = Money::new(10_000, CurrencyCode::USD).unwrap();
        let ny =
            TaxCalculator::calculate_line_tax(usd, 888, false, "NY Sales Tax", "US-NY").unwrap();
        assert_eq!(ny.tax_amount.amount_minor(), 888);
        assert_eq!(ny.taxable_amount.amount_minor(), 10_000);

        let vnd = Money::new(110_000, CurrencyCode::VND).unwrap();
        let vn = TaxCalculator::calculate_line_tax(vnd, 1000, true, "VN VAT 10%", "VN").unwrap();
        assert_eq!(vn.tax_amount.amount_minor(), 10_000);
        assert_eq!(vn.taxable_amount.amount_minor(), 100_000);
    }

    #[test]
    fn tax_engine_handles_multi_jurisdiction_compound_tax_and_shipping_tax() {
        let store_id = Uuid::new_v4();
        let now = Utc::now();

        // Federal GST (5% = 500 bps, Country level, non-compound, applies to Both merchandise & shipping)
        let z_fed = TaxZone {
            id: Uuid::new_v4(),
            store_id,
            name: "Federal GST".to_string(),
            country_code: "CA".to_string(),
            region_code: None,
            postal_prefix: None,
            jurisdiction_code: "CA".to_string(),
            authority_level: TaxAuthorityLevel::Country,
            tax_regime: TaxRegime::Gst,
            tax_inclusive_override: None,
            priority: 10,
            active: true,
            version: 1,
            created_at: now,
            updated_at: now,
        };
        let r_fed = TaxRule {
            id: Uuid::new_v4(),
            store_id,
            tax_zone_id: z_fed.id,
            name: "GST 5%".to_string(),
            tax_class: TaxClass::Standard,
            rate_bps: 500,
            tax_target: TaxTarget::Both,
            priority: 10,
            calculation_order: 1,
            compound: false,
            starts_at: None,
            ends_at: None,
            active: true,
            version: 1,
            created_at: now,
            updated_at: now,
        };

        // Provincial Compound Tax (10% = 1000 bps, StateRegion level, compound = true on top of Federal 5%)
        let z_prov = TaxZone {
            id: Uuid::new_v4(),
            store_id,
            name: "Quebec Provincial Tax".to_string(),
            country_code: "CA".to_string(),
            region_code: Some("QC".to_string()),
            postal_prefix: None,
            jurisdiction_code: "CA-QC".to_string(),
            authority_level: TaxAuthorityLevel::StateRegion,
            tax_regime: TaxRegime::SalesTax,
            tax_inclusive_override: None,
            priority: 10,
            active: true,
            version: 1,
            created_at: now,
            updated_at: now,
        };
        let r_prov = TaxRule {
            id: Uuid::new_v4(),
            store_id,
            tax_zone_id: z_prov.id,
            name: "QST Compound 10%".to_string(),
            tax_class: TaxClass::Standard,
            rate_bps: 1000,
            tax_target: TaxTarget::Merchandise,
            priority: 10,
            calculation_order: 2,
            compound: true,
            starts_at: None,
            ends_at: None,
            active: true,
            version: 1,
            created_at: now,
            updated_at: now,
        };

        let catalog = TaxCatalogSnapshot {
            zones: vec![z_fed, z_prov],
            rules: vec![r_fed, r_prov],
            registrations: vec![],
            exemptions: vec![],
        };

        // $100.00 merchandise (10_000 minor) + $20.00 shipping (2_000 minor):
        // - Merchandise:
        //   1. Federal GST 5% on 10_000 = 500
        //   2. Compound Provincial 10% on (10_000 + 500 = 10_500) = 1_050
        //   Total merchandise tax = 1_550 ($15.50)
        // - Shipping:
        //   1. Federal GST 5% (applies to Both) on 2_000 = 100 ($1.00)
        //   Total tax = 1_650 ($16.50)
        let ctx = TaxCalculationContext {
            store_id,
            currency: CurrencyCode::USD,
            store_tax_inclusive: false,
            destination_country: "CA".to_string(),
            destination_region: Some("QC".to_string()),
            destination_postal_code: Some("H3A 1A1".to_string()),
            customer_id: None,
            customer_email: Some("buyer@example.com".to_string()),
            lines: vec![TaxableLineInput {
                line_key: "line-1".to_string(),
                tax_class: TaxClass::Standard,
                post_discount_amount: Money::new(10_000, CurrencyCode::USD).unwrap(),
            }],
            shipping: Some(TaxableShippingInput {
                shipping_method_id: None,
                tax_class: TaxClass::Standard,
                net_shipping_amount: Money::new(2_000, CurrencyCode::USD).unwrap(),
            }),
            at: now,
        };

        let res = TaxEngine::calculate(&catalog, &ctx).unwrap();
        assert_eq!(res.line_breakdowns[0].components.len(), 2);
        assert_eq!(
            res.line_breakdowns[0].components[0]
                .tax_amount
                .amount_minor(),
            500
        );
        assert_eq!(
            res.line_breakdowns[0].components[1]
                .taxable_amount
                .amount_minor(),
            10_500
        );
        assert_eq!(
            res.line_breakdowns[0].components[1]
                .tax_amount
                .amount_minor(),
            1_050
        );
        assert_eq!(res.merchandise_tax_total.amount_minor(), 1_550);
        assert_eq!(res.shipping_tax_total.amount_minor(), 100);
        assert_eq!(res.total_tax.amount_minor(), 1_650);
    }

    #[test]
    fn tax_engine_enforces_approved_vs_expired_or_pending_exemptions() {
        let store_id = Uuid::new_v4();
        let now = Utc::now();

        let z_us = TaxZone {
            id: Uuid::new_v4(),
            store_id,
            name: "US Tax".to_string(),
            country_code: "US".to_string(),
            region_code: None,
            postal_prefix: None,
            jurisdiction_code: "US".to_string(),
            authority_level: TaxAuthorityLevel::Country,
            tax_regime: TaxRegime::SalesTax,
            tax_inclusive_override: None,
            priority: 10,
            active: true,
            version: 1,
            created_at: now,
            updated_at: now,
        };
        let r_us = TaxRule {
            id: Uuid::new_v4(),
            store_id,
            tax_zone_id: z_us.id,
            name: "US 10%".to_string(),
            tax_class: TaxClass::Standard,
            rate_bps: 1000,
            tax_target: TaxTarget::Merchandise,
            priority: 10,
            calculation_order: 0,
            compound: false,
            starts_at: None,
            ends_at: None,
            active: true,
            version: 1,
            created_at: now,
            updated_at: now,
        };

        let approved_ex = TaxExemption {
            id: Uuid::new_v4(),
            store_id,
            customer_id: None,
            customer_email: Some("exempt@gov.example".to_string()),
            country_code: "US".to_string(),
            region_code: None,
            exemption_category: ExemptionCategory::Government,
            certificate_reference: "CERT-GOV-01".to_string(),
            tax_identifier_sha256: None,
            validation_status: ExemptionValidationStatus::Approved,
            approved_by: Some(Uuid::new_v4()),
            approved_at: Some(now),
            starts_at: now - Duration::days(1),
            expires_at: Some(now + Duration::days(30)),
            version: 1,
        };

        let expired_ex = TaxExemption {
            id: Uuid::new_v4(),
            customer_email: Some("expired@gov.example".to_string()),
            expires_at: Some(now - Duration::seconds(1)),
            ..approved_ex.clone()
        };

        let catalog = TaxCatalogSnapshot {
            zones: vec![z_us],
            rules: vec![r_us],
            registrations: vec![],
            exemptions: vec![approved_ex.clone(), expired_ex],
        };

        // 1. Approved active exemption -> 0 tax, applied_exemption_id == Some(approved_ex.id)
        let ctx_ok = TaxCalculationContext {
            store_id,
            currency: CurrencyCode::USD,
            store_tax_inclusive: false,
            destination_country: "US".to_string(),
            destination_region: None,
            destination_postal_code: None,
            customer_id: None,
            customer_email: Some("exempt@gov.example".to_string()),
            lines: vec![TaxableLineInput {
                line_key: "l1".to_string(),
                tax_class: TaxClass::Standard,
                post_discount_amount: Money::new(10_000, CurrencyCode::USD).unwrap(),
            }],
            shipping: None,
            at: now,
        };
        let res_ok = TaxEngine::calculate(&catalog, &ctx_ok).unwrap();
        assert_eq!(res_ok.total_tax.amount_minor(), 0);
        assert_eq!(res_ok.applied_exemption_id, Some(approved_ex.id));

        // 2. Expired exemption -> full $10.00 (1000 minor) tax charged
        let ctx_exp = TaxCalculationContext {
            customer_email: Some("expired@gov.example".to_string()),
            ..ctx_ok
        };
        let res_exp = TaxEngine::calculate(&catalog, &ctx_exp).unwrap();
        assert_eq!(res_exp.total_tax.amount_minor(), 1_000);
        assert_eq!(res_exp.applied_exemption_id, None);
    }
}
