//! Global Payment Provider Architecture (`P5-12C`): Provider-Independent Capability Model,
//! Presentment vs. Settlement Currency Separation, Wire-Amount Encoding (`VNPay VND x100`,
//! Stripe 3-decimal multiple-of-10 & vetted 43-currency allowlist), Lifecycle Governance,
//! Pro-Rata Refund Tax Allocation, and PostgreSQL Persistence.
//!
//! Governance & Security Invariants:
//! - `PRODUCTION_PAYMENT_PROVIDERS_ACTIVE: 0` by default (zero seeded active providers).
//! - Promoting any payment provider to `active` requires explicit `owner_authorization_ref`,
//!   `external_verification_ref`, `test_evidence_ref`, valid account/country/method readiness,
//!   and encrypted credentials for external gateways (`PAYMENT_PROVIDER_ACTIVATION_NOT_AUTHORIZED`).
//! - Presentment currency and settlement currency are modeled separately with ZERO implicit FX
//!   conversion (multi-currency FX belongs to P5-12F).
//! - `stripe_v1` 43-currency allowlist is explicitly documented as FERQORA's vetted adapter
//!   scope, NOT Stripe's entire 135+ currency catalog.
//! - Zero live external provider API calls are performed here (`LIVE_EXTERNAL_API_CALLS: 0`).

use std::str::FromStr;

use chrono::{DateTime, Utc};
use ferqora_foundation::{CurrencyCode, DomainError, Money, RequestId, RoundingMode, UserId};
use ferqora_identity::{encrypt_secret_aead_fqmf2, SecretAeadContext};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::{
    validate_payment_intent_for_provider, PaymentProvider, ProviderPrecisionRule,
    STRIPE_V1_CAPABILITIES, VNPAY_V1_CAPABILITIES,
};

pub const PAYMENT_CAPABILITY_VERSION: &str = "p5-12c-v1";
const AEAD_PURPOSE_PROVIDER_CREDENTIALS: &str = "payment_provider_credentials";

// =============================================================================
// 1. LIFECYCLE, METHOD, CAPTURE, HEALTH & WIRE ENCODING TYPES (SECTION 4)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentProviderLifecycleState {
    Unconfigured,
    TestOnly,
    PendingReview,
    Approved,
    Active,
    Suspended,
}

impl PaymentProviderLifecycleState {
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

impl FromStr for PaymentProviderLifecycleState {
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
                code: "INVALID_PAYMENT_PROVIDER_LIFECYCLE_STATE",
                message: format!("Unknown payment provider lifecycle_state '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentMethodType {
    Card,
    BankTransfer,
    Wallet,
    LocalApm,
    ManualOffline,
}

impl PaymentMethodType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Card => "card",
            Self::BankTransfer => "bank_transfer",
            Self::Wallet => "wallet",
            Self::LocalApm => "local_apm",
            Self::ManualOffline => "manual_offline",
        }
    }
}

impl FromStr for PaymentMethodType {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "card" => Ok(Self::Card),
            "bank_transfer" => Ok(Self::BankTransfer),
            "wallet" => Ok(Self::Wallet),
            "local_apm" => Ok(Self::LocalApm),
            "manual_offline" => Ok(Self::ManualOffline),
            other => Err(DomainError::Validation {
                code: "INVALID_PAYMENT_METHOD_TYPE",
                message: format!("Unknown payment method type '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureMethod {
    Automatic,
    Manual,
}

impl CaptureMethod {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Automatic => "automatic",
            Self::Manual => "manual",
        }
    }
}

impl FromStr for CaptureMethod {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "automatic" => Ok(Self::Automatic),
            "manual" => Ok(Self::Manual),
            other => Err(DomainError::Validation {
                code: "INVALID_CAPTURE_METHOD",
                message: format!("Unknown capture_method '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentProviderHealthStatus {
    Healthy,
    Degraded,
    Unavailable,
    Unknown,
}

impl PaymentProviderHealthStatus {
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

impl FromStr for PaymentProviderHealthStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "healthy" => Ok(Self::Healthy),
            "degraded" => Ok(Self::Degraded),
            "unavailable" => Ok(Self::Unavailable),
            "unknown" => Ok(Self::Unknown),
            other => Err(DomainError::Validation {
                code: "INVALID_PAYMENT_PROVIDER_HEALTH",
                message: format!("Unknown payment provider health_status '{other}'"),
            }),
        }
    }
}

/// Provider-specific wire amount encoding rules separating internal exact ISO 4217 minor units
/// from provider gateway protocol conventions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderWireEncoding {
    /// Standard ISO 4217 minor units passed 1:1 (e.g., USD cents, EUR cents).
    StandardMinorUnits,
    /// Zero-decimal ISO 4217 currency passed 1:1 (e.g., Stripe JPY, KRW, VND, CLP).
    ZeroDecimalDirect,
    /// Three-decimal ISO 4217 currency where minor units must be a multiple of 10 (Stripe BHD/KWD/OMR/JOD/TND).
    ThreeDecimalMultipleOfTen,
    /// VNPay `vnp_Amount` specification requires integer VND multiplied by 100 on the wire.
    VnpayVndTimes100,
    /// Legacy provider quirk for zero-decimal currencies encoded as `amount * 100` (e.g., Stripe ISK/UGX when enabled).
    StripeLegacyTwoDecimalZeroDecimal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncodedWireAmount {
    pub provider: PaymentProvider,
    pub currency: CurrencyCode,
    pub internal_amount_minor: i64,
    pub wire_amount: i64,
    pub encoding: ProviderWireEncoding,
}

/// Encodes an internal exact `Money` value into the provider's wire representation without floats.
pub fn encode_provider_wire_amount(
    provider: PaymentProvider,
    amount: Money,
) -> Result<EncodedWireAmount, DomainError> {
    let cap = validate_payment_intent_for_provider(provider, amount, None)?;
    match (provider, cap.precision_rule) {
        (PaymentProvider::VnpayV1, _) => {
            if amount.currency() != CurrencyCode::VND {
                return Err(DomainError::Validation {
                    code: "PROVIDER_UNSUPPORTED_CURRENCY",
                    message: format!(
                        "vnpay_v1 only supports VND wire encoding (got {})",
                        amount.currency().as_str()
                    ),
                });
            }
            let wire_amount = amount
                .amount_minor()
                .checked_mul(100)
                .ok_or(DomainError::ArithmeticOverflow)?;
            Ok(EncodedWireAmount {
                provider,
                currency: amount.currency(),
                internal_amount_minor: amount.amount_minor(),
                wire_amount,
                encoding: ProviderWireEncoding::VnpayVndTimes100,
            })
        }
        (_, ProviderPrecisionRule::ThreeDecimalMultipleOfTen) => Ok(EncodedWireAmount {
            provider,
            currency: amount.currency(),
            internal_amount_minor: amount.amount_minor(),
            wire_amount: amount.amount_minor(),
            encoding: ProviderWireEncoding::ThreeDecimalMultipleOfTen,
        }),
        (_, ProviderPrecisionRule::ZeroDecimalDirect) => Ok(EncodedWireAmount {
            provider,
            currency: amount.currency(),
            internal_amount_minor: amount.amount_minor(),
            wire_amount: amount.amount_minor(),
            encoding: ProviderWireEncoding::ZeroDecimalDirect,
        }),
        (_, ProviderPrecisionRule::StandardMinorUnit) => Ok(EncodedWireAmount {
            provider,
            currency: amount.currency(),
            internal_amount_minor: amount.amount_minor(),
            wire_amount: amount.amount_minor(),
            encoding: ProviderWireEncoding::StandardMinorUnits,
        }),
    }
}

// =============================================================================
// 2. PRESENTMENT VS SETTLEMENT CURRENCY SEPARATION (SECTION 4.3 — ZERO IMPLICIT FX)
// =============================================================================

/// Explicitly models customer presentment currency vs. merchant payout settlement currency.
///
/// P5-12C enforces ZERO implicit FX conversion:
/// - When `presentment_currency == settlement_currency`, `fx_conversion_required = false`
///   and `settlement_amount = Some(presentment_amount)`.
/// - When `presentment_currency != settlement_currency`, `fx_conversion_required = true`
///   and `settlement_amount = None` (provider or future P5-12F FX engine settles explicitly).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresentmentSettlementContext {
    pub presentment_currency: CurrencyCode,
    pub presentment_amount: Money,
    pub settlement_currency: CurrencyCode,
    pub settlement_amount: Option<Money>,
    pub fx_conversion_required: bool,
}

impl PresentmentSettlementContext {
    pub fn build(
        presentment_amount: Money,
        settlement_currency: Option<CurrencyCode>,
    ) -> Result<Self, DomainError> {
        let presentment_currency = presentment_amount.currency();
        let target_settlement = settlement_currency.unwrap_or(presentment_currency);
        let fx_conversion_required = target_settlement != presentment_currency;
        let settlement_amount = if fx_conversion_required {
            None
        } else {
            Some(presentment_amount)
        };
        Ok(Self {
            presentment_currency,
            presentment_amount,
            settlement_currency: target_settlement,
            settlement_amount,
            fx_conversion_required,
        })
    }

    /// Ensures no code path silently substitutes a different-currency amount as settlement without FX.
    pub fn validate_no_implicit_fx(&self) -> Result<(), DomainError> {
        if self.presentment_amount.currency() != self.presentment_currency {
            return Err(DomainError::CurrencyMismatch {
                expected: self.presentment_currency,
                actual: self.presentment_amount.currency(),
            });
        }
        if let Some(settled) = self.settlement_amount {
            if settled.currency() != self.settlement_currency {
                return Err(DomainError::CurrencyMismatch {
                    expected: self.settlement_currency,
                    actual: settled.currency(),
                });
            }
            if self.presentment_currency != self.settlement_currency {
                return Err(DomainError::Validation {
                    code: "IMPLICIT_FX_CONVERSION_FORBIDDEN",
                    message: format!(
                        "Cannot populate settlement_amount in {} from presentment {} without explicit FX conversion (deferred to P5-12F)",
                        self.settlement_currency.as_str(),
                        self.presentment_currency.as_str()
                    ),
                });
            }
        }
        Ok(())
    }
}

// =============================================================================
// 3. PROVIDER-INDEPENDENT CAPABILITY DESCRIPTOR & ADAPTER TRAIT (SECTION 4.1 & 4.2)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentProviderDescriptor {
    pub provider_id: String,
    pub display_name: String,
    pub capability_version: String,
    pub default_lifecycle_state: PaymentProviderLifecycleState,
    pub supported_countries: Vec<String>,
    pub account_country_restrictions: Vec<String>,
    pub supported_presentment_currencies: Vec<String>,
    pub supports_all_active_iso_currencies: bool,
    pub supported_payment_methods: Vec<PaymentMethodType>,
    pub supported_capture_methods: Vec<CaptureMethod>,
    pub supports_refunds: bool,
    pub supports_partial_refunds: bool,
    pub supports_disputes: bool,
    pub supports_recurring: bool,
    pub wire_encoding_note: String,
    pub catalog_scope_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefundTaxAllocation {
    pub refund_tax_minor: i64,
    pub refund_net_minor: i64,
    pub remaining_tax_minor: i64,
    pub credit_note_ref: String,
    pub rounding_mode: RoundingMode,
}

/// Computes deterministic pro-rata refund tax allocation with exact integer arithmetic
/// and zero penny drift across single or multiple partial refunds.
pub fn compute_pro_rata_refund_tax(
    order_id: Uuid,
    currency: CurrencyCode,
    original_gross_minor: i64,
    original_tax_minor: i64,
    already_refunded_gross_minor: i64,
    already_refunded_tax_minor: i64,
    requested_refund_gross_minor: i64,
) -> Result<RefundTaxAllocation, DomainError> {
    if original_gross_minor <= 0 || requested_refund_gross_minor <= 0 || original_tax_minor < 0 {
        return Ok(RefundTaxAllocation {
            refund_tax_minor: 0,
            refund_net_minor: requested_refund_gross_minor.max(0),
            remaining_tax_minor: original_tax_minor.max(0),
            credit_note_ref: format!("cn_tax_{}", &order_id.simple().to_string()[..16]),
            rounding_mode: RoundingMode::HalfUp,
        });
    }
    let remaining_gross = original_gross_minor
        .saturating_sub(already_refunded_gross_minor)
        .max(0);
    let remaining_tax = original_tax_minor
        .saturating_sub(already_refunded_tax_minor)
        .max(0);

    let refund_tax_minor = if original_tax_minor == 0 || remaining_tax == 0 {
        0
    } else if requested_refund_gross_minor >= remaining_gross {
        remaining_tax
    } else {
        let tax_money = Money::new(original_tax_minor, currency)?;
        let prorated = tax_money.apply_rational(
            u64::try_from(requested_refund_gross_minor)
                .map_err(|_| DomainError::ArithmeticOverflow)?,
            u64::try_from(original_gross_minor).map_err(|_| DomainError::ArithmeticOverflow)?,
            RoundingMode::HalfUp,
        )?;
        prorated.amount_minor().min(remaining_tax)
    };

    let refund_net_minor = requested_refund_gross_minor
        .checked_sub(refund_tax_minor)
        .ok_or(DomainError::ArithmeticOverflow)?;
    let new_remaining_tax = remaining_tax
        .checked_sub(refund_tax_minor)
        .ok_or(DomainError::ArithmeticOverflow)?;

    let mut hasher = Sha256::new();
    hasher.update(order_id.as_bytes());
    hasher.update(currency.as_str().as_bytes());
    hasher.update(already_refunded_gross_minor.to_be_bytes());
    hasher.update(requested_refund_gross_minor.to_be_bytes());
    hasher.update(refund_tax_minor.to_be_bytes());
    let digest = hex::encode(hasher.finalize());

    Ok(RefundTaxAllocation {
        refund_tax_minor,
        refund_net_minor,
        remaining_tax_minor: new_remaining_tax,
        credit_note_ref: format!("cn_tax_{}", &digest[..20]),
        rounding_mode: RoundingMode::HalfUp,
    })
}

/// Provider-independent payment adapter interface (Section 4.2).
pub trait PaymentProviderAdapter: Send + Sync {
    fn provider(&self) -> PaymentProvider;
    fn descriptor(&self) -> PaymentProviderDescriptor;
    fn supports_payment_method(&self, method: PaymentMethodType) -> bool;
    fn supports_capture_method(&self, capture: CaptureMethod) -> bool;
    fn validate_transaction(
        &self,
        amount: Money,
        destination_country: Option<&str>,
        payment_method: PaymentMethodType,
        capture_method: CaptureMethod,
    ) -> Result<EncodedWireAmount, DomainError> {
        if !self.supports_payment_method(payment_method) {
            return Err(DomainError::Validation {
                code: "PROVIDER_UNSUPPORTED_PAYMENT_METHOD",
                message: format!(
                    "Payment provider '{}' does not support payment method '{}'",
                    self.provider().as_str(),
                    payment_method.as_str()
                ),
            });
        }
        if !self.supports_capture_method(capture_method) {
            return Err(DomainError::Validation {
                code: "PROVIDER_UNSUPPORTED_CAPTURE_METHOD",
                message: format!(
                    "Payment provider '{}' does not support capture method '{}'",
                    self.provider().as_str(),
                    capture_method.as_str()
                ),
            });
        }
        let _ = validate_payment_intent_for_provider(self.provider(), amount, destination_country)?;
        encode_provider_wire_amount(self.provider(), amount)
    }
    fn health_check(&self) -> PaymentProviderHealthStatus;
}

pub struct StripeV1Adapter;
pub struct ManualV1Adapter;
pub struct VnpayV1Adapter;

impl PaymentProviderAdapter for StripeV1Adapter {
    fn provider(&self) -> PaymentProvider {
        PaymentProvider::StripeV1
    }

    fn descriptor(&self) -> PaymentProviderDescriptor {
        PaymentProviderDescriptor {
            provider_id: PaymentProvider::StripeV1.as_str().to_string(),
            display_name: "Stripe (stripe_v1)".to_string(),
            capability_version: PAYMENT_CAPABILITY_VERSION.to_string(),
            default_lifecycle_state: PaymentProviderLifecycleState::TestOnly,
            supported_countries: STRIPE_V1_CAPABILITIES
                .supported_countries
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            account_country_restrictions: STRIPE_V1_CAPABILITIES
                .supported_countries
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            supported_presentment_currencies: STRIPE_V1_CAPABILITIES
                .currency_capabilities
                .iter()
                .map(|c| c.currency.as_str().to_string())
                .collect(),
            supports_all_active_iso_currencies: false,
            supported_payment_methods: vec![
                PaymentMethodType::Card,
                PaymentMethodType::Wallet,
                PaymentMethodType::LocalApm,
            ],
            supported_capture_methods: vec![CaptureMethod::Automatic, CaptureMethod::Manual],
            supports_refunds: true,
            supports_partial_refunds: true,
            supports_disputes: true,
            supports_recurring: true,
            wire_encoding_note: "Standard minor units for 2-decimal currencies; direct integers for 0-decimal (JPY/KRW/VND/CLP); exact multiples of 10 for 3-decimal (BHD/KWD/OMR/JOD/TND).".to_string(),
            catalog_scope_note: "43 currencies represent FERQORA's currently vetted stripe_v1 adapter allowlist — NOT Stripe's full 135+ presentment currency catalog. Account-country and payout settlement availability remain subject to merchant Stripe account configuration.".to_string(),
        }
    }

    fn supports_payment_method(&self, method: PaymentMethodType) -> bool {
        matches!(
            method,
            PaymentMethodType::Card | PaymentMethodType::Wallet | PaymentMethodType::LocalApm
        )
    }

    fn supports_capture_method(&self, _capture: CaptureMethod) -> bool {
        true
    }

    fn health_check(&self) -> PaymentProviderHealthStatus {
        PaymentProviderHealthStatus::Healthy
    }
}

impl PaymentProviderAdapter for ManualV1Adapter {
    fn provider(&self) -> PaymentProvider {
        PaymentProvider::ManualV1
    }

    fn descriptor(&self) -> PaymentProviderDescriptor {
        PaymentProviderDescriptor {
            provider_id: PaymentProvider::ManualV1.as_str().to_string(),
            display_name: "Manual / Offline Settlement (manual_v1)".to_string(),
            capability_version: PAYMENT_CAPABILITY_VERSION.to_string(),
            default_lifecycle_state: PaymentProviderLifecycleState::TestOnly,
            supported_countries: vec![],
            account_country_restrictions: vec![],
            supported_presentment_currencies: vec![],
            supports_all_active_iso_currencies: true,
            supported_payment_methods: vec![
                PaymentMethodType::ManualOffline,
                PaymentMethodType::BankTransfer,
            ],
            supported_capture_methods: vec![CaptureMethod::Manual],
            supports_refunds: true,
            supports_partial_refunds: true,
            supports_disputes: false,
            supports_recurring: false,
            wire_encoding_note: "Offline exact ISO 4217 minor units; no external gateway wire call.".to_string(),
            catalog_scope_note: "Supports all 155 active ISO 4217 currencies offline subject to country-readiness and market-access policy.".to_string(),
        }
    }

    fn supports_payment_method(&self, method: PaymentMethodType) -> bool {
        matches!(
            method,
            PaymentMethodType::ManualOffline | PaymentMethodType::BankTransfer
        )
    }

    fn supports_capture_method(&self, capture: CaptureMethod) -> bool {
        capture == CaptureMethod::Manual
    }

    fn health_check(&self) -> PaymentProviderHealthStatus {
        PaymentProviderHealthStatus::Healthy
    }
}

impl PaymentProviderAdapter for VnpayV1Adapter {
    fn provider(&self) -> PaymentProvider {
        PaymentProvider::VnpayV1
    }

    fn descriptor(&self) -> PaymentProviderDescriptor {
        PaymentProviderDescriptor {
            provider_id: PaymentProvider::VnpayV1.as_str().to_string(),
            display_name: "VNPay (vnpay_v1)".to_string(),
            capability_version: PAYMENT_CAPABILITY_VERSION.to_string(),
            default_lifecycle_state: PaymentProviderLifecycleState::Unconfigured,
            supported_countries: VNPAY_V1_CAPABILITIES
                .supported_countries
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            account_country_restrictions: vec!["VN".to_string()],
            supported_presentment_currencies: vec!["VND".to_string()],
            supports_all_active_iso_currencies: false,
            supported_payment_methods: vec![
                PaymentMethodType::LocalApm,
                PaymentMethodType::BankTransfer,
                PaymentMethodType::Wallet,
            ],
            supported_capture_methods: vec![CaptureMethod::Automatic],
            supports_refunds: false,
            supports_partial_refunds: false,
            supports_disputes: false,
            supports_recurring: false,
            wire_encoding_note: "VND minor_units = 0 internally; VNPay wire protocol encodes vnp_Amount = internal_vnd * 100.".to_string(),
            catalog_scope_note: "Restricted Vietnam-domestic VND gateway adapter; requires Vietnamese merchant account and explicit production authorization.".to_string(),
        }
    }

    fn supports_payment_method(&self, method: PaymentMethodType) -> bool {
        matches!(
            method,
            PaymentMethodType::LocalApm
                | PaymentMethodType::BankTransfer
                | PaymentMethodType::Wallet
        )
    }

    fn supports_capture_method(&self, capture: CaptureMethod) -> bool {
        capture == CaptureMethod::Automatic
    }

    fn health_check(&self) -> PaymentProviderHealthStatus {
        PaymentProviderHealthStatus::Unknown
    }
}

#[must_use]
pub fn payment_provider_adapter(provider: PaymentProvider) -> Box<dyn PaymentProviderAdapter> {
    match provider {
        PaymentProvider::StripeV1 => Box::new(StripeV1Adapter),
        PaymentProvider::ManualV1 => Box::new(ManualV1Adapter),
        PaymentProvider::VnpayV1 => Box::new(VnpayV1Adapter),
    }
}

#[must_use]
pub fn all_payment_provider_descriptors() -> Vec<PaymentProviderDescriptor> {
    vec![
        StripeV1Adapter.descriptor(),
        ManualV1Adapter.descriptor(),
        VnpayV1Adapter.descriptor(),
    ]
}

// =============================================================================
// 4. PAYMENT PROVIDER ACTIVATION GOVERNANCE & PG REPOSITORY (SECTION 4.5)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentProviderConfigView {
    pub id: Uuid,
    pub store_id: Uuid,
    pub provider_id: String,
    pub lifecycle_state: PaymentProviderLifecycleState,
    pub account_reference: Option<String>,
    pub account_country_code: Option<String>,
    pub settlement_currency: Option<String>,
    pub enabled_payment_methods: Vec<String>,
    pub allowed_countries: Vec<String>,
    pub capture_method: CaptureMethod,
    pub capability_version: String,
    pub health_status: PaymentProviderHealthStatus,
    pub has_credentials: bool,
    pub owner_authorization_ref: Option<String>,
    pub external_verification_ref: Option<String>,
    pub test_evidence_ref: Option<String>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertPaymentProviderConfigInput {
    pub provider_id: String,
    pub lifecycle_state: String,
    pub account_reference: Option<String>,
    pub account_country_code: Option<String>,
    pub settlement_currency: Option<String>,
    pub enabled_payment_methods: Vec<String>,
    pub allowed_countries: Vec<String>,
    pub capture_method: Option<String>,
    pub health_status: Option<String>,
    /// Optional plaintext JSON/token secret; immediately AEAD-encrypted (`FQMF2`) before DB storage.
    pub credentials_secret: Option<String>,
    pub owner_authorization_ref: Option<String>,
    pub external_verification_ref: Option<String>,
    pub test_evidence_ref: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedCheckoutPaymentPlan {
    pub provider: PaymentProvider,
    pub capability_version: String,
    pub capture_method: CaptureMethod,
    pub payment_method: PaymentMethodType,
    pub wire_amount: EncodedWireAmount,
    pub presentment_settlement: PresentmentSettlementContext,
}

/// Validates production activation prerequisites for a payment provider (Section 4.5).
#[allow(clippy::too_many_arguments)]
pub fn validate_payment_provider_production_activation(
    provider: PaymentProvider,
    state: PaymentProviderLifecycleState,
    account_reference: Option<&str>,
    account_country_code: Option<&str>,
    allowed_countries: &[String],
    enabled_payment_methods: &[String],
    has_credentials: bool,
    owner_authorization_ref: Option<&str>,
    external_verification_ref: Option<&str>,
    test_evidence_ref: Option<&str>,
) -> Result<(), DomainError> {
    if state != PaymentProviderLifecycleState::Active {
        return Ok(());
    }
    let has_owner = owner_authorization_ref
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let has_ext = external_verification_ref
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let has_test = test_evidence_ref
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let has_acct = account_reference
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let has_acct_cc = account_country_code
        .map(str::trim)
        .is_some_and(|s| s.len() == 2);

    if !has_owner || !has_ext || !has_test {
        return Err(DomainError::Forbidden {
            code: "PAYMENT_PROVIDER_ACTIVATION_NOT_AUTHORIZED",
            message: format!(
                "Activating payment provider '{}' for production requires owner_authorization_ref, external_verification_ref, and test_evidence_ref",
                provider.as_str()
            ),
        });
    }
    if provider != PaymentProvider::ManualV1 && (!has_credentials || !has_acct || !has_acct_cc) {
        return Err(DomainError::Forbidden {
            code: "PAYMENT_PROVIDER_ACTIVATION_NOT_AUTHORIZED",
            message: format!(
                "Activating external payment provider '{}' requires account_reference, account_country_code, and encrypted credentials",
                provider.as_str()
            ),
        });
    }
    if allowed_countries.is_empty() || enabled_payment_methods.is_empty() {
        return Err(DomainError::Validation {
            code: "PAYMENT_PROVIDER_CAPABILITY_INCOMPLETE",
            message: "Active payment provider must declare at least one allowed_country and one enabled_payment_method".to_string(),
        });
    }
    Ok(())
}

pub struct PgPaymentProviderGovernanceRepository;

impl PgPaymentProviderGovernanceRepository {
    fn map_row(r: &sqlx::postgres::PgRow) -> Result<PaymentProviderConfigView, DomainError> {
        let state_raw: String = r.try_get("lifecycle_state")?;
        let cap_raw: String = r.try_get("capture_method")?;
        let health_raw: String = r.try_get("health_status")?;
        let acct_cc: Option<String> = r.try_get("account_country_code")?;
        let settle_ccy: Option<String> = r.try_get("settlement_currency")?;
        let enc: Option<String> = r.try_get("encrypted_credentials_b64")?;
        Ok(PaymentProviderConfigView {
            id: r.try_get("id")?,
            store_id: r.try_get("store_id")?,
            provider_id: r.try_get("provider_id")?,
            lifecycle_state: PaymentProviderLifecycleState::from_str(&state_raw)?,
            account_reference: r.try_get("account_reference")?,
            account_country_code: acct_cc.map(|s| s.trim().to_string()),
            settlement_currency: settle_ccy.map(|s| s.trim().to_string()),
            enabled_payment_methods: r.try_get("enabled_payment_methods")?,
            allowed_countries: r.try_get("allowed_countries")?,
            capture_method: CaptureMethod::from_str(&cap_raw)?,
            capability_version: r.try_get("capability_version")?,
            health_status: PaymentProviderHealthStatus::from_str(&health_raw)?,
            has_credentials: enc.as_deref().is_some_and(|s| !s.trim().is_empty()),
            owner_authorization_ref: r.try_get("owner_authorization_ref")?,
            external_verification_ref: r.try_get("external_verification_ref")?,
            test_evidence_ref: r.try_get("test_evidence_ref")?,
            updated_at: r.try_get("updated_at")?,
        })
    }

    pub async fn list_provider_configs(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<Vec<PaymentProviderConfigView>, DomainError> {
        let rows = sqlx::query(
            r#"
            SELECT id, store_id, provider_id, lifecycle_state, account_reference,
                   account_country_code, settlement_currency, enabled_payment_methods,
                   allowed_countries, capture_method, capability_version, health_status,
                   encrypted_credentials_b64, owner_authorization_ref,
                   external_verification_ref, test_evidence_ref, updated_at
              FROM payment_provider_configs
             WHERE store_id = $1
             ORDER BY provider_id ASC
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .fetch_all(pool)
        .await?;

        rows.iter().map(Self::map_row).collect()
    }

    pub async fn get_provider_config_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        store_id: Uuid,
        provider: PaymentProvider,
    ) -> Result<Option<PaymentProviderConfigView>, DomainError> {
        let row = sqlx::query(
            r#"
            SELECT id, store_id, provider_id, lifecycle_state, account_reference,
                   account_country_code, settlement_currency, enabled_payment_methods,
                   allowed_countries, capture_method, capability_version, health_status,
                   encrypted_credentials_b64, owner_authorization_ref,
                   external_verification_ref, test_evidence_ref, updated_at
              FROM payment_provider_configs
             WHERE store_id = $1 AND provider_id = $2
            "#,
        )
        .bind(store_id)
        .bind(provider.as_str())
        .fetch_optional(&mut **tx)
        .await?;

        row.as_ref().map(Self::map_row).transpose()
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_provider_config(
        pool: &PgPool,
        scope: StoreScopeGuard,
        master_key: &[u8],
        master_key_version: u16,
        actor_id: UserId,
        request_id: RequestId,
        input: &UpsertPaymentProviderConfigInput,
    ) -> Result<PaymentProviderConfigView, DomainError> {
        let provider = PaymentProvider::from_str(&input.provider_id)?;
        let adapter = payment_provider_adapter(provider);
        let descriptor = adapter.descriptor();
        let state = PaymentProviderLifecycleState::from_str(&input.lifecycle_state)?;

        let capture_method = input
            .capture_method
            .as_deref()
            .map(CaptureMethod::from_str)
            .transpose()?
            .unwrap_or(match provider {
                PaymentProvider::ManualV1 => CaptureMethod::Manual,
                PaymentProvider::StripeV1 | PaymentProvider::VnpayV1 => CaptureMethod::Automatic,
            });
        if !adapter.supports_capture_method(capture_method) {
            return Err(DomainError::Validation {
                code: "PROVIDER_UNSUPPORTED_CAPTURE_METHOD",
                message: format!(
                    "Provider '{}' does not support capture_method '{}'",
                    provider.as_str(),
                    capture_method.as_str()
                ),
            });
        }

        let mut methods = Vec::with_capacity(input.enabled_payment_methods.len());
        for raw_m in &input.enabled_payment_methods {
            let parsed = PaymentMethodType::from_str(raw_m)?;
            if !adapter.supports_payment_method(parsed) {
                return Err(DomainError::Validation {
                    code: "PROVIDER_UNSUPPORTED_PAYMENT_METHOD",
                    message: format!(
                        "Provider '{}' does not support payment method '{}'",
                        provider.as_str(),
                        parsed.as_str()
                    ),
                });
            }
            methods.push(parsed.as_str().to_string());
        }

        let acct_cc = input
            .account_country_code
            .as_deref()
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| !c.is_empty());
        if let Some(ref cc) = acct_cc {
            if !descriptor.account_country_restrictions.is_empty()
                && !descriptor.account_country_restrictions.contains(cc)
            {
                return Err(DomainError::Validation {
                    code: "PROVIDER_ACCOUNT_COUNTRY_UNSUPPORTED",
                    message: format!(
                        "Provider '{}' does not support merchant account country '{cc}'",
                        provider.as_str()
                    ),
                });
            }
        }

        let settle_ccy = input
            .settlement_currency
            .as_deref()
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| !c.is_empty());
        if let Some(ref ccy) = settle_ccy {
            let _ = CurrencyCode::from_str(ccy)?;
        }

        let allowed_countries: Vec<String> = input
            .allowed_countries
            .iter()
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| c.len() == 2)
            .collect();

        let health = input
            .health_status
            .as_deref()
            .map(PaymentProviderHealthStatus::from_str)
            .transpose()?
            .unwrap_or(PaymentProviderHealthStatus::Healthy);

        let mut tx = pool.begin().await?;
        let existing =
            Self::get_provider_config_in_tx(&mut tx, scope.store_id().as_uuid(), provider).await?;
        let config_id = existing.as_ref().map_or_else(Uuid::new_v4, |e| e.id);
        let encrypted_creds: Option<String> = if let Some(ref raw_secret) = input.credentials_secret
        {
            let trimmed = raw_secret.trim();
            if trimmed.is_empty() {
                None
            } else {
                let raw_bytes = encrypt_secret_aead_fqmf2(
                    master_key,
                    SecretAeadContext {
                        purpose: AEAD_PURPOSE_PROVIDER_CREDENTIALS,
                        key_version: master_key_version,
                        owner_id: scope.store_id().as_uuid(),
                        subject_id: config_id,
                    },
                    trimmed.as_bytes(),
                )?;
                Some(hex::encode(raw_bytes))
            }
        } else {
            None
        };
        let has_creds =
            encrypted_creds.is_some() || existing.as_ref().is_some_and(|e| e.has_credentials);

        validate_payment_provider_production_activation(
            provider,
            state,
            input.account_reference.as_deref(),
            acct_cc.as_deref(),
            &allowed_countries,
            &methods,
            has_creds,
            input.owner_authorization_ref.as_deref(),
            input.external_verification_ref.as_deref(),
            input.test_evidence_ref.as_deref(),
        )?;

        let row = sqlx::query(
            r#"
            INSERT INTO payment_provider_configs (
                id, store_id, provider_id, lifecycle_state, account_reference,
                account_country_code, settlement_currency, enabled_payment_methods,
                allowed_countries, capture_method, capability_version, health_status,
                encrypted_credentials_b64, owner_authorization_ref,
                external_verification_ref, test_evidence_ref, updated_by
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
            ON CONFLICT (store_id, provider_id)
            DO UPDATE SET
                lifecycle_state = EXCLUDED.lifecycle_state,
                account_reference = EXCLUDED.account_reference,
                account_country_code = EXCLUDED.account_country_code,
                settlement_currency = EXCLUDED.settlement_currency,
                enabled_payment_methods = EXCLUDED.enabled_payment_methods,
                allowed_countries = EXCLUDED.allowed_countries,
                capture_method = EXCLUDED.capture_method,
                capability_version = EXCLUDED.capability_version,
                health_status = EXCLUDED.health_status,
                encrypted_credentials_b64 = COALESCE(EXCLUDED.encrypted_credentials_b64, payment_provider_configs.encrypted_credentials_b64),
                owner_authorization_ref = EXCLUDED.owner_authorization_ref,
                external_verification_ref = EXCLUDED.external_verification_ref,
                test_evidence_ref = EXCLUDED.test_evidence_ref,
                updated_by = EXCLUDED.updated_by,
                updated_at = now()
            RETURNING id, store_id, provider_id, lifecycle_state, account_reference,
                      account_country_code, settlement_currency, enabled_payment_methods,
                      allowed_countries, capture_method, capability_version, health_status,
                      encrypted_credentials_b64, owner_authorization_ref,
                      external_verification_ref, test_evidence_ref, updated_at
            "#,
        )
        .bind(config_id)
        .bind(scope.store_id().as_uuid())
        .bind(provider.as_str())
        .bind(state.as_str())
        .bind(input.account_reference.as_deref())
        .bind(acct_cc.as_deref())
        .bind(settle_ccy.as_deref())
        .bind(&methods)
        .bind(&allowed_countries)
        .bind(capture_method.as_str())
        .bind(PAYMENT_CAPABILITY_VERSION)
        .bind(health.as_str())
        .bind(encrypted_creds.as_deref())
        .bind(input.owner_authorization_ref.as_deref())
        .bind(input.external_verification_ref.as_deref())
        .bind(input.test_evidence_ref.as_deref())
        .bind(actor_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;

        let view = Self::map_row(&row)?;
        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "payment.provider_config.upserted".to_string(),
                target_type: "payment_provider_config".to_string(),
                target_id: view.id.to_string(),
                request_id,
                ip_hash: None,
                // Zero secrets in audit metadata
                metadata: serde_json::json!({
                    "provider_id": view.provider_id,
                    "lifecycle_state": view.lifecycle_state.as_str(),
                    "account_country_code": view.account_country_code,
                    "settlement_currency": view.settlement_currency,
                    "capture_method": view.capture_method.as_str(),
                    "has_credentials": view.has_credentials,
                }),
            },
        )
        .await?;
        tx.commit().await?;
        Ok(view)
    }

    /// Checkout Step 9: Validates provider capability, merchant account governance,
    /// country/currency/method compatibility, wire encoding, and presentment/settlement
    /// separation BEFORE any `PaymentIntent` is created.
    #[allow(clippy::too_many_arguments)]
    pub async fn validate_checkout_provider_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        store_id: Uuid,
        provider: PaymentProvider,
        destination_country: Option<&str>,
        presentment_amount: Money,
        requested_method: Option<PaymentMethodType>,
        is_production: bool,
    ) -> Result<ValidatedCheckoutPaymentPlan, DomainError> {
        let adapter = payment_provider_adapter(provider);
        let default_method = match provider {
            PaymentProvider::StripeV1 => PaymentMethodType::Card,
            PaymentProvider::ManualV1 => PaymentMethodType::ManualOffline,
            PaymentProvider::VnpayV1 => PaymentMethodType::LocalApm,
        };
        let payment_method = requested_method.unwrap_or(default_method);
        let cfg_opt = Self::get_provider_config_in_tx(tx, store_id, provider).await?;

        let (capture_method, settlement_currency_opt, capability_version) = if let Some(cfg) =
            cfg_opt
        {
            match cfg.lifecycle_state {
                PaymentProviderLifecycleState::Active => {}
                PaymentProviderLifecycleState::TestOnly => {
                    if is_production {
                        return Err(DomainError::Forbidden {
                            code: "PAYMENT_PROVIDER_TEST_ONLY_IN_PROD",
                            message: format!(
                                "Payment provider '{}' is test_only and cannot run in production",
                                provider.as_str()
                            ),
                        });
                    }
                }
                PaymentProviderLifecycleState::Suspended => {
                    return Err(DomainError::Forbidden {
                        code: "PAYMENT_PROVIDER_SUSPENDED",
                        message: format!("Payment provider '{}' is suspended", provider.as_str()),
                    });
                }
                PaymentProviderLifecycleState::Unconfigured
                | PaymentProviderLifecycleState::PendingReview
                | PaymentProviderLifecycleState::Approved => {
                    return Err(DomainError::Validation {
                        code: "PAYMENT_PROVIDER_NOT_ACTIVATED",
                        message: format!(
                            "Payment provider '{}' has lifecycle_state '{}' and is not ready for checkout",
                            provider.as_str(),
                            cfg.lifecycle_state.as_str()
                        ),
                    });
                }
            }
            if cfg.health_status == PaymentProviderHealthStatus::Unavailable {
                return Err(DomainError::Conflict {
                    code: "PAYMENT_PROVIDER_UNAVAILABLE",
                    message: format!(
                        "Payment provider '{}' is currently unavailable",
                        provider.as_str()
                    ),
                });
            }
            if let Some(dest) = destination_country {
                if !cfg.allowed_countries.is_empty()
                    && !cfg
                        .allowed_countries
                        .iter()
                        .any(|c| c.eq_ignore_ascii_case(dest))
                {
                    return Err(DomainError::Validation {
                        code: "PROVIDER_COUNTRY_NOT_ENABLED_FOR_MERCHANT",
                        message: format!(
                            "Merchant configuration for '{}' does not enable country '{dest}'",
                            provider.as_str()
                        ),
                    });
                }
            }
            if !cfg.enabled_payment_methods.is_empty()
                && !cfg
                    .enabled_payment_methods
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(payment_method.as_str()))
            {
                return Err(DomainError::Validation {
                    code: "PROVIDER_METHOD_NOT_ENABLED_FOR_MERCHANT",
                    message: format!(
                        "Payment method '{}' is not enabled on merchant config for '{}'",
                        payment_method.as_str(),
                        provider.as_str()
                    ),
                });
            }
            let settle_ccy = cfg
                .settlement_currency
                .as_deref()
                .map(CurrencyCode::from_str)
                .transpose()?;
            (cfg.capture_method, settle_ccy, cfg.capability_version)
        } else {
            if is_production && provider != PaymentProvider::ManualV1 {
                return Err(DomainError::Validation {
                    code: "PAYMENT_PROVIDER_NOT_ACTIVATED",
                    message: format!(
                        "External payment provider '{}' must be explicitly activated before production checkout",
                        provider.as_str()
                    ),
                });
            }
            let default_cap = match provider {
                PaymentProvider::ManualV1 => CaptureMethod::Manual,
                PaymentProvider::StripeV1 | PaymentProvider::VnpayV1 => CaptureMethod::Automatic,
            };
            (default_cap, None, PAYMENT_CAPABILITY_VERSION.to_string())
        };

        let wire_amount = adapter.validate_transaction(
            presentment_amount,
            destination_country,
            payment_method,
            capture_method,
        )?;
        let presentment_settlement =
            PresentmentSettlementContext::build(presentment_amount, settlement_currency_opt)?;
        presentment_settlement.validate_no_implicit_fx()?;

        Ok(ValidatedCheckoutPaymentPlan {
            provider,
            capability_version,
            capture_method,
            payment_method,
            wire_amount,
            presentment_settlement,
        })
    }
}

// =============================================================================
// 5. UNIT TESTS (SECTION 4 CAPABILITIES, WIRE ENCODING, PRESENTMENT/SETTLEMENT, GOVERNANCE)
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vnpay_wire_encoding_multiplies_vnd_by_100_and_rejects_non_vnd() {
        let vnd = Money::new(250_000, CurrencyCode::VND).unwrap();
        let encoded = encode_provider_wire_amount(PaymentProvider::VnpayV1, vnd).unwrap();
        assert_eq!(encoded.internal_amount_minor, 250_000);
        assert_eq!(encoded.wire_amount, 25_000_000);
        assert_eq!(encoded.encoding, ProviderWireEncoding::VnpayVndTimes100);

        let usd = Money::new(1_000, CurrencyCode::USD).unwrap();
        assert!(encode_provider_wire_amount(PaymentProvider::VnpayV1, usd).is_err());
    }

    #[test]
    fn stripe_adapter_enforces_vetted_43_currency_boundary_and_three_decimal_rule() {
        let adapter = StripeV1Adapter;
        assert_eq!(
            adapter.descriptor().supported_presentment_currencies.len(),
            43
        );

        // Supported 3-decimal multiple of 10 passes
        let ok_bhd = Money::new(2_500, CurrencyCode::BHD).unwrap();
        let enc = adapter
            .validate_transaction(
                ok_bhd,
                Some("US"),
                PaymentMethodType::Card,
                CaptureMethod::Automatic,
            )
            .unwrap();
        assert_eq!(
            enc.encoding,
            ProviderWireEncoding::ThreeDecimalMultipleOfTen
        );

        // 3-decimal non-multiple of 10 fails closed
        let bad_bhd = Money::new(2_505, CurrencyCode::BHD).unwrap();
        assert!(adapter
            .validate_transaction(
                bad_bhd,
                Some("US"),
                PaymentMethodType::Card,
                CaptureMethod::Automatic
            )
            .is_err());

        // Valid ISO 4217 currency outside FERQORA's vetted 43-currency Stripe allowlist (e.g., ISK) fails closed
        let isk = Money::new(10_000, CurrencyCode::ISK).unwrap();
        assert!(adapter
            .validate_transaction(
                isk,
                Some("US"),
                PaymentMethodType::Card,
                CaptureMethod::Automatic
            )
            .is_err());

        // Unsupported payment method for Stripe fails closed
        assert!(adapter
            .validate_transaction(
                Money::new(1_000, CurrencyCode::USD).unwrap(),
                Some("US"),
                PaymentMethodType::ManualOffline,
                CaptureMethod::Automatic
            )
            .is_err());
    }

    #[test]
    fn presentment_and_settlement_separation_prevents_implicit_fx() {
        let eur = Money::new(5_000, CurrencyCode::EUR).unwrap();
        let same = PresentmentSettlementContext::build(eur, Some(CurrencyCode::EUR)).unwrap();
        assert!(!same.fx_conversion_required);
        assert_eq!(same.settlement_amount, Some(eur));
        assert!(same.validate_no_implicit_fx().is_ok());

        let diff = PresentmentSettlementContext::build(eur, Some(CurrencyCode::USD)).unwrap();
        assert!(diff.fx_conversion_required);
        assert_eq!(diff.settlement_amount, None);
        assert!(diff.validate_no_implicit_fx().is_ok());

        // Attempting to populate a settlement_amount in USD when presentment is EUR must fail closed
        let mut forged = diff;
        forged.settlement_amount = Some(Money::new(5_000, CurrencyCode::USD).unwrap());
        let err = forged.validate_no_implicit_fx().unwrap_err();
        assert!(matches!(
            err,
            DomainError::Validation {
                code: "IMPLICIT_FX_CONVERSION_FORBIDDEN",
                ..
            }
        ));
    }

    #[test]
    fn production_activation_requires_explicit_authorizations_and_credentials() {
        let err = validate_payment_provider_production_activation(
            PaymentProvider::StripeV1,
            PaymentProviderLifecycleState::Active,
            Some("acct_123"),
            Some("US"),
            &["US".to_string()],
            &["card".to_string()],
            true,
            None,
            Some("EXT-1"),
            Some("TEST-1"),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            DomainError::Forbidden {
                code: "PAYMENT_PROVIDER_ACTIVATION_NOT_AUTHORIZED",
                ..
            }
        ));

        // Missing credentials for external gateway fails closed even with refs
        let err2 = validate_payment_provider_production_activation(
            PaymentProvider::StripeV1,
            PaymentProviderLifecycleState::Active,
            Some("acct_123"),
            Some("US"),
            &["US".to_string()],
            &["card".to_string()],
            false,
            Some("OWN-1"),
            Some("EXT-1"),
            Some("TEST-1"),
        )
        .unwrap_err();
        assert!(matches!(
            err2,
            DomainError::Forbidden {
                code: "PAYMENT_PROVIDER_ACTIVATION_NOT_AUTHORIZED",
                ..
            }
        ));
    }
}
