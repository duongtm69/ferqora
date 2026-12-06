//! Payment-Provider Capability Boundary (`crates/ferqora-payment/src/capabilities.rs`).
//!
//! Strictly separates **ISO 4217 currency metadata** (`ferqora-foundation`) from
//! **payment-provider capabilities** (`ferqora-payment`):
//! - A currency's presence in the active ISO 4217 commerce registry NEVER implies
//!   that Stripe, VNPay, or any other provider supports settling or charging in it.
//! - Each provider explicitly declares supported currencies, country capability scope,
//!   capture/refund capabilities, minimum/maximum transaction amounts, provider-specific
//!   precision restrictions (e.g. Stripe's multiple-of-10 requirement on 3-decimal currencies
//!   such as `KWD`, `BHD`, `OMR`, `JOD`, `TND`), and operational availability status.
//! - Country lists here represent technical provider capability metadata only; they do
//!   NOT constitute owner authorization or legal activation of commercial transactions in
//!   any jurisdiction (`COUNTRY_ACTIVATION: NOT_AUTHORIZED`, `STRIPE_LIVE: NOT_AUTHORIZED`).

use ferqora_foundation::{CurrencyCode, DomainError, Money};
use serde::{Deserialize, Serialize};

use crate::PaymentProvider;

/// Operational availability status of a payment provider or currency capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderAvailabilityStatus {
    /// Available for configured merchant operations.
    Available,
    /// Restricted to sandbox/test verification only (live mode NOT authorized).
    TestOnly,
    /// Restricted to specific markets/contracts and not globally enabled.
    Restricted,
    /// Unavailable / disabled.
    Unavailable,
}

/// Provider-specific minor-unit precision rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderPrecisionRule {
    /// Provider accepts standard ISO 4217 minor units directly (e.g. cents for `USD`/`EUR`).
    StandardMinorUnit,
    /// Provider accepts unscaled integer units directly matching ISO 4217 `minor_unit = 0`.
    ZeroDecimalDirect,
    /// Provider requires ISO 4217 3-decimal currency minor units to be exact multiples of 10
    /// (last minor-unit digit must be `0`, e.g. Stripe `KWD`/`BHD`/`OMR`/`JOD`/`TND`).
    ThreeDecimalMultipleOfTen,
}

/// Per-currency capability declaration for a specific payment provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CurrencyCapability {
    pub currency: CurrencyCode,
    pub min_amount_minor: i64,
    pub max_amount_minor: Option<i64>,
    pub precision_rule: ProviderPrecisionRule,
    pub availability: ProviderAvailabilityStatus,
}

/// Complete capability contract for a payment provider adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct PaymentProviderCapabilities {
    pub provider: PaymentProvider,
    pub availability: ProviderAvailabilityStatus,
    pub supports_capture: bool,
    pub supports_partial_capture: bool,
    pub supports_refund: bool,
    pub supports_partial_refund: bool,
    /// Technical ISO 3166-1 alpha-2 country capability metadata (NOT commercial activation).
    pub supported_countries: &'static [&'static str],
    /// `true` only for offline/manual settlement where no third-party gateway currency allowlist applies.
    pub supports_all_active_iso_currencies: bool,
    pub currency_capabilities: &'static [CurrencyCapability],
}

/// FERQORA's explicitly vetted `stripe_v1` adapter presentment currency allowlist (43 currencies).
///
/// Important capability boundary distinctions (per official Stripe documentation):
/// - This list represents **FERQORA's currently vetted `stripe_v1` adapter scope**, NOT the full
///   set of 135+ presentment currencies supported by Stripe.
/// - General presentment currency support in Stripe does NOT guarantee availability for every
///   merchant Stripe account country, payment method, or bank settlement currency (Stripe handles
///   presentment vs. settlement currencies per account country and payout bank configuration).
/// - Valid active ISO 4217 currencies omitted here (e.g. `ISK`, `UGX`, `MGA`, `MRU`, `IQD`, `LYD`,
///   `ZWG`) are excluded as a FERQORA adapter limitation until provider-specific amount encoding
///   (such as Stripe's backward-compatible two-decimal `00`-ending encoding for zero-decimal `ISK`/`UGX`
///   or zero-decimal API handling for `MGA`) and account/method eligibility rules are implemented and
///   verified in Test Mode.
///
/// Stripe maximum integer charge limit is 8 digits (`99_999_999`) for standard currencies.
const STRIPE_MAX_8_DIGITS: i64 = 99_999_999;

pub static STRIPE_V1_CURRENCY_CAPABILITIES: &[CurrencyCapability] = &[
    CurrencyCapability {
        currency: CurrencyCode::AED,
        min_amount_minor: 200,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::AUD,
        min_amount_minor: 50,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::BHD,
        min_amount_minor: 200,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::ThreeDecimalMultipleOfTen,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::BRL,
        min_amount_minor: 50,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::CAD,
        min_amount_minor: 50,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::CHF,
        min_amount_minor: 50,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::CLP,
        min_amount_minor: 500,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::ZeroDecimalDirect,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::CNY,
        min_amount_minor: 400,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::CZK,
        min_amount_minor: 1_500,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::DKK,
        min_amount_minor: 250,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::EUR,
        min_amount_minor: 50,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::GBP,
        min_amount_minor: 30,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::HKD,
        min_amount_minor: 400,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::HUF,
        min_amount_minor: 17_500,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::IDR,
        min_amount_minor: 750_000,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::ILS,
        min_amount_minor: 200,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::INR,
        min_amount_minor: 50,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::JOD,
        min_amount_minor: 350,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::ThreeDecimalMultipleOfTen,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::JPY,
        min_amount_minor: 50,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::ZeroDecimalDirect,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::KRW,
        min_amount_minor: 600,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::ZeroDecimalDirect,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::KWD,
        min_amount_minor: 150,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::ThreeDecimalMultipleOfTen,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::MXN,
        min_amount_minor: 1_000,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::MYR,
        min_amount_minor: 200,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::NOK,
        min_amount_minor: 300,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::NZD,
        min_amount_minor: 50,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::OMR,
        min_amount_minor: 200,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::ThreeDecimalMultipleOfTen,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::PHP,
        min_amount_minor: 3_000,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::PLN,
        min_amount_minor: 200,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::QAR,
        min_amount_minor: 200,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::RON,
        min_amount_minor: 200,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::SAR,
        min_amount_minor: 200,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::SEK,
        min_amount_minor: 300,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::SGD,
        min_amount_minor: 50,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::THB,
        min_amount_minor: 1_000,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::TND,
        min_amount_minor: 1_500,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::ThreeDecimalMultipleOfTen,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::TRY,
        min_amount_minor: 1_500,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::TWD,
        min_amount_minor: 1_500,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::USD,
        min_amount_minor: 50,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::VND,
        min_amount_minor: 12_000,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::ZeroDecimalDirect,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::XAF,
        min_amount_minor: 300,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::ZeroDecimalDirect,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::XOF,
        min_amount_minor: 300,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::ZeroDecimalDirect,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::XPF,
        min_amount_minor: 60,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::ZeroDecimalDirect,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
    CurrencyCapability {
        currency: CurrencyCode::ZAR,
        min_amount_minor: 1_000,
        max_amount_minor: Some(STRIPE_MAX_8_DIGITS),
        precision_rule: ProviderPrecisionRule::StandardMinorUnit,
        availability: ProviderAvailabilityStatus::TestOnly,
    },
];

pub static VNPAY_V1_CURRENCY_CAPABILITIES: &[CurrencyCapability] = &[CurrencyCapability {
    currency: CurrencyCode::VND,
    min_amount_minor: 1_000,
    max_amount_minor: Some(999_999_999),
    precision_rule: ProviderPrecisionRule::ZeroDecimalDirect,
    availability: ProviderAvailabilityStatus::Restricted,
}];

static STRIPE_SUPPORTED_COUNTRIES: &[&str] = &[
    "AE", "AT", "AU", "BE", "BG", "BR", "CA", "CH", "CY", "CZ", "DE", "DK", "EE", "ES", "FI", "FR",
    "GB", "GI", "GR", "HK", "HR", "HU", "IE", "IN", "IT", "JP", "LI", "LT", "LU", "LV", "MT", "MX",
    "MY", "NL", "NO", "NZ", "PL", "PT", "RO", "SE", "SG", "SI", "SK", "TH", "US",
];

static VNPAY_SUPPORTED_COUNTRIES: &[&str] = &["VN"];

pub static STRIPE_V1_CAPABILITIES: PaymentProviderCapabilities = PaymentProviderCapabilities {
    provider: PaymentProvider::StripeV1,
    availability: ProviderAvailabilityStatus::TestOnly,
    supports_capture: true,
    supports_partial_capture: true,
    supports_refund: true,
    supports_partial_refund: true,
    supported_countries: STRIPE_SUPPORTED_COUNTRIES,
    supports_all_active_iso_currencies: false,
    currency_capabilities: STRIPE_V1_CURRENCY_CAPABILITIES,
};

pub static MANUAL_V1_CAPABILITIES: PaymentProviderCapabilities = PaymentProviderCapabilities {
    provider: PaymentProvider::ManualV1,
    availability: ProviderAvailabilityStatus::Available,
    supports_capture: true,
    supports_partial_capture: false,
    supports_refund: true,
    supports_partial_refund: true,
    supported_countries: &[],
    supports_all_active_iso_currencies: true,
    currency_capabilities: &[],
};

pub static VNPAY_V1_CAPABILITIES: PaymentProviderCapabilities = PaymentProviderCapabilities {
    provider: PaymentProvider::VnpayV1,
    availability: ProviderAvailabilityStatus::Restricted,
    supports_capture: false,
    supports_partial_capture: false,
    supports_refund: false,
    supports_partial_refund: false,
    supported_countries: VNPAY_SUPPORTED_COUNTRIES,
    supports_all_active_iso_currencies: false,
    currency_capabilities: VNPAY_V1_CURRENCY_CAPABILITIES,
};

impl PaymentProvider {
    /// Returns the static capability profile for this payment provider.
    #[must_use]
    pub const fn capabilities(self) -> &'static PaymentProviderCapabilities {
        match self {
            Self::StripeV1 => &STRIPE_V1_CAPABILITIES,
            Self::ManualV1 => &MANUAL_V1_CAPABILITIES,
            Self::VnpayV1 => &VNPAY_V1_CAPABILITIES,
        }
    }
}

impl PaymentProviderCapabilities {
    /// Returns the capability record for `currency`, if supported by this provider.
    #[must_use]
    pub fn currency_capability(&self, currency: CurrencyCode) -> Option<CurrencyCapability> {
        if self.supports_all_active_iso_currencies {
            let precision_rule = if currency.minor_units() == 0 {
                ProviderPrecisionRule::ZeroDecimalDirect
            } else {
                ProviderPrecisionRule::StandardMinorUnit
            };
            return Some(CurrencyCapability {
                currency,
                min_amount_minor: 1,
                max_amount_minor: None,
                precision_rule,
                availability: self.availability,
            });
        }
        self.currency_capabilities
            .iter()
            .copied()
            .find(|c| c.currency == currency)
    }

    #[must_use]
    pub fn supports_currency(&self, currency: CurrencyCode) -> bool {
        self.currency_capability(currency)
            .is_some_and(|c| c.availability != ProviderAvailabilityStatus::Unavailable)
    }

    #[must_use]
    pub fn supports_country(&self, country_code: &str) -> bool {
        if self.supported_countries.is_empty() && self.supports_all_active_iso_currencies {
            return true;
        }
        self.supported_countries.contains(&country_code)
    }

    /// Validates a transaction amount (and optional merchant country code) against this
    /// provider's currency allowlist, minimum/maximum bounds, and precision rules.
    pub fn validate_payment_amount(
        &self,
        amount: Money,
        country_code: Option<&str>,
    ) -> Result<CurrencyCapability, DomainError> {
        if self.availability == ProviderAvailabilityStatus::Unavailable {
            return Err(DomainError::Validation {
                code: "PROVIDER_UNAVAILABLE",
                message: format!(
                    "Payment provider '{}' is unavailable",
                    self.provider.as_str()
                ),
            });
        }

        if let Some(country) = country_code {
            if !self.supports_country(country) {
                return Err(DomainError::Validation {
                    code: "PROVIDER_UNSUPPORTED_COUNTRY",
                    message: format!(
                        "Payment provider '{}' does not declare capability for country '{country}'",
                        self.provider.as_str()
                    ),
                });
            }
        }

        let cap = self
            .currency_capability(amount.currency())
            .filter(|c| c.availability != ProviderAvailabilityStatus::Unavailable)
            .ok_or_else(|| DomainError::Validation {
                code: "PROVIDER_UNSUPPORTED_CURRENCY",
                message: format!(
                    "Payment provider '{}' does not support currency '{}'",
                    self.provider.as_str(),
                    amount.currency().as_str()
                ),
            })?;

        if amount.amount_minor() < cap.min_amount_minor {
            return Err(DomainError::Validation {
                code: "PROVIDER_AMOUNT_BELOW_MINIMUM",
                message: format!(
                    "Amount {} {} is below provider '{}' minimum {} {}",
                    amount.amount_minor(),
                    amount.currency().as_str(),
                    self.provider.as_str(),
                    cap.min_amount_minor,
                    amount.currency().as_str()
                ),
            });
        }

        if let Some(max_minor) = cap.max_amount_minor {
            if amount.amount_minor() > max_minor {
                return Err(DomainError::Validation {
                    code: "PROVIDER_AMOUNT_ABOVE_MAXIMUM",
                    message: format!(
                        "Amount {} {} exceeds provider '{}' maximum {} {}",
                        amount.amount_minor(),
                        amount.currency().as_str(),
                        self.provider.as_str(),
                        max_minor,
                        amount.currency().as_str()
                    ),
                });
            }
        }

        if cap.precision_rule == ProviderPrecisionRule::ThreeDecimalMultipleOfTen
            && amount.amount_minor() % 10 != 0
        {
            return Err(DomainError::Validation {
                code: "PROVIDER_PRECISION_RESTRICTION",
                message: format!(
                    "Payment provider '{}' requires 3-decimal currency '{}' amounts to be exact multiples of 10 minor units (got {})",
                    self.provider.as_str(),
                    amount.currency().as_str(),
                    amount.amount_minor()
                ),
            });
        }

        Ok(cap)
    }
}

/// Validates that `provider` supports charging `amount` under its declared capability contract.
pub fn validate_payment_intent_for_provider(
    provider: PaymentProvider,
    amount: Money,
    country_code: Option<&str>,
) -> Result<CurrencyCapability, DomainError> {
    provider
        .capabilities()
        .validate_payment_amount(amount, country_code)
}
