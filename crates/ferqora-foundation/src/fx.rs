//! Global Foreign-Exchange (FX) & Currency Conversion Foundation (`crates/ferqora-foundation/src/fx.rs`).
//!
//! Implements P5-12F Workstreams A, B, C, D, E, and F (L0 Pure Domain):
//! - Directional `FxCurrencyPair` (`1 BASE = rate QUOTE`; never ambiguous).
//! - Zero-float exact `FxRate` (`scaled_value: i128`, `scale: u8`, `0..=12` decimal places)
//!   with verified exact inverse derivation (`derive_inverse`).
//! - `FxRateType` (`ReferenceRate`, `IndicativeRate`, `ExecutableRate`) — reference and indicative
//!   rates are strictly blocked from authorizing executable transaction quotes.
//! - `FxRateSource` & `FxProviderCapabilities` with `TEST_ONLY` synthetic fixture enforcement and
//!   deterministic freshness/expiry rules (`validate_freshness`).
//! - Exact currency conversion arithmetic (`convert_money_single_leg`, `convert_money_triangulated`)
//!   supporting 0-decimal (`JPY`, `VND`), 2-decimal (`USD`, `EUR`), and 3-decimal (`KWD`, `BHD`)
//!   ISO 4217 currencies with explicit `RoundingMode` and zero `f32`/`f64`.
//! - Transparent `FxSpread` and `FxFee` calculation (never hidden inside base rate or item price).
//! - Immutable-on-acceptance `FxRateQuote`, `FxQuoteStatus` state machine, and cryptographic `FxSnapshot`.

use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{money::div_round_i128_to_i64, CurrencyCode, DomainError, Money, RoundingMode};

/// Maximum decimal places supported for an `FxRate` (`10^12 = 1_000_000_000_000`).
pub const MAX_FX_RATE_SCALE: u8 = 12;

/// Default scale used when deriving an inverse FX rate (`8` decimal places).
pub const DEFAULT_INVERSE_FX_SCALE: u8 = 8;

/// Maximum configurable FX spread in basis points (`2500` bps = `25.00%`).
pub const MAX_FX_SPREAD_BPS: u32 = 2_500;

/// Maximum configurable proportional FX fee in basis points (`2500` bps = `25.00%`).
pub const MAX_FX_FEE_BPS: u32 = 2_500;

fn pow10_i128(exp: u8) -> Result<i128, DomainError> {
    10_i128
        .checked_pow(u32::from(exp))
        .ok_or(DomainError::ArithmeticOverflow)
}

/// Explicit directional currency pair: `1 major unit of base_currency = rate major units of quote_currency`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FxCurrencyPair {
    pub base_currency: CurrencyCode,
    pub quote_currency: CurrencyCode,
}

impl FxCurrencyPair {
    pub fn new(
        base_currency: CurrencyCode,
        quote_currency: CurrencyCode,
    ) -> Result<Self, DomainError> {
        if base_currency == quote_currency {
            return Err(DomainError::Validation {
                code: "FX_IDENTICAL_CURRENCY_PAIR",
                message: format!(
                    "FX currency pair requires distinct base and quote currencies (got {}/{})",
                    base_currency.as_str(),
                    quote_currency.as_str()
                ),
            });
        }
        Ok(Self {
            base_currency,
            quote_currency,
        })
    }

    #[must_use]
    pub const fn inverse(self) -> Self {
        Self {
            base_currency: self.quote_currency,
            quote_currency: self.base_currency,
        }
    }

    #[must_use]
    pub fn code(&self) -> String {
        format!(
            "{}/{}",
            self.base_currency.as_str(),
            self.quote_currency.as_str()
        )
    }
}

/// Classification of an FX rate distinguishing reference/indicative display rates from executable transaction rates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FxRateType {
    ReferenceRate,
    IndicativeRate,
    ExecutableRate,
}

impl FxRateType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReferenceRate => "reference_rate",
            Self::IndicativeRate => "indicative_rate",
            Self::ExecutableRate => "executable_rate",
        }
    }

    #[must_use]
    pub const fn is_executable(self) -> bool {
        matches!(self, Self::ExecutableRate)
    }
}

impl FromStr for FxRateType {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "reference_rate" | "reference" => Ok(Self::ReferenceRate),
            "indicative_rate" | "indicative" => Ok(Self::IndicativeRate),
            "executable_rate" | "executable" => Ok(Self::ExecutableRate),
            other => Err(DomainError::Validation {
                code: "INVALID_FX_RATE_TYPE",
                message: format!(
                    "Unknown FX rate_type '{other}' (expected reference_rate, indicative_rate, or executable_rate)"
                ),
            }),
        }
    }
}

/// Exact zero-float directional exchange rate:
/// `1 major unit of pair.base_currency = (scaled_value / 10^scale) major units of pair.quote_currency`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxRate {
    pub pair: FxCurrencyPair,
    pub scaled_value: i128,
    pub scale: u8,
    pub decimal_str: String,
}

impl FxRate {
    pub fn from_scaled(
        pair: FxCurrencyPair,
        scaled_value: i128,
        scale: u8,
    ) -> Result<Self, DomainError> {
        if scale > MAX_FX_RATE_SCALE {
            return Err(DomainError::Validation {
                code: "FX_RATE_PRECISION_EXCEEDED",
                message: format!(
                    "FX rate scale {scale} exceeds maximum supported scale {MAX_FX_RATE_SCALE}"
                ),
            });
        }
        if scaled_value <= 0 {
            return Err(DomainError::Validation {
                code: "INVALID_FX_RATE",
                message: "FX rate must be strictly positive (> 0)".to_string(),
            });
        }
        let factor = pow10_i128(scale)?;
        let major = scaled_value / factor;
        let frac = scaled_value % factor;
        let decimal_str = if scale == 0 {
            major.to_string()
        } else {
            format!("{}.{:0width$}", major, frac, width = usize::from(scale))
        };
        Ok(Self {
            pair,
            scaled_value,
            scale,
            decimal_str,
        })
    }

    /// Parses an exact ASCII decimal string (e.g. `"0.925"`, `"25450"`, `"149.85"`) into an `FxRate`
    /// without using `f32` or `f64` or silently truncating digits.
    pub fn parse_decimal(pair: FxCurrencyPair, raw: &str) -> Result<Self, DomainError> {
        if raw.is_empty() || raw.trim() != raw {
            return Err(DomainError::Validation {
                code: "INVALID_FX_RATE",
                message: format!("FX rate string must not be empty or contain whitespace: '{raw}'"),
            });
        }
        if raw.starts_with('-') || raw.starts_with('+') {
            return Err(DomainError::Validation {
                code: "INVALID_FX_RATE",
                message: format!("FX rate must be an unsigned positive decimal string: '{raw}'"),
            });
        }
        let mut parts = raw.split('.');
        let whole_str = parts.next().unwrap_or("");
        let frac_opt = parts.next();
        if parts.next().is_some() {
            return Err(DomainError::Validation {
                code: "INVALID_FX_RATE",
                message: format!("FX rate contains multiple decimal points: '{raw}'"),
            });
        }
        if whole_str.is_empty() || !whole_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DomainError::Validation {
                code: "INVALID_FX_RATE",
                message: format!("FX rate whole part must contain ASCII digits: '{raw}'"),
            });
        }
        let frac_str = match frac_opt {
            None => "",
            Some(f) => {
                if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(DomainError::Validation {
                        code: "INVALID_FX_RATE",
                        message: format!(
                            "FX rate fractional part must contain ASCII digits: '{raw}'"
                        ),
                    });
                }
                if f.len() > usize::from(MAX_FX_RATE_SCALE) {
                    return Err(DomainError::Validation {
                        code: "FX_RATE_PRECISION_EXCEEDED",
                        message: format!(
                            "FX rate '{raw}' has {} decimal places, exceeding max {MAX_FX_RATE_SCALE}",
                            f.len()
                        ),
                    });
                }
                f
            }
        };

        let scale = u8::try_from(frac_str.len()).map_err(|_| DomainError::ArithmeticOverflow)?;
        let factor = pow10_i128(scale)?;
        let whole: i128 = whole_str
            .parse::<i128>()
            .map_err(|_| DomainError::ArithmeticOverflow)?;
        let frac: i128 = if frac_str.is_empty() {
            0
        } else {
            frac_str
                .parse::<i128>()
                .map_err(|_| DomainError::ArithmeticOverflow)?
        };
        let scaled = whole
            .checked_mul(factor)
            .and_then(|v| v.checked_add(frac))
            .ok_or(DomainError::ArithmeticOverflow)?;

        Self::from_scaled(pair, scaled, scale)
    }

    /// Derives and verifies the inverse rate (`quote -> base`) at `target_scale` decimal places
    /// using exact integer division and explicit `RoundingMode`.
    pub fn derive_inverse(
        &self,
        target_scale: u8,
        mode: RoundingMode,
    ) -> Result<Self, DomainError> {
        if target_scale > MAX_FX_RATE_SCALE {
            return Err(DomainError::Validation {
                code: "FX_RATE_PRECISION_EXCEEDED",
                message: format!("Inverse target_scale {target_scale} exceeds {MAX_FX_RATE_SCALE}"),
            });
        }
        let total_exp = self
            .scale
            .checked_add(target_scale)
            .ok_or(DomainError::ArithmeticOverflow)?;
        let numerator = pow10_i128(total_exp)?;
        let inv_scaled_i64 = div_round_i128_to_i64(numerator, self.scaled_value, mode)?;
        if inv_scaled_i64 <= 0 {
            return Err(DomainError::Validation {
                code: "FX_INVERSE_UNDERFLOW",
                message: format!(
                    "Derived inverse rate for {} underflowed to 0 at scale {target_scale}",
                    self.pair.code()
                ),
            });
        }
        Self::from_scaled(
            self.pair.inverse(),
            i128::from(inv_scaled_i64),
            target_scale,
        )
    }

    /// Applies an explicit spread in basis points (`0..=2500`) to derive a customer-facing effective rate,
    /// widening `scale` by up to 4 decimal places (`10_000 = 10^4`, capped at `MAX_FX_RATE_SCALE`)
    /// so basis-point spreads on small-unit-rate currencies (e.g. `VND/USD = 0.000040`) are never lost to coarse rounding.
    pub fn apply_spread_bps(
        &self,
        spread_bps: u32,
        mode: RoundingMode,
    ) -> Result<Self, DomainError> {
        if spread_bps > MAX_FX_SPREAD_BPS {
            return Err(DomainError::Validation {
                code: "FX_SPREAD_EXCEEDS_MAX",
                message: format!("FX spread {spread_bps} bps exceeds max {MAX_FX_SPREAD_BPS} bps"),
            });
        }
        if spread_bps == 0 {
            return Ok(self.clone());
        }
        let extra_scale = (MAX_FX_RATE_SCALE.saturating_sub(self.scale)).min(4);
        let target_scale = self.scale + extra_scale;
        let widen_factor = pow10_i128(extra_scale)?;
        let multiplier = 10_000_i128 + i128::from(spread_bps);
        let num = self
            .scaled_value
            .checked_mul(widen_factor)
            .and_then(|v| v.checked_mul(multiplier))
            .ok_or(DomainError::ArithmeticOverflow)?;
        let eff_i64 = div_round_i128_to_i64(num, 10_000, mode)?;
        Self::from_scaled(self.pair, i128::from(eff_i64), target_scale)
    }
}

/// Source identity, timestamps, freshness window, and synthetic provenance for an FX rate observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxRateSource {
    pub provider_code: String,
    pub source_version: String,
    pub rate_type: FxRateType,
    pub provenance_tag: String,
    pub is_synthetic_test_only: bool,
    pub quoted_at: DateTime<Utc>,
    pub effective_from: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl FxRateSource {
    /// Validates provenance and freshness at `now`.
    /// - Rejects synthetic `TEST_ONLY` rates when `is_production_env` is true.
    /// - Requires `provenance_tag == "TEST_ONLY"` whenever `is_synthetic_test_only` is true.
    /// - Enforces `effective_from <= now <= expires_at` and `(now - quoted_at) <= max_freshness_seconds`.
    pub fn validate_freshness(
        &self,
        now: DateTime<Utc>,
        max_freshness_seconds: i64,
        is_production_env: bool,
    ) -> Result<(), DomainError> {
        if self.provider_code.trim().is_empty() || self.source_version.trim().is_empty() {
            return Err(DomainError::Validation {
                code: "INVALID_FX_RATE_SOURCE",
                message: "FX rate source requires non-empty provider_code and source_version"
                    .to_string(),
            });
        }
        if self.is_synthetic_test_only && self.provenance_tag != "TEST_ONLY" {
            return Err(DomainError::Validation {
                code: "FX_SYNTHETIC_PROVENANCE_MISMATCH",
                message: "Synthetic FX rate must carry provenance_tag = 'TEST_ONLY'".to_string(),
            });
        }
        if is_production_env && self.is_synthetic_test_only {
            return Err(DomainError::Forbidden {
                code: "FX_SYNTHETIC_RATE_FORBIDDEN_IN_PROD",
                message: "Synthetic TEST_ONLY FX rates cannot be used in production".to_string(),
            });
        }
        if now < self.effective_from {
            return Err(DomainError::Conflict {
                code: "FX_RATE_NOT_YET_EFFECTIVE",
                message: format!(
                    "FX rate from '{}' is not effective until {}",
                    self.provider_code,
                    self.effective_from.to_rfc3339()
                ),
            });
        }
        if now > self.expires_at {
            return Err(DomainError::Conflict {
                code: "FX_RATE_EXPIRED",
                message: format!(
                    "FX rate from '{}' expired at {}",
                    self.provider_code,
                    self.expires_at.to_rfc3339()
                ),
            });
        }
        let age_secs = (now - self.quoted_at).num_seconds();
        if max_freshness_seconds > 0 && age_secs > max_freshness_seconds {
            return Err(DomainError::Conflict {
                code: "FX_RATE_STALE",
                message: format!(
                    "FX rate from '{}' is stale (age={}s > max={}s)",
                    self.provider_code, age_secs, max_freshness_seconds
                ),
            });
        }
        Ok(())
    }
}

/// Recipient/owner of an explicit FX conversion fee.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FxFeeRecipient {
    None,
    Merchant,
    Platform,
    Provider,
}

impl FxFeeRecipient {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Merchant => "merchant",
            Self::Platform => "platform",
            Self::Provider => "provider",
        }
    }
}

impl FromStr for FxFeeRecipient {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "" => Ok(Self::None),
            "merchant" => Ok(Self::Merchant),
            "platform" => Ok(Self::Platform),
            "provider" => Ok(Self::Provider),
            other => Err(DomainError::Validation {
                code: "INVALID_FX_FEE_RECIPIENT",
                message: format!("Unknown FX fee_recipient '{other}'"),
            }),
        }
    }
}

/// Transparent FX spread configuration (never hidden inside the base rate).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxSpread {
    pub basis_points: u32,
}

impl FxSpread {
    pub fn new(basis_points: u32) -> Result<Self, DomainError> {
        if basis_points > MAX_FX_SPREAD_BPS {
            return Err(DomainError::Validation {
                code: "FX_SPREAD_EXCEEDS_MAX",
                message: format!(
                    "FX spread {basis_points} bps exceeds maximum {MAX_FX_SPREAD_BPS} bps"
                ),
            });
        }
        Ok(Self { basis_points })
    }

    #[must_use]
    pub const fn zero() -> Self {
        Self { basis_points: 0 }
    }
}

/// Transparent FX fee configuration & computed breakdown in the target currency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxFee {
    pub fixed_fee: Money,
    pub proportional_bps: u32,
    pub recipient: FxFeeRecipient,
}

impl FxFee {
    pub fn new(
        fixed_fee: Money,
        proportional_bps: u32,
        recipient: FxFeeRecipient,
    ) -> Result<Self, DomainError> {
        if proportional_bps > MAX_FX_FEE_BPS {
            return Err(DomainError::Validation {
                code: "FX_FEE_EXCEEDS_MAX",
                message: format!(
                    "FX proportional fee {proportional_bps} bps exceeds maximum {MAX_FX_FEE_BPS} bps"
                ),
            });
        }
        Ok(Self {
            fixed_fee,
            proportional_bps,
            recipient,
        })
    }

    #[must_use]
    pub const fn zero(currency: CurrencyCode) -> Self {
        Self {
            fixed_fee: Money::zero(currency),
            proportional_bps: 0,
            recipient: FxFeeRecipient::None,
        }
    }

    /// Computes exact proportional and total fee in `converted_amount.currency()`.
    pub fn evaluate(
        &self,
        converted_amount: Money,
        mode: RoundingMode,
    ) -> Result<(Money, Money), DomainError> {
        if self.fixed_fee.currency() != converted_amount.currency() {
            return Err(DomainError::CurrencyMismatch {
                expected: converted_amount.currency(),
                actual: self.fixed_fee.currency(),
            });
        }
        let prop_minor = if self.proportional_bps == 0 {
            0
        } else {
            let num = i128::from(converted_amount.amount_minor())
                .checked_mul(i128::from(self.proportional_bps))
                .ok_or(DomainError::ArithmeticOverflow)?;
            div_round_i128_to_i64(num, 10_000, mode)?
        };
        let prop_money = Money::new(prop_minor, converted_amount.currency())?;
        let total_fee = self.fixed_fee.checked_add(prop_money)?;
        Ok((prop_money, total_fee))
    }
}

/// One recorded leg of an FX conversion (1 leg for direct conversion; 2 legs for explicit triangulated conversion).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxConversionLeg {
    pub leg_index: u8,
    pub base_currency: CurrencyCode,
    pub quote_currency: CurrencyCode,
    pub rate_decimal_str: String,
    pub scaled_rate: i128,
    pub rate_scale: u8,
    pub provider_code: String,
    pub source_version: String,
    pub rate_timestamp: DateTime<Utc>,
}

/// Complete, auditable result of converting an exact `Money` amount across currencies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxConversion {
    pub pair: FxCurrencyPair,
    pub source_amount: Money,
    pub base_converted_amount: Money,
    pub spread: FxSpread,
    pub spread_amount: Money,
    pub converted_after_spread: Money,
    pub fixed_fee_amount: Money,
    pub proportional_fee_bps: u32,
    pub proportional_fee_amount: Money,
    pub total_fee_amount: Money,
    pub fee_recipient: FxFeeRecipient,
    pub final_target_amount: Money,
    pub base_rate: FxRate,
    pub effective_rate: FxRate,
    pub rounding_mode: RoundingMode,
    pub legs: Vec<FxConversionLeg>,
}

/// Converts `source` (`Money` in `rate.pair.base_currency`) to `rate.pair.quote_currency`
/// using exact integer minor-unit arithmetic:
/// `target_minor = round((source_minor * scaled_rate * 10^T) / (10^S * 10^rate_scale))`
/// where `S = base_currency.minor_units()` (`0`, `2`, or `3`) and `T = quote_currency.minor_units()` (`0`, `2`, or `3`).
pub fn convert_minor_with_rate(
    source: Money,
    rate: &FxRate,
    mode: RoundingMode,
) -> Result<Money, DomainError> {
    if source.currency() != rate.pair.base_currency {
        return Err(DomainError::CurrencyMismatch {
            expected: rate.pair.base_currency,
            actual: source.currency(),
        });
    }
    let src_minor_exp = rate.pair.base_currency.minor_units();
    let dst_minor_exp = rate.pair.quote_currency.minor_units();

    let dst_factor = pow10_i128(dst_minor_exp)?;
    let denom_exp = src_minor_exp
        .checked_add(rate.scale)
        .ok_or(DomainError::ArithmeticOverflow)?;
    let denominator = pow10_i128(denom_exp)?;

    let numerator = i128::from(source.amount_minor())
        .checked_mul(rate.scaled_value)
        .and_then(|v| v.checked_mul(dst_factor))
        .ok_or(DomainError::ArithmeticOverflow)?;

    let target_minor = div_round_i128_to_i64(numerator, denominator, mode)?;
    Money::new(target_minor, rate.pair.quote_currency)
}

/// Performs a single-leg exact currency conversion with transparent spread and fee breakdown.
/// Never mutates `source`.
pub fn convert_money_single_leg(
    source: Money,
    base_rate: &FxRate,
    rate_source: &FxRateSource,
    spread: FxSpread,
    fee: &FxFee,
    mode: RoundingMode,
) -> Result<FxConversion, DomainError> {
    let base_converted = convert_minor_with_rate(source, base_rate, mode)?;
    let effective_rate = base_rate.apply_spread_bps(spread.basis_points, mode)?;
    let converted_after_spread = if spread.basis_points == 0 {
        base_converted
    } else {
        convert_minor_with_rate(source, &effective_rate, mode)?
    };
    let spread_minor =
        (converted_after_spread.amount_minor() - base_converted.amount_minor()).max(0);
    let spread_amount = Money::new(spread_minor, base_rate.pair.quote_currency)?;

    let (prop_fee, total_fee) = fee.evaluate(converted_after_spread, mode)?;
    let final_target = converted_after_spread.checked_add(total_fee)?;

    let leg = FxConversionLeg {
        leg_index: 1,
        base_currency: base_rate.pair.base_currency,
        quote_currency: base_rate.pair.quote_currency,
        rate_decimal_str: base_rate.decimal_str.clone(),
        scaled_rate: base_rate.scaled_value,
        rate_scale: base_rate.scale,
        provider_code: rate_source.provider_code.clone(),
        source_version: rate_source.source_version.clone(),
        rate_timestamp: rate_source.quoted_at,
    };

    Ok(FxConversion {
        pair: base_rate.pair,
        source_amount: source,
        base_converted_amount: base_converted,
        spread,
        spread_amount,
        converted_after_spread,
        fixed_fee_amount: fee.fixed_fee,
        proportional_fee_bps: fee.proportional_bps,
        proportional_fee_amount: prop_fee,
        total_fee_amount: total_fee,
        fee_recipient: fee.recipient,
        final_target_amount: final_target,
        base_rate: base_rate.clone(),
        effective_rate,
        rounding_mode: mode,
        legs: vec![leg],
    })
}

/// Performs an explicit 2-leg triangulated currency conversion (`A -> PIVOT -> B`).
///
/// Rules (Workstream D):
/// - Fails closed with `FX_IMPLICIT_TRIANGULATION_FORBIDDEN` unless `triangulation_enabled` is true.
/// - Requires `leg1.pair.quote_currency == pivot_currency` and `leg2.pair.base_currency == pivot_currency`.
/// - Combines the two exact rates at full intermediate precision (`scale1 + scale2`, normalized to `<= MAX_FX_RATE_SCALE`)
///   so rounding occurs ONCE at the documented final minor-unit boundary rather than compounding intermediate rounding errors.
/// - Records both `FxConversionLeg` entries with their original source rates and timestamps.
#[allow(clippy::too_many_arguments)]
pub fn convert_money_triangulated(
    source: Money,
    pivot_currency: CurrencyCode,
    triangulation_enabled: bool,
    leg1_rate: &FxRate,
    leg1_source: &FxRateSource,
    leg2_rate: &FxRate,
    leg2_source: &FxRateSource,
    spread: FxSpread,
    fee: &FxFee,
    mode: RoundingMode,
) -> Result<FxConversion, DomainError> {
    if !triangulation_enabled {
        return Err(DomainError::Forbidden {
            code: "FX_IMPLICIT_TRIANGULATION_FORBIDDEN",
            message: "Multi-hop cross-rate triangulation is disabled by policy".to_string(),
        });
    }
    if leg1_rate.pair.base_currency != source.currency()
        || leg1_rate.pair.quote_currency != pivot_currency
        || leg2_rate.pair.base_currency != pivot_currency
    {
        return Err(DomainError::Validation {
            code: "FX_INVALID_TRIANGULATION_LEGS",
            message: format!(
                "Triangulation legs must connect {} -> {} -> {} (got {} and {})",
                source.currency().as_str(),
                pivot_currency.as_str(),
                leg2_rate.pair.quote_currency.as_str(),
                leg1_rate.pair.code(),
                leg2_rate.pair.code()
            ),
        });
    }
    let synthetic_pair = FxCurrencyPair::new(source.currency(), leg2_rate.pair.quote_currency)?;
    let raw_product = leg1_rate
        .scaled_value
        .checked_mul(leg2_rate.scaled_value)
        .ok_or(DomainError::ArithmeticOverflow)?;
    let combined_scale = leg1_rate
        .scale
        .checked_add(leg2_rate.scale)
        .ok_or(DomainError::ArithmeticOverflow)?;

    let (norm_scaled, norm_scale) = if combined_scale > MAX_FX_RATE_SCALE {
        let excess = combined_scale - MAX_FX_RATE_SCALE;
        let div = pow10_i128(excess)?;
        let rounded = i128::from(div_round_i128_to_i64(raw_product, div, mode)?);
        (rounded, MAX_FX_RATE_SCALE)
    } else {
        (raw_product, combined_scale)
    };

    let combined_base_rate = FxRate::from_scaled(synthetic_pair, norm_scaled, norm_scale)?;
    let mut conv =
        convert_money_single_leg(source, &combined_base_rate, leg2_source, spread, fee, mode)?;
    conv.legs = vec![
        FxConversionLeg {
            leg_index: 1,
            base_currency: leg1_rate.pair.base_currency,
            quote_currency: leg1_rate.pair.quote_currency,
            rate_decimal_str: leg1_rate.decimal_str.clone(),
            scaled_rate: leg1_rate.scaled_value,
            rate_scale: leg1_rate.scale,
            provider_code: leg1_source.provider_code.clone(),
            source_version: leg1_source.source_version.clone(),
            rate_timestamp: leg1_source.quoted_at,
        },
        FxConversionLeg {
            leg_index: 2,
            base_currency: leg2_rate.pair.base_currency,
            quote_currency: leg2_rate.pair.quote_currency,
            rate_decimal_str: leg2_rate.decimal_str.clone(),
            scaled_rate: leg2_rate.scaled_value,
            rate_scale: leg2_rate.scale,
            provider_code: leg2_source.provider_code.clone(),
            source_version: leg2_source.source_version.clone(),
            rate_timestamp: leg2_source.quoted_at,
        },
    ];
    Ok(conv)
}

/// Lifecycle states of an `FxRateQuote` (Workstream C).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FxQuoteStatus {
    Created,
    Validated,
    Accepted,
    Expired,
    Rejected,
    Consumed,
    Cancelled,
    Superseded,
}

impl FxQuoteStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Validated => "validated",
            Self::Accepted => "accepted",
            Self::Expired => "expired",
            Self::Rejected => "rejected",
            Self::Consumed => "consumed",
            Self::Cancelled => "cancelled",
            Self::Superseded => "superseded",
        }
    }

    pub fn transition_to(self, next: Self) -> Result<Self, DomainError> {
        use FxQuoteStatus::*;
        let valid = matches!(
            (self, next),
            (
                Created,
                Validated | Accepted | Expired | Rejected | Cancelled | Superseded
            ) | (
                Validated,
                Accepted | Expired | Rejected | Cancelled | Superseded
            ) | (Accepted, Consumed | Expired | Cancelled | Superseded)
        );
        if valid {
            Ok(next)
        } else {
            Err(DomainError::InvalidStateTransition {
                machine: "FxQuoteStatus",
                from: self.as_str(),
                to: next.as_str(),
            })
        }
    }
}

impl FromStr for FxQuoteStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "created" => Ok(Self::Created),
            "validated" => Ok(Self::Validated),
            "accepted" => Ok(Self::Accepted),
            "expired" => Ok(Self::Expired),
            "rejected" => Ok(Self::Rejected),
            "consumed" => Ok(Self::Consumed),
            "cancelled" => Ok(Self::Cancelled),
            "superseded" => Ok(Self::Superseded),
            other => Err(DomainError::Validation {
                code: "INVALID_FX_QUOTE_STATUS",
                message: format!("Unknown FX quote status '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxPolicyVersion(pub i32);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxProviderCapabilities {
    pub provider_code: String,
    pub display_name: String,
    pub rate_type: FxRateType,
    pub supported_pairs: Vec<FxCurrencyPair>,
    pub reference_freshness_ttl_seconds: i64,
    pub executable_quote_ttl_seconds: i64,
    pub is_synthetic_test_only: bool,
}

/// Immutable FX conversion snapshot persisted on accepted quotes, checkout sessions, and orders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxSnapshot {
    pub quote_id: Uuid,
    pub base_currency: CurrencyCode,
    pub quote_currency: CurrencyCode,
    pub source_amount: Money,
    pub base_converted_amount: Money,
    pub spread_bps: u32,
    pub spread_amount: Money,
    pub fixed_fee_amount: Money,
    pub proportional_fee_bps: u32,
    pub proportional_fee_amount: Money,
    pub total_fee_amount: Money,
    pub fee_recipient: FxFeeRecipient,
    pub final_converted_amount: Money,
    pub base_rate_str: String,
    pub effective_rate_str: String,
    pub scaled_rate: i128,
    pub effective_scaled_rate: i128,
    pub rate_scale: u8,
    pub effective_rate_scale: u8,
    pub rate_type: FxRateType,
    pub provider_code: String,
    pub source_version: String,
    pub provenance_tag: String,
    pub is_synthetic_test_only: bool,
    pub rounding_mode: RoundingMode,
    pub policy_version: i32,
    pub rate_timestamp: DateTime<Utc>,
    pub quote_created_at: DateTime<Utc>,
    pub quote_expires_at: DateTime<Utc>,
    pub accepted_at: Option<DateTime<Utc>>,
    pub legs: Vec<FxConversionLeg>,
    pub snapshot_hash: String,
}

impl FxSnapshot {
    pub fn build(
        quote_id: Uuid,
        conversion: &FxConversion,
        source: &FxRateSource,
        policy_version: i32,
        quote_created_at: DateTime<Utc>,
        quote_expires_at: DateTime<Utc>,
        accepted_at: Option<DateTime<Utc>>,
    ) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(quote_id.as_bytes());
        hasher.update(conversion.pair.base_currency.as_str().as_bytes());
        hasher.update(conversion.pair.quote_currency.as_str().as_bytes());
        hasher.update(conversion.source_amount.amount_minor().to_be_bytes());
        hasher.update(conversion.final_target_amount.amount_minor().to_be_bytes());
        hasher.update(conversion.base_rate.scaled_value.to_be_bytes());
        hasher.update(conversion.effective_rate.scaled_value.to_be_bytes());
        hasher.update([conversion.base_rate.scale]);
        hasher.update(conversion.spread.basis_points.to_be_bytes());
        hasher.update(conversion.total_fee_amount.amount_minor().to_be_bytes());
        hasher.update(source.provider_code.as_bytes());
        hasher.update(source.source_version.as_bytes());
        hasher.update(policy_version.to_be_bytes());
        hasher.update(quote_expires_at.timestamp().to_be_bytes());
        let snapshot_hash = format!("fxs_{}", &hex::encode(hasher.finalize())[..32]);

        Self {
            quote_id,
            base_currency: conversion.pair.base_currency,
            quote_currency: conversion.pair.quote_currency,
            source_amount: conversion.source_amount,
            base_converted_amount: conversion.base_converted_amount,
            spread_bps: conversion.spread.basis_points,
            spread_amount: conversion.spread_amount,
            fixed_fee_amount: conversion.fixed_fee_amount,
            proportional_fee_bps: conversion.proportional_fee_bps,
            proportional_fee_amount: conversion.proportional_fee_amount,
            total_fee_amount: conversion.total_fee_amount,
            fee_recipient: conversion.fee_recipient,
            final_converted_amount: conversion.final_target_amount,
            base_rate_str: conversion.base_rate.decimal_str.clone(),
            effective_rate_str: conversion.effective_rate.decimal_str.clone(),
            scaled_rate: conversion.base_rate.scaled_value,
            effective_scaled_rate: conversion.effective_rate.scaled_value,
            rate_scale: conversion.base_rate.scale,
            effective_rate_scale: conversion.effective_rate.scale,
            rate_type: source.rate_type,
            provider_code: source.provider_code.clone(),
            source_version: source.source_version.clone(),
            provenance_tag: source.provenance_tag.clone(),
            is_synthetic_test_only: source.is_synthetic_test_only,
            rounding_mode: conversion.rounding_mode,
            policy_version,
            rate_timestamp: source.quoted_at,
            quote_created_at,
            quote_expires_at,
            accepted_at,
            legs: conversion.legs.clone(),
            snapshot_hash,
        }
    }
}

/// Full in-memory representation of a stateful FX rate quote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxRateQuote {
    pub id: Uuid,
    pub store_id: Uuid,
    pub status: FxQuoteStatus,
    pub snapshot: FxSnapshot,
    pub superseded_by_quote_id: Option<Uuid>,
}

impl FxRateQuote {
    /// Validates and transitions a quote to `Accepted`.
    /// - Rejects `ReferenceRate` and `IndicativeRate` (`FX_INDICATIVE_RATE_NOT_EXECUTABLE`).
    /// - Rejects expired quotes (`FX_QUOTE_EXPIRED`).
    /// - Preserves immutability once accepted.
    pub fn accept(&mut self, now: DateTime<Utc>) -> Result<(), DomainError> {
        if !self.snapshot.rate_type.is_executable() {
            return Err(DomainError::Forbidden {
                code: "FX_INDICATIVE_RATE_NOT_EXECUTABLE",
                message: format!(
                    "FX quote with rate_type '{}' cannot be accepted for transaction execution",
                    self.snapshot.rate_type.as_str()
                ),
            });
        }
        if now > self.snapshot.quote_expires_at {
            self.status = FxQuoteStatus::Expired;
            return Err(DomainError::Conflict {
                code: "FX_QUOTE_EXPIRED",
                message: format!(
                    "FX quote {} expired at {}",
                    self.id,
                    self.snapshot.quote_expires_at.to_rfc3339()
                ),
            });
        }
        if self.status == FxQuoteStatus::Accepted {
            return Ok(());
        }
        self.status = self.status.transition_to(FxQuoteStatus::Accepted)?;
        self.snapshot.accepted_at = Some(now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn sample_source(rate_type: FxRateType, now: DateTime<Utc>) -> FxRateSource {
        FxRateSource {
            provider_code: "ferqora_synthetic_fx_v1".to_string(),
            source_version: "test-fixture-2026-11-25".to_string(),
            rate_type,
            provenance_tag: "TEST_ONLY".to_string(),
            is_synthetic_test_only: true,
            quoted_at: now - Duration::seconds(10),
            effective_from: now - Duration::seconds(60),
            expires_at: now + Duration::seconds(300),
        }
    }

    #[test]
    fn directional_pair_and_exact_zero_float_rate_parsing_and_inverse() {
        assert!(FxCurrencyPair::new(CurrencyCode::USD, CurrencyCode::USD).is_err());
        let pair = FxCurrencyPair::new(CurrencyCode::USD, CurrencyCode::EUR).unwrap();
        assert_eq!(pair.code(), "USD/EUR");
        assert_eq!(pair.inverse().code(), "EUR/USD");

        let rate = FxRate::parse_decimal(pair, "0.925").unwrap();
        assert_eq!(rate.scaled_value, 925);
        assert_eq!(rate.scale, 3);
        assert_eq!(rate.decimal_str, "0.925");

        // Inverse of 1 USD = 0.80 EUR is exactly 1 EUR = 1.25000000 USD
        let exact_rate = FxRate::parse_decimal(pair, "0.80").unwrap();
        let inv = exact_rate
            .derive_inverse(DEFAULT_INVERSE_FX_SCALE, RoundingMode::HalfEven)
            .unwrap();
        assert_eq!(inv.pair.code(), "EUR/USD");
        assert_eq!(inv.decimal_str, "1.25000000");

        // Reject negative, zero, whitespace, or excess precision (> 12 decimal places)
        assert!(FxRate::parse_decimal(pair, "0").is_err());
        assert!(FxRate::parse_decimal(pair, "-0.92").is_err());
        assert!(FxRate::parse_decimal(pair, " 0.92").is_err());
        assert!(FxRate::parse_decimal(pair, "0.1234567890123").is_err());
    }

    #[test]
    fn converts_across_zero_two_and_three_decimal_currencies_with_spread_and_fees() {
        let now = Utc::now();
        let src = sample_source(FxRateType::ExecutableRate, now);

        // 1. 2-decimal -> 2-decimal: $100.00 USD -> EUR @ 0.925 = €92.50 (9250 cents)
        let usd_eur = FxCurrencyPair::new(CurrencyCode::USD, CurrencyCode::EUR).unwrap();
        let r_eur = FxRate::parse_decimal(usd_eur, "0.925").unwrap();
        let c1 = convert_money_single_leg(
            Money::new(10_000, CurrencyCode::USD).unwrap(),
            &r_eur,
            &src,
            FxSpread::zero(),
            &FxFee::zero(CurrencyCode::EUR),
            RoundingMode::HalfEven,
        )
        .unwrap();
        assert_eq!(c1.final_target_amount.amount_minor(), 9_250);
        assert_eq!(c1.final_target_amount.currency(), CurrencyCode::EUR);

        // 2. 2-decimal -> 0-decimal: $10.50 USD (1050 cents) -> JPY @ 149.85 = 1573.425 -> ¥1,573
        let usd_jpy = FxCurrencyPair::new(CurrencyCode::USD, CurrencyCode::JPY).unwrap();
        let r_jpy = FxRate::parse_decimal(usd_jpy, "149.85").unwrap();
        let c2 = convert_money_single_leg(
            Money::new(1_050, CurrencyCode::USD).unwrap(),
            &r_jpy,
            &src,
            FxSpread::zero(),
            &FxFee::zero(CurrencyCode::JPY),
            RoundingMode::HalfEven,
        )
        .unwrap();
        assert_eq!(c2.final_target_amount.amount_minor(), 1_573);
        assert_eq!(c2.final_target_amount.currency(), CurrencyCode::JPY);

        // 3. 2-decimal -> 3-decimal: $100.00 USD -> KWD @ 0.3075 = 30.750 KWD (30750 fils)
        let usd_kwd = FxCurrencyPair::new(CurrencyCode::USD, CurrencyCode::KWD).unwrap();
        let r_kwd = FxRate::parse_decimal(usd_kwd, "0.3075").unwrap();
        let c3 = convert_money_single_leg(
            Money::new(10_000, CurrencyCode::USD).unwrap(),
            &r_kwd,
            &src,
            FxSpread::zero(),
            &FxFee::zero(CurrencyCode::KWD),
            RoundingMode::HalfEven,
        )
        .unwrap();
        assert_eq!(c3.final_target_amount.amount_minor(), 30_750);
        assert_eq!(c3.final_target_amount.currency(), CurrencyCode::KWD);

        // 4. 0-decimal -> 2-decimal with 100 bps (1%) spread + $0.50 fixed + 50 bps (0.5%) fee:
        // 250,000 VND -> USD @ 0.000040 = $10.00 (1000 cents) base
        // With 100 bps spread -> $10.10 (1010 cents), spread_amount = 10 cents
        // Fee: 50 cents fixed + round(1010 * 50 / 10000) = 50 + 5 = 55 cents -> final = 1065 cents ($10.65)
        let vnd_usd = FxCurrencyPair::new(CurrencyCode::VND, CurrencyCode::USD).unwrap();
        let r_vnd = FxRate::parse_decimal(vnd_usd, "0.000040").unwrap();
        let fee = FxFee::new(
            Money::new(50, CurrencyCode::USD).unwrap(),
            50,
            FxFeeRecipient::Merchant,
        )
        .unwrap();
        let c4 = convert_money_single_leg(
            Money::new(250_000, CurrencyCode::VND).unwrap(),
            &r_vnd,
            &src,
            FxSpread::new(100).unwrap(),
            &fee,
            RoundingMode::HalfEven,
        )
        .unwrap();
        assert_eq!(c4.base_converted_amount.amount_minor(), 1_000);
        assert_eq!(c4.spread_amount.amount_minor(), 10);
        assert_eq!(c4.converted_after_spread.amount_minor(), 1_010);
        assert_eq!(c4.total_fee_amount.amount_minor(), 55);
        assert_eq!(c4.final_target_amount.amount_minor(), 1_065);
    }

    #[test]
    fn enforces_triangulation_policy_and_records_both_legs() {
        let now = Utc::now();
        let src = sample_source(FxRateType::ExecutableRate, now);
        let sgd_usd = FxRate::parse_decimal(
            FxCurrencyPair::new(CurrencyCode::SGD, CurrencyCode::USD).unwrap(),
            "0.75",
        )
        .unwrap();
        let usd_eur = FxRate::parse_decimal(
            FxCurrencyPair::new(CurrencyCode::USD, CurrencyCode::EUR).unwrap(),
            "0.92",
        )
        .unwrap();

        // Implicit triangulation must fail closed when disabled
        let blocked = convert_money_triangulated(
            Money::new(10_000, CurrencyCode::SGD).unwrap(),
            CurrencyCode::USD,
            false,
            &sgd_usd,
            &src,
            &usd_eur,
            &src,
            FxSpread::zero(),
            &FxFee::zero(CurrencyCode::EUR),
            RoundingMode::HalfEven,
        );
        assert!(blocked.is_err());

        // Explicit triangulation succeeds and records both legs (100.00 SGD * 0.75 * 0.92 = 69.00 EUR)
        let ok = convert_money_triangulated(
            Money::new(10_000, CurrencyCode::SGD).unwrap(),
            CurrencyCode::USD,
            true,
            &sgd_usd,
            &src,
            &usd_eur,
            &src,
            FxSpread::zero(),
            &FxFee::zero(CurrencyCode::EUR),
            RoundingMode::HalfEven,
        )
        .unwrap();
        assert_eq!(ok.final_target_amount.amount_minor(), 6_900);
        assert_eq!(ok.legs.len(), 2);
        assert_eq!(ok.legs[0].base_currency, CurrencyCode::SGD);
        assert_eq!(ok.legs[0].quote_currency, CurrencyCode::USD);
        assert_eq!(ok.legs[1].base_currency, CurrencyCode::USD);
        assert_eq!(ok.legs[1].quote_currency, CurrencyCode::EUR);
    }

    #[test]
    fn enforces_freshness_synthetic_guard_and_blocks_indicative_quote_acceptance() {
        let now = Utc::now();
        let mut src = sample_source(FxRateType::IndicativeRate, now);
        assert!(src.validate_freshness(now, 300, false).is_ok());
        // Synthetic rate forbidden in production
        assert!(src.validate_freshness(now, 300, true).is_err());
        // Stale rate rejected
        src.quoted_at = now - Duration::seconds(600);
        assert!(src.validate_freshness(now, 300, false).is_err());

        // Indicative quote cannot be accepted for transaction conversion
        let pair = FxCurrencyPair::new(CurrencyCode::USD, CurrencyCode::EUR).unwrap();
        let rate = FxRate::parse_decimal(pair, "0.925").unwrap();
        let fresh_ind = sample_source(FxRateType::IndicativeRate, now);
        let conv = convert_money_single_leg(
            Money::new(5_000, CurrencyCode::USD).unwrap(),
            &rate,
            &fresh_ind,
            FxSpread::zero(),
            &FxFee::zero(CurrencyCode::EUR),
            RoundingMode::HalfEven,
        )
        .unwrap();
        let snap = FxSnapshot::build(
            Uuid::new_v4(),
            &conv,
            &fresh_ind,
            1,
            now,
            now + Duration::seconds(300),
            None,
        );
        let mut quote = FxRateQuote {
            id: snap.quote_id,
            store_id: Uuid::new_v4(),
            status: FxQuoteStatus::Created,
            snapshot: snap,
            superseded_by_quote_id: None,
        };
        assert!(quote.accept(now).is_err());
    }
}
