//! Exact Integer Minor-Unit Monetary Arithmetic Policy (`ADR-011` + P5-12A).
//!
//! Guarantees:
//! - **Zero IEEE-754 floating-point arithmetic (`f32`/`f64`)** anywhere in monetary math.
//! - **Exact `i64` minor-unit representation** backed by `i128` intermediate precision,
//!   100% consistent with PostgreSQL `bigint` minor-unit columns and `CHECK` constraints.
//! - **Currency-specific minor-unit precision (`0`, `2`, `3`)** enforced strictly when
//!   parsing or formatting decimal representations (rejects excess precision; never truncates).
//! - **Explicit `RoundingMode`** (`HalfEven`, `HalfUp`, `Down`, `Up`) with overflow-free
//!   exact rational / basis-point rounding.
//! - **Domain separation for signs**: `Money` enforces non-negative (`>= 0`) amounts for
//!   prices, totals, payments, and refunds; `SignedMoney` explicitly represents signed
//!   adjustments, ledger deltas, and differences.
//! - **Strict currency boundary**: zero implicit FX conversion; all cross-currency binary
//!   operations fail with `DomainError::CurrencyMismatch`.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

use crate::{CurrencyCode, DomainError};

/// Explicit rounding mode for exact rational and basis-point monetary calculations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoundingMode {
    /// Ties round to the nearest even minor unit (banker's rounding).
    HalfEven,
    /// Ties round away from zero (commercial half-up rounding).
    HalfUp,
    /// Truncates fractional minor units toward zero.
    Down,
    /// Rounds any non-zero fractional remainder away from zero.
    Up,
}

/// Exact overflow-free integer division with explicit rounding mode.
///
/// Precondition: `denominator > 0`.
pub(crate) fn div_round_i128_to_i64(
    numerator: i128,
    denominator: i128,
    mode: RoundingMode,
) -> Result<i64, DomainError> {
    if denominator <= 0 {
        return Err(DomainError::ArithmeticOverflow);
    }

    let neg = numerator < 0;
    let abs_num = numerator.unsigned_abs();
    let den = denominator as u128;

    let q = abs_num / den;
    let r = abs_num % den;

    let round_away_from_zero = if r == 0 {
        false
    } else {
        match mode {
            RoundingMode::Down => false,
            RoundingMode::Up => true,
            RoundingMode::HalfUp => r >= (den - r),
            RoundingMode::HalfEven => match r.cmp(&(den - r)) {
                Ordering::Less => false,
                Ordering::Greater => true,
                Ordering::Equal => (q % 2) == 1,
            },
        }
    };

    let rounded_abs = if round_away_from_zero {
        q.checked_add(1).ok_or(DomainError::ArithmeticOverflow)?
    } else {
        q
    };

    if neg {
        if rounded_abs == 0 {
            return Ok(0);
        }
        let max_neg_mag = (i64::MAX as u128) + 1;
        if rounded_abs == max_neg_mag {
            return Ok(i64::MIN);
        }
        if rounded_abs > max_neg_mag {
            return Err(DomainError::ArithmeticOverflow);
        }
        Ok(-(rounded_abs as i64))
    } else {
        i64::try_from(rounded_abs).map_err(|_| DomainError::ArithmeticOverflow)
    }
}

fn parse_decimal_minor_i128(
    raw: &str,
    currency: CurrencyCode,
    allow_negative: bool,
) -> Result<i64, DomainError> {
    if raw.is_empty() {
        return Err(DomainError::Validation {
            code: "INVALID_MONETARY_AMOUNT",
            message: "Monetary amount string must not be empty".to_string(),
        });
    }
    if raw.trim() != raw {
        return Err(DomainError::Validation {
            code: "INVALID_MONETARY_AMOUNT",
            message: format!(
                "Monetary amount must not contain leading/trailing whitespace: '{raw}'"
            ),
        });
    }

    let (negative, unsigned) = if let Some(rest) = raw.strip_prefix('-') {
        if !allow_negative {
            return Err(DomainError::Validation {
                code: "NEGATIVE_MONETARY_AMOUNT",
                message: format!("Negative monetary amount is not permitted: '{raw}'"),
            });
        }
        (true, rest)
    } else if raw.starts_with('+') {
        return Err(DomainError::Validation {
            code: "INVALID_MONETARY_AMOUNT",
            message: format!("Explicit '+' sign is not permitted in monetary amount: '{raw}'"),
        });
    } else {
        (false, raw)
    };

    if unsigned.is_empty() {
        return Err(DomainError::Validation {
            code: "INVALID_MONETARY_AMOUNT",
            message: format!("Invalid monetary amount: '{raw}'"),
        });
    }

    let minor_units = usize::from(currency.minor_units());
    let mut parts = unsigned.split('.');
    let whole_str = parts.next().unwrap_or("");
    let frac_opt = parts.next();
    if parts.next().is_some() {
        return Err(DomainError::Validation {
            code: "INVALID_MONETARY_AMOUNT",
            message: format!("Monetary amount contains multiple decimal separators: '{raw}'"),
        });
    }

    if whole_str.is_empty() || !whole_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DomainError::Validation {
            code: "INVALID_MONETARY_AMOUNT",
            message: format!("Monetary amount must contain ASCII digits: '{raw}'"),
        });
    }

    let frac_str = match frac_opt {
        None => "",
        Some(f) => {
            if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
                return Err(DomainError::Validation {
                    code: "INVALID_MONETARY_AMOUNT",
                    message: format!("Monetary fractional part must contain ASCII digits: '{raw}'"),
                });
            }
            if minor_units == 0 {
                return Err(DomainError::Validation {
                    code: "INVALID_MONETARY_PRECISION",
                    message: format!(
                        "Currency {} has 0 minor units and does not permit decimal places (got '{raw}')",
                        currency.as_str()
                    ),
                });
            }
            if f.len() > minor_units {
                return Err(DomainError::Validation {
                    code: "INVALID_MONETARY_PRECISION",
                    message: format!(
                        "Monetary amount '{raw}' has {} decimal places, exceeding maximum {minor_units} for {}",
                        f.len(),
                        currency.as_str()
                    ),
                });
            }
            f
        }
    };

    let mut acc: u128 = 0;
    for b in whole_str.bytes() {
        let d = u128::from(b - b'0');
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or(DomainError::ArithmeticOverflow)?;
    }
    for b in frac_str.bytes() {
        let d = u128::from(b - b'0');
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(d))
            .ok_or(DomainError::ArithmeticOverflow)?;
    }
    for _ in frac_str.len()..minor_units {
        acc = acc.checked_mul(10).ok_or(DomainError::ArithmeticOverflow)?;
    }

    if negative {
        if acc == 0 {
            return Ok(0);
        }
        let max_neg_mag = (i64::MAX as u128) + 1;
        if acc == max_neg_mag {
            return Ok(i64::MIN);
        }
        if acc > max_neg_mag {
            return Err(DomainError::ArithmeticOverflow);
        }
        Ok(-(acc as i64))
    } else {
        i64::try_from(acc).map_err(|_| DomainError::ArithmeticOverflow)
    }
}

fn format_minor_decimal(amount_minor: i64, currency: CurrencyCode) -> String {
    let minor_units = usize::from(currency.minor_units());
    let neg = amount_minor < 0;
    let abs = amount_minor.unsigned_abs();
    let sign = if neg { "-" } else { "" };

    if minor_units == 0 {
        return format!("{sign}{abs}");
    }

    let factor = 10_u64.pow(minor_units as u32);
    let whole = abs / factor;
    let frac = abs % factor;
    format!("{sign}{whole}.{frac:0width$}", width = minor_units)
}

/// Non-negative exact monetary value (`amount_minor >= 0`) bound to an active ISO 4217 currency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Money {
    amount_minor: i64,
    currency: CurrencyCode,
}

impl Money {
    pub fn new(amount_minor: i64, currency: CurrencyCode) -> Result<Self, DomainError> {
        if amount_minor < 0 {
            return Err(DomainError::ArithmeticOverflow);
        }
        Ok(Self {
            amount_minor,
            currency,
        })
    }

    #[must_use]
    pub const fn zero(currency: CurrencyCode) -> Self {
        Self {
            amount_minor: 0,
            currency,
        }
    }

    /// Parses an exact non-negative decimal string according to `currency.minor_units()`.
    /// Rejects unsupported fractional precision instead of silently truncating.
    pub fn parse_decimal_str(raw: &str, currency: CurrencyCode) -> Result<Self, DomainError> {
        let minor = parse_decimal_minor_i128(raw, currency, false)?;
        Self::new(minor, currency)
    }

    /// Formats the monetary value as a canonical dot-decimal string (e.g. `"19.99"`, `"250000"`, `"1.250"`).
    #[must_use]
    pub fn format_decimal(self) -> String {
        format_minor_decimal(self.amount_minor, self.currency)
    }

    #[must_use]
    pub const fn amount_minor(self) -> i64 {
        self.amount_minor
    }

    #[must_use]
    pub const fn currency(self) -> CurrencyCode {
        self.currency
    }

    #[must_use]
    pub const fn as_signed(self) -> SignedMoney {
        SignedMoney {
            amount_minor: self.amount_minor,
            currency: self.currency,
        }
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, DomainError> {
        if self.currency != rhs.currency {
            return Err(DomainError::CurrencyMismatch {
                expected: self.currency,
                actual: rhs.currency,
            });
        }
        let sum = self
            .amount_minor
            .checked_add(rhs.amount_minor)
            .ok_or(DomainError::ArithmeticOverflow)?;
        Self::new(sum, self.currency)
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, DomainError> {
        if self.currency != rhs.currency {
            return Err(DomainError::CurrencyMismatch {
                expected: self.currency,
                actual: rhs.currency,
            });
        }
        let diff = self
            .amount_minor
            .checked_sub(rhs.amount_minor)
            .ok_or(DomainError::ArithmeticOverflow)?;
        Self::new(diff, self.currency)
    }

    /// Computes exact signed difference (`self - rhs`) as `SignedMoney`, failing on currency mismatch or `i64` overflow.
    pub fn checked_signed_diff(self, rhs: Self) -> Result<SignedMoney, DomainError> {
        self.as_signed().checked_sub(rhs.as_signed())
    }

    pub fn checked_mul_qty(self, quantity: u32) -> Result<Self, DomainError> {
        let prod = self
            .amount_minor
            .checked_mul(i64::from(quantity))
            .ok_or(DomainError::ArithmeticOverflow)?;
        Self::new(prod, self.currency)
    }

    /// Applies a basis-point rate (`rate_bps / 10_000`) using an explicit `RoundingMode`.
    pub fn apply_bps(self, rate_bps: u32, mode: RoundingMode) -> Result<Self, DomainError> {
        let numerator = i128::from(self.amount_minor) * i128::from(rate_bps);
        let amount = div_round_i128_to_i64(numerator, 10_000, mode)?;
        Self::new(amount, self.currency)
    }

    /// Applies a basis-point rate (`rate_bps / 10_000`) using `RoundingMode::HalfUp`.
    pub fn apply_bps_half_up(self, rate_bps: u32) -> Result<Self, DomainError> {
        self.apply_bps(rate_bps, RoundingMode::HalfUp)
    }

    /// Applies an exact rational ratio (`numerator / denominator`) using an explicit `RoundingMode`.
    pub fn apply_rational(
        self,
        numerator: u64,
        denominator: u64,
        mode: RoundingMode,
    ) -> Result<Self, DomainError> {
        if denominator == 0 {
            return Err(DomainError::ArithmeticOverflow);
        }
        let scaled = i128::from(self.amount_minor)
            .checked_mul(i128::from(numerator))
            .ok_or(DomainError::ArithmeticOverflow)?;
        let amount = div_round_i128_to_i64(scaled, i128::from(denominator), mode)?;
        Self::new(amount, self.currency)
    }

    /// Allocates `self` evenly across `parts >= 1` shares using deterministic largest-remainder
    /// distribution so `sum(shares) == self` with zero penny/minor-unit drift.
    pub fn allocate_evenly(self, parts: u32) -> Result<Vec<Self>, DomainError> {
        if parts == 0 {
            return Err(DomainError::InvalidAllocationWeights);
        }
        let count = usize::try_from(parts).map_err(|_| DomainError::InvalidAllocationWeights)?;
        let base = self.amount_minor / i64::from(parts);
        let rem = (self.amount_minor % i64::from(parts)) as usize;
        let mut out = Vec::with_capacity(count);
        for idx in 0..count {
            let minor = if idx < rem {
                base.checked_add(1).ok_or(DomainError::ArithmeticOverflow)?
            } else {
                base
            };
            out.push(Self::new(minor, self.currency)?);
        }
        Ok(out)
    }

    pub fn allocate_pro_rata(self, weights: &[u64]) -> Result<Vec<Self>, DomainError> {
        if weights.is_empty() {
            return Err(DomainError::InvalidAllocationWeights);
        }
        let total_weight: u128 = weights.iter().map(|&w| u128::from(w)).sum();
        if total_weight == 0 {
            return Err(DomainError::InvalidAllocationWeights);
        }
        let total_weight_i128 =
            i128::try_from(total_weight).map_err(|_| DomainError::ArithmeticOverflow)?;

        let total_minor = i128::from(self.amount_minor);
        let mut shares = Vec::with_capacity(weights.len());
        let mut remainders = Vec::with_capacity(weights.len());
        let mut allocated_sum: i128 = 0;

        for (idx, &w) in weights.iter().enumerate() {
            let numerator = total_minor
                .checked_mul(i128::from(w))
                .ok_or(DomainError::ArithmeticOverflow)?;
            let floor_share = numerator / total_weight_i128;
            let rem = numerator % total_weight_i128;
            shares.push(floor_share);
            remainders.push((rem, idx));
            allocated_sum += floor_share;
        }

        let leftover = usize::try_from(total_minor - allocated_sum)
            .map_err(|_| DomainError::ArithmeticOverflow)?;
        remainders.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        for &(_, idx) in remainders.iter().take(leftover) {
            shares[idx] += 1;
        }

        shares
            .into_iter()
            .map(|amt| {
                let minor = i64::try_from(amt).map_err(|_| DomainError::ArithmeticOverflow)?;
                Self::new(minor, self.currency)
            })
            .collect()
    }
}

/// Signed exact monetary delta/adjustment (`i64` minor units) for discounts, credits,
/// ledger entries, and net balance differences where negative amounts are domain-valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedMoney {
    amount_minor: i64,
    currency: CurrencyCode,
}

impl SignedMoney {
    #[must_use]
    pub const fn new(amount_minor: i64, currency: CurrencyCode) -> Self {
        Self {
            amount_minor,
            currency,
        }
    }

    #[must_use]
    pub const fn zero(currency: CurrencyCode) -> Self {
        Self {
            amount_minor: 0,
            currency,
        }
    }

    #[must_use]
    pub const fn from_money(money: Money) -> Self {
        Self {
            amount_minor: money.amount_minor,
            currency: money.currency,
        }
    }

    pub fn parse_decimal_str(raw: &str, currency: CurrencyCode) -> Result<Self, DomainError> {
        let minor = parse_decimal_minor_i128(raw, currency, true)?;
        Ok(Self {
            amount_minor: minor,
            currency,
        })
    }

    #[must_use]
    pub fn format_decimal(self) -> String {
        format_minor_decimal(self.amount_minor, self.currency)
    }

    #[must_use]
    pub const fn amount_minor(self) -> i64 {
        self.amount_minor
    }

    #[must_use]
    pub const fn currency(self) -> CurrencyCode {
        self.currency
    }

    #[must_use]
    pub const fn is_negative(self) -> bool {
        self.amount_minor < 0
    }

    /// Converts to non-negative `Money`, failing with `DomainError::ArithmeticOverflow` if negative.
    pub fn to_non_negative_money(self) -> Result<Money, DomainError> {
        Money::new(self.amount_minor, self.currency)
    }

    pub fn checked_neg(self) -> Result<Self, DomainError> {
        let neg = self
            .amount_minor
            .checked_neg()
            .ok_or(DomainError::ArithmeticOverflow)?;
        Ok(Self::new(neg, self.currency))
    }

    pub fn checked_add(self, rhs: Self) -> Result<Self, DomainError> {
        if self.currency != rhs.currency {
            return Err(DomainError::CurrencyMismatch {
                expected: self.currency,
                actual: rhs.currency,
            });
        }
        let sum = self
            .amount_minor
            .checked_add(rhs.amount_minor)
            .ok_or(DomainError::ArithmeticOverflow)?;
        Ok(Self::new(sum, self.currency))
    }

    pub fn checked_sub(self, rhs: Self) -> Result<Self, DomainError> {
        if self.currency != rhs.currency {
            return Err(DomainError::CurrencyMismatch {
                expected: self.currency,
                actual: rhs.currency,
            });
        }
        let diff = self
            .amount_minor
            .checked_sub(rhs.amount_minor)
            .ok_or(DomainError::ArithmeticOverflow)?;
        Ok(Self::new(diff, self.currency))
    }

    pub fn checked_mul(self, factor: i64) -> Result<Self, DomainError> {
        let prod = self
            .amount_minor
            .checked_mul(factor)
            .ok_or(DomainError::ArithmeticOverflow)?;
        Ok(Self::new(prod, self.currency))
    }

    pub fn apply_bps(self, rate_bps: u32, mode: RoundingMode) -> Result<Self, DomainError> {
        let numerator = i128::from(self.amount_minor) * i128::from(rate_bps);
        let amount = div_round_i128_to_i64(numerator, 10_000, mode)?;
        Ok(Self::new(amount, self.currency))
    }
}
