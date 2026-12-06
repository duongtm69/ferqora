//! Authoritative ISO 4217 Currency Registry & Canonical `CurrencyCode` Primitive.
//!
//! Strictly distinguishes four separate concepts:
//! 1. **ISO 4217 validity** (`lookup_iso4217_currency`, `is_iso4217_list_one`):
//!    Every code published in ISO 4217 List One (including funds, precious metals,
//!    supranational units, `XTS`, `XXX`) plus tracked List Three withdrawn codes.
//! 2. **FERQORA platform currency support** (`CurrencyCode`, `all_active_currencies`):
//!    Active circulating ISO 4217 commerce currencies (`status == Active`,
//!    `category == Commerce`, numeric `minor_units` in `{0, 2, 3}`).
//! 3. **Payment-provider currency support**:
//!    Owned strictly by `ferqora-payment` (`PaymentProviderCapabilities`), NOT here.
//!    Inclusion in ISO 4217 NEVER implies Stripe or any other provider supports a currency.
//! 4. **Merchant-configured currency availability**:
//!    Owned by store settings / price lists / shipping rates in PostgreSQL.

use std::{fmt, str::FromStr};

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

use crate::{
    currency_data::{ACTIVE_COMMERCE_CURRENCIES, ISO4217_CURRENCIES},
    DomainError,
};

pub use crate::currency_data::{
    ACTIVE_COMMERCE_CURRENCY_COUNT, CURRENCY_DATASET_LIST_ONE_PUBLISHED,
    CURRENCY_DATASET_LIST_THREE_PUBLISHED, CURRENCY_DATASET_RETRIEVED_DATE,
    CURRENCY_DATASET_SOURCE, CURRENCY_DATASET_VERSION, ISO4217_REGISTRY_TOTAL_COUNT,
};

/// Lifecycle status of a currency entry in the versioned ISO 4217 registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CurrencyStatus {
    /// Active circulating ISO 4217 commerce currency supported by FERQORA.
    Active,
    /// Previously active commerce currency scheduled for phase-out (read/refund allowed, new setup discouraged).
    Deprecated,
    /// Historic ISO 4217 code withdrawn from List One (ISO 4217 List Three; e.g. `ANG`, `BGN`, `HRK`).
    Withdrawn,
    /// ISO 4217 List One code not intended for ordinary commerce (funds, precious metals, `XDR`, `XTS`, `XXX`).
    NonCommerce,
}

impl CurrencyStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Deprecated => "deprecated",
            Self::Withdrawn => "withdrawn",
            Self::NonCommerce => "non_commerce",
        }
    }
}

/// Authoritative classification of an ISO 4217 currency entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CurrencyCategory {
    Commerce,
    Fund,
    PreciousMetal,
    SupranationalUnit,
    Testing,
    NoCurrency,
    Historic,
}

impl CurrencyCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Commerce => "commerce",
            Self::Fund => "fund",
            Self::PreciousMetal => "precious_metal",
            Self::SupranationalUnit => "supranational_unit",
            Self::Testing => "testing",
            Self::NoCurrency => "no_currency",
            Self::Historic => "historic",
        }
    }
}

/// Static metadata for an ISO 4217 currency entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CurrencyMetadata {
    pub code: &'static str,
    pub numeric_code: Option<&'static str>,
    pub name: &'static str,
    /// Official ISO 4217 minor-unit exponent (`0`, `2`, `3`, `4`, or `None` for `N.A.`).
    pub minor_units: Option<u8>,
    pub status: CurrencyStatus,
    pub category: CurrencyCategory,
    pub symbol: &'static str,
    /// `true` for currencies with non-decimal sub-units (`MGA`, `MRU`: 1/5 sub-unit encoded as `2` in ISO 4217).
    pub non_decimal_subunit: bool,
    pub withdrawn_date: Option<&'static str>,
}

/// Canonical validated ISO 4217 active commerce currency code (3 ASCII uppercase letters).
///
/// Invariant: every `CurrencyCode` value is guaranteed to correspond to an
/// `Active` `Commerce` entry in `ACTIVE_COMMERCE_CURRENCIES` with a defined
/// numeric minor-unit exponent (`0`, `2`, or `3`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CurrencyCode([u8; 3]);

impl CurrencyCode {
    // 7 original baseline currencies (100% source-compatible associated constants)
    pub const USD: Self = Self(*b"USD");
    pub const EUR: Self = Self(*b"EUR");
    pub const GBP: Self = Self(*b"GBP");
    pub const VND: Self = Self(*b"VND");
    pub const JPY: Self = Self(*b"JPY");
    pub const SGD: Self = Self(*b"SGD");
    pub const KWD: Self = Self(*b"KWD");

    // Frequently referenced active global commerce currencies (all 155 active ISO 4217
    // commerce currencies are supported via `CurrencyCode::from_str` / `parse_canonical`)
    pub const AED: Self = Self(*b"AED");
    pub const AUD: Self = Self(*b"AUD");
    pub const BHD: Self = Self(*b"BHD");
    pub const BRL: Self = Self(*b"BRL");
    pub const CAD: Self = Self(*b"CAD");
    pub const CHF: Self = Self(*b"CHF");
    pub const CLP: Self = Self(*b"CLP");
    pub const CNY: Self = Self(*b"CNY");
    pub const COP: Self = Self(*b"COP");
    pub const CZK: Self = Self(*b"CZK");
    pub const DKK: Self = Self(*b"DKK");
    pub const HKD: Self = Self(*b"HKD");
    pub const HUF: Self = Self(*b"HUF");
    pub const IDR: Self = Self(*b"IDR");
    pub const ILS: Self = Self(*b"ILS");
    pub const INR: Self = Self(*b"INR");
    pub const IQD: Self = Self(*b"IQD");
    pub const ISK: Self = Self(*b"ISK");
    pub const JOD: Self = Self(*b"JOD");
    pub const KRW: Self = Self(*b"KRW");
    pub const LYD: Self = Self(*b"LYD");
    pub const MGA: Self = Self(*b"MGA");
    pub const MRU: Self = Self(*b"MRU");
    pub const MXN: Self = Self(*b"MXN");
    pub const MYR: Self = Self(*b"MYR");
    pub const NOK: Self = Self(*b"NOK");
    pub const NZD: Self = Self(*b"NZD");
    pub const OMR: Self = Self(*b"OMR");
    pub const PEN: Self = Self(*b"PEN");
    pub const PHP: Self = Self(*b"PHP");
    pub const PLN: Self = Self(*b"PLN");
    pub const PYG: Self = Self(*b"PYG");
    pub const QAR: Self = Self(*b"QAR");
    pub const RON: Self = Self(*b"RON");
    pub const SAR: Self = Self(*b"SAR");
    pub const SEK: Self = Self(*b"SEK");
    pub const THB: Self = Self(*b"THB");
    pub const TND: Self = Self(*b"TND");
    pub const TRY: Self = Self(*b"TRY");
    pub const TWD: Self = Self(*b"TWD");
    pub const UGX: Self = Self(*b"UGX");
    pub const XAF: Self = Self(*b"XAF");
    pub const XCD: Self = Self(*b"XCD");
    pub const XCG: Self = Self(*b"XCG");
    pub const XOF: Self = Self(*b"XOF");
    pub const XPF: Self = Self(*b"XPF");
    pub const ZAR: Self = Self(*b"ZAR");
    pub const ZWG: Self = Self(*b"ZWG");

    /// Strict canonical parser enforcing exact uppercase 3-letter ISO 4217 codes (`^[A-Z]{3}$`).
    ///
    /// Policy:
    /// - Malformed length, whitespace, digits, or non-ASCII characters -> `INVALID_CURRENCY_CODE`.
    /// - Lowercase or mixed-case 3-letter ASCII strings (e.g. `"usd"`, `"Usd"`) -> `NON_CANONICAL_CURRENCY_CODE`.
    /// - ISO 4217 non-commerce codes (funds, precious metals, `XDR`, `XTS`, `XXX`) -> `NON_COMMERCE_CURRENCY`.
    /// - Tracked withdrawn ISO 4217 List Three codes (e.g. `"ANG"`, `"BGN"`, `"HRK"`) -> `WITHDRAWN_CURRENCY`.
    /// - Deprecated codes -> `DEPRECATED_CURRENCY`.
    /// - Unknown 3-letter uppercase codes (e.g. `"ZZZ"`) -> `UNSUPPORTED_CURRENCY`.
    pub fn parse_canonical(raw: &str) -> Result<Self, DomainError> {
        let bytes = raw.as_bytes();
        if bytes.len() != 3 || !bytes.iter().all(u8::is_ascii_alphabetic) {
            return Err(DomainError::Validation {
                code: "INVALID_CURRENCY_CODE",
                message: format!(
                    "Currency code must be exactly 3 ASCII uppercase letters (ISO 4217), got '{raw}'"
                ),
            });
        }
        if !bytes.iter().all(u8::is_ascii_uppercase) {
            return Err(DomainError::Validation {
                code: "NON_CANONICAL_CURRENCY_CODE",
                message: format!(
                    "Currency code must be canonical uppercase ISO 4217 (e.g. '{}'), got '{raw}'",
                    raw.to_ascii_uppercase()
                ),
            });
        }

        match lookup_iso4217_currency(raw) {
            Some(meta) => match meta.status {
                CurrencyStatus::Active => Ok(Self([bytes[0], bytes[1], bytes[2]])),
                CurrencyStatus::NonCommerce => Err(DomainError::Validation {
                    code: "NON_COMMERCE_CURRENCY",
                    message: format!(
                        "ISO 4217 code '{raw}' ({}, category={}) is not an active circulating commerce currency",
                        meta.name,
                        meta.category.as_str()
                    ),
                }),
                CurrencyStatus::Withdrawn => Err(DomainError::Validation {
                    code: "WITHDRAWN_CURRENCY",
                    message: format!(
                        "ISO 4217 currency '{raw}' ({}) was withdrawn{} and is not supported for commerce",
                        meta.name,
                        meta.withdrawn_date
                            .map(|d| format!(" ({d})"))
                            .unwrap_or_default()
                    ),
                }),
                CurrencyStatus::Deprecated => Err(DomainError::Validation {
                    code: "DEPRECATED_CURRENCY",
                    message: format!(
                        "Currency '{raw}' ({}) is deprecated and cannot be used for new operations",
                        meta.name
                    ),
                }),
            },
            None => Err(DomainError::Validation {
                code: "UNSUPPORTED_CURRENCY",
                message: format!("Unsupported currency code: {raw}"),
            }),
        }
    }

    /// Returns `true` if `raw` is a canonical active ISO 4217 commerce currency code.
    #[must_use]
    pub fn is_supported_commerce(raw: &str) -> bool {
        Self::parse_canonical(raw).is_ok()
    }

    /// Returns the static ISO 4217 metadata for this active commerce currency.
    #[must_use]
    pub fn metadata(self) -> &'static CurrencyMetadata {
        let idx = ACTIVE_COMMERCE_CURRENCIES
            .binary_search_by(|entry| entry.code.as_bytes().cmp(&self.0))
            .expect("CurrencyCode invariant: always present in ACTIVE_COMMERCE_CURRENCIES");
        &ACTIVE_COMMERCE_CURRENCIES[idx]
    }

    /// Official ISO 4217 minor-unit exponent (`0`, `2`, or `3`).
    #[must_use]
    pub fn minor_units(self) -> u8 {
        self.metadata()
            .minor_units
            .expect("Active commerce currency always defines numeric minor_units")
    }

    /// Canonical uppercase 3-letter ISO 4217 code.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        self.metadata().code
    }

    /// Official 3-digit ISO 4217 numeric code (e.g. `"840"` for `USD`).
    #[must_use]
    pub fn numeric_code(self) -> &'static str {
        self.metadata()
            .numeric_code
            .expect("Active commerce currency always defines numeric_code")
    }

    /// Official ISO 4217 English currency name.
    #[must_use]
    pub fn name(self) -> &'static str {
        self.metadata().name
    }

    /// Conventional display symbol (defaults to canonical 3-letter code when no distinct symbol is mapped).
    #[must_use]
    pub fn symbol(self) -> &'static str {
        self.metadata().symbol
    }

    /// `10^minor_units` (`1`, `100`, or `1_000`).
    #[must_use]
    pub fn minor_unit_factor(self) -> i64 {
        match self.minor_units() {
            0 => 1,
            2 => 100,
            3 => 1_000,
            other => 10_i64.pow(u32::from(other)),
        }
    }
}

impl fmt::Debug for CurrencyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for CurrencyCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl AsRef<str> for CurrencyCode {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl FromStr for CurrencyCode {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_canonical(s)
    }
}

impl TryFrom<&str> for CurrencyCode {
    type Error = DomainError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::parse_canonical(value)
    }
}

impl Serialize for CurrencyCode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CurrencyCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse_canonical(&raw).map_err(de::Error::custom)
    }
}

/// Returns all active circulating ISO 4217 commerce currencies supported by FERQORA.
#[must_use]
pub fn all_active_currencies() -> &'static [CurrencyMetadata] {
    ACTIVE_COMMERCE_CURRENCIES
}

/// Returns the full static ISO 4217 registry (active commerce + non-commerce List One + tracked List Three withdrawn).
#[must_use]
pub fn all_iso4217_currencies() -> &'static [CurrencyMetadata] {
    ISO4217_CURRENCIES
}

/// Looks up any canonical uppercase 3-letter code in the static ISO 4217 registry
/// (active commerce, non-commerce List One, or tracked List Three withdrawn).
///
/// Returns `None` for non-canonical (lowercase/mixed-case/malformed) or unknown codes.
#[must_use]
pub fn lookup_iso4217_currency(code: &str) -> Option<&'static CurrencyMetadata> {
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
        return None;
    }
    ISO4217_CURRENCIES
        .binary_search_by_key(&code, |entry| entry.code)
        .ok()
        .map(|idx| &ISO4217_CURRENCIES[idx])
}

/// Returns `true` if `code` is currently published in ISO 4217 List One
/// (including both active commerce currencies and non-commerce funds/metals/units),
/// strictly distinguishing ISO 4217 existence from FERQORA commerce support.
#[must_use]
pub fn is_iso4217_list_one(code: &str) -> bool {
    matches!(
        lookup_iso4217_currency(code).map(|m| m.status),
        Some(CurrencyStatus::Active | CurrencyStatus::NonCommerce)
    )
}
