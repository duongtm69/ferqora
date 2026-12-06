//! CLDR 49.0.0 Derived Geographic Registry (`ferqora-foundation`).
//!
//! Zero runtime external network dependency. Backed by compile-time static tables generated
//! deterministically from `specs/iso3166-geography.json` (Unicode CLDR 49.0.0, `Unicode-3.0`).
//!
//! PROVENANCE BOUNDARY (`P5-12B-R1`):
//! - Country and subdivision codes/names are derived from Unicode CLDR 49.0.0 supplemental files,
//!   NOT directly verified against paid official ISO 3166-1 / ISO 3166-2 Online Browsing Platform
//!   distributions (`GEOGRAPHY_ISO_3166_1_PARITY = "NOT_VERIFIED"`,
//!   `GEOGRAPHY_ISO_3166_2_OFFICIAL_PARITY = "NOT_VERIFIED"`).
//! - CLDR subdivision identifiers are based on ISO 3166-2, but CLDR may include CLDR-specific or
//!   deprecated identifiers and Wikidata-sourced localized names; original `cldr_code` and
//!   explicit `provenance_status` are preserved on every entry.
//! - Presence of a country or territory in this registry NEVER implies FERQORA commercial
//!   readiness, legal clearance, tax support, or payment availability (`A6-B`).

use std::{fmt, str::FromStr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{
    geography_data::{ACTIVE_COUNTRIES, HISTORICAL_AND_SPECIAL_COUNTRIES, ISO3166_2_SUBDIVISIONS},
    DomainError,
};

pub use crate::geography_data::{
    GEOGRAPHY_DATASET_LICENSE, GEOGRAPHY_DATASET_RETRIEVED_DATE, GEOGRAPHY_DATASET_SOURCE,
    GEOGRAPHY_DATASET_VERSION, GEOGRAPHY_ISO_3166_1_PARITY, GEOGRAPHY_ISO_3166_2_OFFICIAL_PARITY,
};

pub const OFFICIALLY_ASSIGNED_COUNTRY_COUNT: usize = ACTIVE_COUNTRIES.len();
pub const HISTORICAL_AND_SPECIAL_COUNTRY_COUNT: usize = HISTORICAL_AND_SPECIAL_COUNTRIES.len();
pub const ISO3166_2_SUBDIVISION_COUNT: usize = ISO3166_2_SUBDIVISIONS.len();

/// Distinguishes sovereign states from dependent territories, special administrative regions,
/// overseas/constituent parts, Antarctic/international zones, and other geographic entities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeographicEntityType {
    SovereignState,
    DependentTerritory,
    SpecialAdministrativeRegion,
    ConstituentOrOverseasPart,
    AntarcticOrInternational,
    OtherGeographicEntity,
}

impl GeographicEntityType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SovereignState => "sovereign_state",
            Self::DependentTerritory => "dependent_territory",
            Self::SpecialAdministrativeRegion => "special_administrative_region",
            Self::ConstituentOrOverseasPart => "constituent_or_overseas_part",
            Self::AntarcticOrInternational => "antarctic_or_international",
            Self::OtherGeographicEntity => "other_geographic_entity",
        }
    }
}

/// Lifecycle status of an ISO 3166-1 / CLDR 2-letter geographic code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CountryLifecycleStatus {
    OfficiallyAssigned,
    Withdrawn,
    DeprecatedAlias,
    ExceptionallyReserved,
    UserAssigned,
}

impl CountryLifecycleStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OfficiallyAssigned => "officially_assigned",
            Self::Withdrawn => "withdrawn",
            Self::DeprecatedAlias => "deprecated_alias",
            Self::ExceptionallyReserved => "exceptionally_reserved",
            Self::UserAssigned => "user_assigned",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PostalCodeRequirement {
    Required,
    Optional,
    NotUsed,
}

impl PostalCodeRequirement {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Optional => "optional",
            Self::NotUsed => "not_used",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubdivisionRequirement {
    Required,
    Optional,
    NotUsed,
}

impl SubdivisionRequirement {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Optional => "optional",
            Self::NotUsed => "not_used",
        }
    }
}

/// Explicit provenance classification distinguishing CLDR-derived ISO-mapped codes from
/// CLDR-only, deprecated, unknown, and FERQORA local-extension identifiers (`P5-12B-R1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubdivisionProvenanceStatus {
    /// Mapped from CLDR 49.0.0 `subdivisionContainment` to ISO 3166-2 `<CC>-<SUB>` format
    /// (not directly verified against paid official ISO 3166-2 OBP data).
    IsoMappedCldrDerived,
    /// CLDR-specific subdivision or macro identifier without an official ISO 3166-2 entry.
    CldrOnly,
    /// Deprecated or withdrawn historical subdivision identifier retained for historical fidelity.
    Deprecated,
    /// Provenance status unknown or unverified.
    Unknown,
    /// Explicit FERQORA local extension (never mapped falsely to an official ISO 3166-2 entry).
    FerqoraLocalExtension,
}

impl SubdivisionProvenanceStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IsoMappedCldrDerived => "iso_mapped_cldr_derived",
            Self::CldrOnly => "cldr_only",
            Self::Deprecated => "deprecated",
            Self::Unknown => "unknown",
            Self::FerqoraLocalExtension => "ferqora_local_extension",
        }
    }
}

/// Static metadata for an active ISO 3166-1-derived country or territory (sourced via Unicode CLDR 49.0.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CountryMetadata {
    pub alpha2: &'static str,
    pub alpha3: &'static str,
    pub numeric: &'static str,
    pub stable_id: &'static str,
    pub source_code: &'static str,
    pub code_provenance: &'static str,
    pub official_name_en: &'static str,
    pub name_vi: &'static str,
    pub name_ja: &'static str,
    pub name_de: &'static str,
    pub name_fr: &'static str,
    pub entity_type: GeographicEntityType,
    pub lifecycle_status: CountryLifecycleStatus,
    pub postal_code_requirement: PostalCodeRequirement,
    pub subdivision_requirement: SubdivisionRequirement,
    pub primary_subdivision_kind: &'static str,
    pub advisory_postal_pattern: Option<&'static str>,
    pub has_iso3166_2_subdivisions: bool,
}

impl CountryMetadata {
    /// Returns localized display name for a BCP-47 locale prefix without altering canonical IDs.
    #[must_use]
    pub fn display_name(&self, locale: &str) -> &'static str {
        let lower = locale.trim().to_ascii_lowercase();
        let lang = lower.split(['-', '_']).next().unwrap_or("en");
        match lang {
            "vi" => self.name_vi,
            "ja" => self.name_ja,
            "de" => self.name_de,
            "fr" => self.name_fr,
            _ => self.official_name_en,
        }
    }
}

/// Static metadata for a withdrawn, deprecated alias, exceptionally reserved, or user-assigned code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoricalCountryMetadata {
    pub alpha2: &'static str,
    pub alpha3: Option<&'static str>,
    pub numeric: Option<&'static str>,
    pub stable_id: &'static str,
    pub source_code: &'static str,
    pub code_provenance: &'static str,
    pub name_en: &'static str,
    pub entity_type: GeographicEntityType,
    pub lifecycle_status: CountryLifecycleStatus,
    pub replacement_codes: &'static [&'static str],
}

/// Static metadata for a CLDR 49.0.0 derived administrative subdivision (supporting multi-level depth).
/// Preserves the original `cldr_code` alongside `code` and explicit `provenance_status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubdivisionMetadata {
    pub code: &'static str,
    pub cldr_code: &'static str,
    pub country_code: &'static str,
    pub parent_code: Option<&'static str>,
    pub depth: u8,
    pub stable_id: &'static str,
    pub subdivision_kind: &'static str,
    pub provenance_status: SubdivisionProvenanceStatus,
    pub name_source: &'static str,
    pub name_en: &'static str,
    pub name_vi: &'static str,
}

impl SubdivisionMetadata {
    /// Returns localized subdivision display name without altering canonical ISO 3166-2 code.
    #[must_use]
    pub fn display_name(&self, locale: &str) -> &'static str {
        let lower = locale.trim().to_ascii_lowercase();
        let lang = lower.split(['-', '_']).next().unwrap_or("en");
        match lang {
            "vi" => self.name_vi,
            _ => self.name_en,
        }
    }

    /// Returns the suffix after `<CC>-` (e.g., `"CA"` for `"US-CA"`, `"SG"` for `"VN-SG"`).
    #[must_use]
    pub fn short_code(&self) -> &'static str {
        self.code
            .split_once('-')
            .map_or(self.code, |(_, suffix)| suffix)
    }
}

/// Canonical 2-letter uppercase ISO 3166-1 alpha-2 country/territory identifier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CountryCode([u8; 2]);

impl CountryCode {
    #[must_use]
    pub fn as_str(&self) -> &str {
        // SAFETY invariant: CountryCode is only ever constructed from 2 uppercase ASCII letters.
        std::str::from_utf8(&self.0).unwrap_or("XX")
    }

    #[must_use]
    pub fn metadata(&self) -> &'static CountryMetadata {
        lookup_country(self.as_str())
            .expect("CountryCode always holds a valid active ISO 3166-1 code")
    }

    #[must_use]
    pub fn stable_id(&self) -> &'static str {
        self.metadata().stable_id
    }

    #[must_use]
    pub fn display_name(&self, locale: &str) -> &'static str {
        self.metadata().display_name(locale)
    }

    /// Parses a strictly canonical uppercase 2-letter ISO 3166-1 alpha-2 code (no lowercase coercion).
    pub fn parse_canonical(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        let bytes = trimmed.as_bytes();
        if bytes.len() != 2 || !bytes.iter().all(u8::is_ascii_uppercase) {
            return Err(DomainError::Validation {
                code: "INVALID_COUNTRY_CODE",
                message: format!(
                    "Country code '{raw}' must be a canonical 2-letter uppercase ISO 3166-1 alpha-2 code"
                ),
            });
        }
        if lookup_country(trimmed).is_some() {
            return Ok(Self([bytes[0], bytes[1]]));
        }
        if let Some(hist) = lookup_historical_or_special_country(trimmed) {
            return match hist.lifecycle_status {
                CountryLifecycleStatus::Withdrawn | CountryLifecycleStatus::DeprecatedAlias => {
                    let repl = if hist.replacement_codes.is_empty() {
                        String::new()
                    } else {
                        format!(" (replacements: {})", hist.replacement_codes.join(", "))
                    };
                    Err(DomainError::Validation {
                        code: "WITHDRAWN_COUNTRY_CODE",
                        message: format!(
                            "Country code '{trimmed}' ({}) is withdrawn or deprecated{repl}",
                            hist.name_en
                        ),
                    })
                }
                CountryLifecycleStatus::ExceptionallyReserved
                | CountryLifecycleStatus::UserAssigned => Err(DomainError::Validation {
                    code: "NON_ISO_TERRITORY_CODE",
                    message: format!(
                        "Geographic code '{trimmed}' ({}) is not an officially assigned ISO 3166-1 alpha-2 country/territory code",
                        hist.name_en
                    ),
                }),
                CountryLifecycleStatus::OfficiallyAssigned => Ok(Self([bytes[0], bytes[1]])),
            };
        }
        Err(DomainError::Validation {
            code: "INVALID_COUNTRY_CODE",
            message: format!("Unknown ISO 3166-1 alpha-2 country/territory code '{trimmed}'"),
        })
    }

    /// Parses a country code allowing case-insensitive normalization (trim + uppercase)
    /// while still strictly rejecting non-ISO, withdrawn, or unknown codes.
    pub fn parse_normalized(raw: &str) -> Result<Self, DomainError> {
        Self::parse_canonical(&raw.trim().to_ascii_uppercase())
    }
}

impl fmt::Debug for CountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CountryCode({})", self.as_str())
    }
}

impl fmt::Display for CountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CountryCode {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_canonical(s)
    }
}

impl Serialize for CountryCode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CountryCode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse_canonical(&raw).map_err(serde::de::Error::custom)
    }
}

/// Canonical ISO 3166-2 subdivision code (e.g. `US-CA`, `GB-ENG`, `FR-75C`, `VN-SG`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SubdivisionCode(String);

impl SubdivisionCode {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn parse_canonical(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        let Some(meta) = lookup_subdivision(trimmed) else {
            return Err(DomainError::Validation {
                code: "INVALID_SUBDIVISION_CODE",
                message: format!("Unknown ISO 3166-2 subdivision code '{trimmed}'"),
            });
        };
        Ok(Self(meta.code.to_string()))
    }

    #[must_use]
    pub fn metadata(&self) -> Option<&'static SubdivisionMetadata> {
        lookup_subdivision(&self.0)
    }
}

impl fmt::Display for SubdivisionCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for SubdivisionCode {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_canonical(s)
    }
}

/// Resolution result when normalizing a user-supplied subdivision or region input for a country.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SubdivisionResolution {
    /// Matched an authoritative ISO 3166-2 subdivision belonging to the given country.
    Canonical {
        code: String,
        short_code: String,
        name_en: String,
        parent_code: Option<String>,
        depth: u8,
        subdivision_kind: String,
    },
    /// Country has subdivisions or user supplied a free-text/unknown region; preserved safely
    /// without silent corruption or unwarranted rejection.
    UserEntered { raw_value: String },
    /// Input explicitly references a canonical ISO 3166-2 code belonging to a DIFFERENT country.
    CountryMismatch {
        raw_value: String,
        expected_country: String,
        actual_country: String,
    },
}

/// Returns all 249 officially assigned ISO 3166-1 countries and territories.
#[must_use]
pub const fn all_active_countries() -> &'static [CountryMetadata] {
    ACTIVE_COUNTRIES
}

/// Returns all tracked withdrawn, deprecated alias, exceptionally reserved, and user-assigned codes.
#[must_use]
pub const fn all_historical_and_special_countries() -> &'static [HistoricalCountryMetadata] {
    HISTORICAL_AND_SPECIAL_COUNTRIES
}

/// Returns all ISO 3166-2 subdivisions in the embedded registry.
#[must_use]
pub const fn all_subdivisions() -> &'static [SubdivisionMetadata] {
    ISO3166_2_SUBDIVISIONS
}

/// Looks up an officially assigned country/territory by canonical 2-letter uppercase alpha-2 code.
#[must_use]
pub fn lookup_country(alpha2: &str) -> Option<&'static CountryMetadata> {
    ACTIVE_COUNTRIES
        .binary_search_by_key(&alpha2, |c| c.alpha2)
        .ok()
        .map(|idx| &ACTIVE_COUNTRIES[idx])
}

/// Looks up an officially assigned country/territory by 3-letter uppercase ISO 3166-1 alpha-3 code.
#[must_use]
pub fn lookup_country_by_alpha3(alpha3: &str) -> Option<&'static CountryMetadata> {
    ACTIVE_COUNTRIES.iter().find(|c| c.alpha3 == alpha3)
}

/// Looks up an officially assigned country/territory by 3-digit ISO 3166-1 numeric code.
#[must_use]
pub fn lookup_country_by_numeric(numeric: &str) -> Option<&'static CountryMetadata> {
    ACTIVE_COUNTRIES.iter().find(|c| c.numeric == numeric)
}

/// Looks up an officially assigned country/territory by stable locale-neutral internal ID.
#[must_use]
pub fn lookup_country_by_stable_id(stable_id: &str) -> Option<&'static CountryMetadata> {
    ACTIVE_COUNTRIES.iter().find(|c| c.stable_id == stable_id)
}

/// Looks up a withdrawn, deprecated alias, exceptionally reserved, or user-assigned 2-letter code.
#[must_use]
pub fn lookup_historical_or_special_country(
    alpha2: &str,
) -> Option<&'static HistoricalCountryMetadata> {
    HISTORICAL_AND_SPECIAL_COUNTRIES
        .binary_search_by_key(&alpha2, |c| c.alpha2)
        .ok()
        .map(|idx| &HISTORICAL_AND_SPECIAL_COUNTRIES[idx])
}

/// Looks up an ISO 3166-2 subdivision by canonical uppercase code (e.g., `"US-CA"`, `"GB-ENG"`).
#[must_use]
pub fn lookup_subdivision(code: &str) -> Option<&'static SubdivisionMetadata> {
    ISO3166_2_SUBDIVISIONS
        .binary_search_by_key(&code, |s| s.code)
        .ok()
        .map(|idx| &ISO3166_2_SUBDIVISIONS[idx])
}

/// Lists all ISO 3166-2 subdivisions belonging to a country (optionally filtered by parent_code).
#[must_use]
pub fn subdivisions_for_country(
    country_code: &str,
    parent_code: Option<&str>,
) -> Vec<&'static SubdivisionMetadata> {
    ISO3166_2_SUBDIVISIONS
        .iter()
        .filter(|s| {
            s.country_code == country_code
                && (parent_code.is_none() || s.parent_code == parent_code)
        })
        .collect()
}

/// Lists direct child subdivisions of a parent ISO 3166-2 code (e.g., `"GB-ENG"` -> English councils).
#[must_use]
pub fn child_subdivisions(parent_code: &str) -> Vec<&'static SubdivisionMetadata> {
    ISO3166_2_SUBDIVISIONS
        .iter()
        .filter(|s| s.parent_code == Some(parent_code))
        .collect()
}

/// Resolves a subdivision or legacy short `region_code` (e.g., `"US-CA"` or `"CA"` for `"US"`,
/// `"VN-SG"` or `"SG"` for `"VN"`, or a free-text user-entered name) safely against ISO 3166-2.
#[must_use]
pub fn resolve_subdivision_for_country(
    country_code: &str,
    raw_input: &str,
) -> SubdivisionResolution {
    let trimmed = raw_input.trim();
    let upper = trimmed.to_ascii_uppercase();

    // 1. Direct canonical ISO 3166-2 match (e.g. "US-CA" or "GB-ENG")
    if let Some(meta) = lookup_subdivision(&upper) {
        if meta.country_code != country_code {
            return SubdivisionResolution::CountryMismatch {
                raw_value: trimmed.to_string(),
                expected_country: country_code.to_string(),
                actual_country: meta.country_code.to_string(),
            };
        }
        return SubdivisionResolution::Canonical {
            code: meta.code.to_string(),
            short_code: meta.short_code().to_string(),
            name_en: meta.name_en.to_string(),
            parent_code: meta.parent_code.map(str::to_string),
            depth: meta.depth,
            subdivision_kind: meta.subdivision_kind.to_string(),
        };
    }

    // 2. If user supplied "<OTHER_CC>-<SUB>" where prefix is a valid ISO 3166-1 country != country_code
    if let Some((prefix, _)) = upper.split_once('-') {
        if prefix.len() == 2 && prefix != country_code && lookup_country(prefix).is_some() {
            return SubdivisionResolution::CountryMismatch {
                raw_value: trimmed.to_string(),
                expected_country: country_code.to_string(),
                actual_country: prefix.to_string(),
            };
        }
    }

    // 3. Legacy short region_code prefixing (e.g. "CA" + country "US" -> "US-CA", "QC" + "CA" -> "CA-QC")
    let prefixed = format!("{country_code}-{upper}");
    if let Some(meta) = lookup_subdivision(&prefixed) {
        return SubdivisionResolution::Canonical {
            code: meta.code.to_string(),
            short_code: meta.short_code().to_string(),
            name_en: meta.name_en.to_string(),
            parent_code: meta.parent_code.map(str::to_string),
            depth: meta.depth,
            subdivision_kind: meta.subdivision_kind.to_string(),
        };
    }

    // 4. Exact case-insensitive English or Vietnamese name match within the country
    if let Some(meta) = ISO3166_2_SUBDIVISIONS.iter().find(|s| {
        s.country_code == country_code
            && (s.name_en.eq_ignore_ascii_case(trimmed) || s.name_vi.eq_ignore_ascii_case(trimmed))
    }) {
        return SubdivisionResolution::Canonical {
            code: meta.code.to_string(),
            short_code: meta.short_code().to_string(),
            name_en: meta.name_en.to_string(),
            parent_code: meta.parent_code.map(str::to_string),
            depth: meta.depth,
            subdivision_kind: meta.subdivision_kind.to_string(),
        };
    }

    // 5. Unknown / user-entered subdivision preserved safely without crash or corruption
    SubdivisionResolution::UserEntered {
        raw_value: trimmed.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_contains_all_249_officially_assigned_iso3166_1_entities() {
        assert_eq!(OFFICIALLY_ASSIGNED_COUNTRY_COUNT, 249);
        assert_eq!(all_active_countries().len(), 249);
        assert!(all_historical_and_special_countries().len() >= 35);
        assert!(all_subdivisions().len() >= 5000);
    }

    #[test]
    fn alpha2_alpha3_numeric_and_stable_id_lookups_match() {
        let us = lookup_country("US").expect("US");
        assert_eq!(us.alpha3, "USA");
        assert_eq!(us.numeric, "840");
        assert_eq!(us.stable_id, "geo_country_us");
        assert_eq!(us.entity_type, GeographicEntityType::SovereignState);
        assert_eq!(lookup_country_by_alpha3("USA"), Some(us));
        assert_eq!(lookup_country_by_numeric("840"), Some(us));
        assert_eq!(lookup_country_by_stable_id("geo_country_us"), Some(us));

        let vn = lookup_country("VN").expect("VN");
        assert_eq!(vn.alpha3, "VNM");
        assert_eq!(vn.numeric, "704");
        assert_eq!(vn.display_name("en"), "Vietnam");
        assert_eq!(vn.display_name("vi"), "Việt Nam");
        assert_eq!(vn.stable_id, "geo_country_vn");
    }

    #[test]
    fn territory_and_non_sovereign_entities_are_distinguished_from_sovereign_states() {
        assert_eq!(
            lookup_country("PR").expect("PR").entity_type,
            GeographicEntityType::DependentTerritory
        );
        assert_eq!(
            lookup_country("HK").expect("HK").entity_type,
            GeographicEntityType::SpecialAdministrativeRegion
        );
        assert_eq!(
            lookup_country("AQ").expect("AQ").entity_type,
            GeographicEntityType::AntarcticOrInternational
        );
        assert_eq!(
            lookup_country("AW").expect("AW").entity_type,
            GeographicEntityType::ConstituentOrOverseasPart
        );
        assert_eq!(
            lookup_country("EH").expect("EH").entity_type,
            GeographicEntityType::OtherGeographicEntity
        );
    }

    #[test]
    fn withdrawn_and_special_codes_return_explicit_errors() {
        let err_an = CountryCode::parse_canonical("AN").unwrap_err();
        assert!(matches!(
            err_an,
            DomainError::Validation {
                code: "WITHDRAWN_COUNTRY_CODE",
                ..
            }
        ));
        let err_uk = CountryCode::parse_canonical("UK").unwrap_err();
        assert!(matches!(
            err_uk,
            DomainError::Validation {
                code: "WITHDRAWN_COUNTRY_CODE",
                ..
            }
        ));
        let err_xk = CountryCode::parse_canonical("XK").unwrap_err();
        assert!(matches!(
            err_xk,
            DomainError::Validation {
                code: "NON_ISO_TERRITORY_CODE",
                ..
            }
        ));
        let err_lower = CountryCode::parse_canonical("us").unwrap_err();
        assert!(matches!(
            err_lower,
            DomainError::Validation {
                code: "INVALID_COUNTRY_CODE",
                ..
            }
        ));
    }

    #[test]
    fn subdivision_parent_child_hierarchy_and_resolution_work() {
        let eng = lookup_subdivision("GB-ENG").expect("GB-ENG");
        assert_eq!(eng.country_code, "GB");
        assert_eq!(eng.parent_code, None);
        assert_eq!(eng.depth, 1);

        let children = child_subdivisions("GB-ENG");
        assert!(!children.is_empty());
        assert!(children
            .iter()
            .all(|c| c.parent_code == Some("GB-ENG") && c.depth == 2));

        // France multi-level region -> department
        let paris = lookup_subdivision("FR-75C").expect("FR-75C");
        assert_eq!(paris.parent_code, Some("FR-IDF"));
        assert_eq!(paris.depth, 2);

        // No-subdivision territory HK
        assert!(subdivisions_for_country("HK", None).is_empty());

        // Short legacy code resolution & mismatch detection
        assert!(matches!(
            resolve_subdivision_for_country("US", "CA"),
            SubdivisionResolution::Canonical { ref code, .. } if code == "US-CA"
        ));
        assert!(matches!(
            resolve_subdivision_for_country("US", "GB-ENG"),
            SubdivisionResolution::CountryMismatch { .. }
        ));
        assert!(matches!(
            resolve_subdivision_for_country("VN", "Custom Ward Area"),
            SubdivisionResolution::UserEntered { .. }
        ));
    }
}
