//! International Address Domain Model (`ferqora-foundation`).
//!
//! Designed for global commerce without imposing one rigid global address schema:
//! - Optional postal codes for countries/territories where postal codes are optional or not used (`HK`, `AE`, `QA`, `IE`, `VN`, etc.).
//! - Multi-level administrative areas supporting State, Province, Region, Territory, Department,
//!   Prefecture, County, Municipality, District, Commune, Ward, Locality, and Dependent Locality.
//! - Zero mandatory `district` field anywhere; preserves legacy Vietnam `Province/City` +
//!   `Ward/Commune` + optional legacy `District` without corrupting historical addresses.
//! - Preserves exact original user-entered text alongside normalized canonical codes.
//! - Keeps billing and shipping addresses separate and models phone numbers as a separate
//!   international contact field with explicit normalization.

use serde::{Deserialize, Serialize};

use crate::{
    geography::{
        lookup_country, resolve_subdivision_for_country, CountryCode, PostalCodeRequirement,
        SubdivisionRequirement, SubdivisionResolution,
    },
    DomainError,
};

/// Single level in a flexible, multi-depth administrative hierarchy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdministrativeAreaEntry {
    /// Administrative level kind (e.g. `state`, `province`, `region`, `department`,
    /// `prefecture`, `county`, `municipality`, `district`, `commune`, `ward`, `emirate`).
    pub kind: String,
    /// Stable ISO 3166-2 or local code when known (optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Display name as entered or localized.
    pub name: String,
    /// Marks legacy administrative units preserved for historical compatibility (e.g. optional
    /// Vietnam district field on historical records).
    #[serde(default)]
    pub is_legacy: bool,
}

/// Separate international contact phone representation preserving raw user input
/// alongside an explicit E.164-oriented normalized representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedPhone {
    /// Exact phone string entered by the user.
    pub raw: String,
    /// Normalized digits with optional leading `+` (stripped of spaces, dashes, parentheses).
    pub normalized: String,
    /// True when the normalized number begins with `+` and has 7..=15 ITU-T E.164 digits.
    pub is_e164_candidate: bool,
}

impl NormalizedPhone {
    /// Explicitly normalizes an international contact phone number without silently inventing
    /// a guessed country calling code.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(DomainError::Validation {
                code: "INVALID_PHONE_NUMBER",
                message: "Phone number cannot be blank when provided".to_string(),
            });
        }
        if trimmed.len() > 40 {
            return Err(DomainError::Validation {
                code: "INVALID_PHONE_NUMBER",
                message: "Phone number exceeds maximum length of 40 characters".to_string(),
            });
        }
        let mut out = String::with_capacity(trimmed.len());
        let mut digit_count = 0usize;
        for (idx, ch) in trimmed.chars().enumerate() {
            if ch == '+' && idx == 0 {
                out.push('+');
            } else if ch.is_ascii_digit() {
                out.push(ch);
                digit_count += 1;
            } else if matches!(ch, ' ' | '-' | '(' | ')' | '.') {
                // Formatting punctuation stripped in normalized form; preserved in `raw`.
            } else {
                return Err(DomainError::Validation {
                    code: "INVALID_PHONE_NUMBER",
                    message: format!("Phone number contains unsupported character '{ch}'"),
                });
            }
        }
        if !(4..=15).contains(&digit_count) {
            return Err(DomainError::Validation {
                code: "INVALID_PHONE_NUMBER",
                message: "Phone number must contain between 4 and 15 digits".to_string(),
            });
        }
        let is_e164_candidate = out.starts_with('+') && (7..=15).contains(&digit_count);
        Ok(Self {
            raw: trimmed.to_string(),
            normalized: out,
            is_e164_candidate,
        })
    }
}

/// Locale-aware form & formatting profile for a country/territory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressFormattingProfile {
    pub country_code: String,
    pub postal_code_requirement: PostalCodeRequirement,
    pub postal_code_label: String,
    pub subdivision_requirement: SubdivisionRequirement,
    pub subdivision_label: String,
    pub locality_label: String,
    pub dependent_locality_label: Option<String>,
    pub supports_legacy_district: bool,
    pub advisory_postal_pattern: Option<String>,
}

/// Returns locale-aware field labels and optionality rules for any officially assigned ISO 3166-1 country.
pub fn address_formatting_profile(
    country_code: &str,
    locale: &str,
) -> Result<AddressFormattingProfile, DomainError> {
    let cc = CountryCode::parse_normalized(country_code)?;
    let meta = cc.metadata();
    let is_vi = locale.trim().to_ascii_lowercase().starts_with("vi");

    let (postal_label, subdiv_label, locality_label, dep_locality_label, legacy_district) =
        match cc.as_str() {
            "US" => ("ZIP Code", "State", "City", None, false),
            "CA" => ("Postal Code", "Province / Territory", "City", None, false),
            "GB" => (
                "Postcode",
                "Nation / County",
                "Town / City",
                Some("Dependent Locality"),
                false,
            ),
            "JP" => (
                "Postal Code",
                "Prefecture",
                "City / Ward",
                Some("Sub-locality / Chome"),
                false,
            ),
            "FR" => (
                "Code postal",
                "Region / Department",
                "City / Commune",
                None,
                false,
            ),
            "DE" => ("Postleitzahl", "State (Land)", "City", None, false),
            "AU" => (
                "Postcode",
                "State / Territory",
                "Suburb / City",
                None,
                false,
            ),
            "AE" => (
                "Postal Code (Not Used)",
                "Emirate",
                "City",
                Some("Area / District"),
                false,
            ),
            "HK" => (
                "Postal Code (Not Used)",
                "Area (Optional)",
                "District / Locality",
                None,
                false,
            ),
            "SG" => ("Postal Code", "Region (Optional)", "Singapore", None, false),
            "IE" => (
                "Eircode (Optional)",
                "County",
                "Town / City",
                Some("Townland / Sub-locality"),
                false,
            ),
            "VN" => {
                if is_vi {
                    (
                        "Mã bưu chính (không bắt buộc)",
                        "Tỉnh / Thành phố",
                        "Thành phố / Khu vực",
                        Some("Phường / Xã"),
                        true,
                    )
                } else {
                    (
                        "Postal Code (Optional)",
                        "Province / Municipality",
                        "City / Locality",
                        Some("Ward / Commune"),
                        true,
                    )
                }
            }
            _ => {
                let sl = match meta.primary_subdivision_kind {
                    "state" => "State",
                    "province" => "Province",
                    "prefecture" => "Prefecture",
                    "department" => "Department",
                    "county" => "County",
                    "canton" => "Canton",
                    "emirate" => "Emirate",
                    "parish" => "Parish",
                    "commune" => "Commune",
                    "district" => "District",
                    "none" => "Region (Not Used)",
                    _ => "State / Province / Region",
                };
                let pl = match meta.postal_code_requirement {
                    PostalCodeRequirement::NotUsed => "Postal Code (Not Used)",
                    PostalCodeRequirement::Optional => "Postal Code (Optional)",
                    PostalCodeRequirement::Required => "Postal Code",
                };
                (pl, sl, "City / Locality", None, false)
            }
        };

    Ok(AddressFormattingProfile {
        country_code: cc.as_str().to_string(),
        postal_code_requirement: meta.postal_code_requirement,
        postal_code_label: postal_label.to_string(),
        subdivision_requirement: meta.subdivision_requirement,
        subdivision_label: subdiv_label.to_string(),
        locality_label: locality_label.to_string(),
        dependent_locality_label: dep_locality_label.map(str::to_string),
        supports_legacy_district: legacy_district,
        advisory_postal_pattern: meta.advisory_postal_pattern.map(str::to_string),
    })
}

/// Complete, backward-compatible international address domain model.
///
/// Field aliases (`company`/`organization`, `city`/`locality`) preserve seamless JSON
/// interoperability with existing Phase 1–5 clients while adding rich international fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InternationalAddress {
    pub recipient_name: String,
    #[serde(default, alias = "company", skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    pub line1: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line2: Option<String>,
    /// Dependent locality such as Ward, Commune, Sub-district, Townland, or Neighborhood.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependent_locality: Option<String>,
    /// City, town, village, or primary locality.
    #[serde(alias = "city")]
    pub locality: String,
    /// Optional legacy or short region code retained for backward compatibility (`US` -> `NY`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    /// Canonical ISO 3166-2 subdivision code when known (e.g. `US-NY`, `VN-SG`, `FR-75C`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subdivision_code: Option<String>,
    /// Flexible multi-level administrative areas (e.g., Province/City + Ward/Commune + optional
    /// legacy District for Vietnam, or Region + Department for France).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub administrative_areas: Vec<AdministrativeAreaEntry>,
    /// Postal/ZIP/Eircode — optional where appropriate (e.g. `HK`, `AE`, `IE`, `VN`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postal_code: Option<String>,
    /// Canonical 2-letter uppercase ISO 3166-1 alpha-2 country/territory code.
    pub country_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_instructions: Option<String>,
    /// Separate international contact phone number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    /// Preserves the exact original user-entered address fields before normalization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_input: Option<serde_json::Value>,
}

/// Advisory warning emitted during international address validation without rejecting valid addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressAdvisoryWarning {
    pub code: String,
    pub field: String,
    pub message: String,
}

/// Normalized international address output alongside preserved user text and advisory warnings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedInternationalAddress {
    pub canonical_country: CountryCode,
    pub subdivision_resolution: Option<SubdivisionResolution>,
    pub normalized_subdivision_code: Option<String>,
    pub normalized_postal_code: Option<String>,
    pub normalized_phone: Option<NormalizedPhone>,
    pub advisory_warnings: Vec<AddressAdvisoryWarning>,
    pub preserved_address: InternationalAddress,
}

impl InternationalAddress {
    /// Validates and normalizes an international address without silently rewriting original user text
    /// or imposing a rigid global postal/district requirement.
    pub fn validate_and_normalize(&self) -> Result<ValidatedInternationalAddress, DomainError> {
        if self.recipient_name.trim().is_empty() || self.line1.trim().is_empty() {
            return Err(DomainError::Validation {
                code: "INVALID_ADDRESS_FIELDS",
                message: "recipient_name and line1 are required".to_string(),
            });
        }
        // City/locality is required except for micro-territories where line1 + country suffices
        let canonical_country = CountryCode::parse_canonical(&self.country_code)?;
        let country_meta = canonical_country.metadata();

        if self.locality.trim().is_empty()
            && !matches!(canonical_country.as_str(), "SG" | "MC" | "VA" | "GI")
        {
            return Err(DomainError::Validation {
                code: "INVALID_ADDRESS_FIELDS",
                message: "city/locality is required for this country".to_string(),
            });
        }

        let mut advisory_warnings = Vec::new();

        // Postal code validation: never enforce globally where optional or not used!
        let cleaned_postal = self
            .postal_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        match country_meta.postal_code_requirement {
            PostalCodeRequirement::Required => {
                if cleaned_postal.is_none() {
                    return Err(DomainError::Validation {
                        code: "POSTAL_CODE_REQUIRED",
                        message: format!(
                            "postal_code is required for country {}",
                            canonical_country.as_str()
                        ),
                    });
                }
            }
            PostalCodeRequirement::Optional | PostalCodeRequirement::NotUsed => {}
        }

        if let Some(ref pc) = cleaned_postal {
            if pc.len() > 32 {
                return Err(DomainError::Validation {
                    code: "INVALID_POSTAL_CODE",
                    message: "postal_code must be at most 32 characters".to_string(),
                });
            }
            if !is_advisory_postal_match(canonical_country.as_str(), pc) {
                advisory_warnings.push(AddressAdvisoryWarning {
                    code: "ADVISORY_POSTAL_FORMAT_MISMATCH".to_string(),
                    field: "postal_code".to_string(),
                    message: format!(
                        "Postal code '{}' does not match common format for {}; preserved without rejection",
                        pc,
                        canonical_country.as_str()
                    ),
                });
            }
        }

        // Subdivision validation: resolve canonical ISO 3166-2 when provided; detect cross-country forgery;
        // safely preserve unknown user-entered subdivisions without rejecting valid international addresses.
        let candidate_sub = self
            .subdivision_code
            .as_deref()
            .or(self.region_code.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut normalized_subdivision_code = None;
        let subdivision_resolution = if let Some(raw_sub) = candidate_sub {
            let res = resolve_subdivision_for_country(canonical_country.as_str(), raw_sub);
            match &res {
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
                SubdivisionResolution::Canonical { code, .. } => {
                    normalized_subdivision_code = Some(code.clone());
                }
                SubdivisionResolution::UserEntered { raw_value } => {
                    advisory_warnings.push(AddressAdvisoryWarning {
                        code: "UNKNOWN_SUBDIVISION_PRESERVED".to_string(),
                        field: "subdivision_code".to_string(),
                        message: format!(
                            "Subdivision '{}' is not in ISO 3166-2 for {}; preserved as user-entered text",
                            raw_value,
                            canonical_country.as_str()
                        ),
                    });
                }
            }
            Some(res)
        } else {
            if country_meta.subdivision_requirement == SubdivisionRequirement::Required {
                advisory_warnings.push(AddressAdvisoryWarning {
                    code: "SUBDIVISION_RECOMMENDED".to_string(),
                    field: "subdivision_code".to_string(),
                    message: format!(
                        "A {} is recommended for deliveries to {}",
                        country_meta.primary_subdivision_kind,
                        canonical_country.as_str()
                    ),
                });
            }
            None
        };

        // Explicit international phone normalization when provided
        let normalized_phone = match self
            .phone
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw_phone) => Some(NormalizedPhone::parse(raw_phone)?),
            None => None,
        };

        // Capture exact original user input snapshot if not already preserved
        let mut preserved = self.clone();
        if preserved.raw_input.is_none() {
            preserved.raw_input = serde_json::to_value(self).ok();
        }
        if preserved.subdivision_code.is_none() {
            preserved.subdivision_code = normalized_subdivision_code.clone();
        }

        Ok(ValidatedInternationalAddress {
            canonical_country,
            subdivision_resolution,
            normalized_subdivision_code,
            normalized_postal_code: cleaned_postal,
            normalized_phone,
            advisory_warnings,
            preserved_address: preserved,
        })
    }

    /// Formats the address for human display using locale-aware ordering without altering stored fields.
    #[must_use]
    pub fn format_display_lines(&self, locale: &str) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.recipient_name.trim().is_empty() {
            lines.push(self.recipient_name.trim().to_string());
        }
        if let Some(org) = self
            .organization
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            lines.push(org.to_string());
        }
        if !self.line1.trim().is_empty() {
            lines.push(self.line1.trim().to_string());
        }
        if let Some(l2) = self
            .line2
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            lines.push(l2.to_string());
        }

        let mut locality_parts: Vec<String> = Vec::new();
        if let Some(dep) = self
            .dependent_locality
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            locality_parts.push(dep.to_string());
        }
        for area in &self.administrative_areas {
            if !area.name.trim().is_empty() && !locality_parts.iter().any(|p| p == area.name.trim())
            {
                locality_parts.push(area.name.trim().to_string());
            }
        }
        if !self.locality.trim().is_empty()
            && !locality_parts.iter().any(|p| p == self.locality.trim())
        {
            locality_parts.push(self.locality.trim().to_string());
        }
        if let Some(sub) = self
            .subdivision_code
            .as_deref()
            .or(self.region_code.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            locality_parts.push(sub.to_string());
        }
        if let Some(pc) = self
            .postal_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            locality_parts.push(pc.to_string());
        }
        if !locality_parts.is_empty() {
            lines.push(locality_parts.join(", "));
        }

        let country_name = lookup_country(&self.country_code)
            .map_or(self.country_code.as_str(), |m| m.display_name(locale));
        lines.push(country_name.to_string());
        lines
    }
}

/// Lightweight, dependency-free advisory check for common country postal formats.
/// NEVER used to reject valid international addresses — returns `false` only to emit an advisory warning.
fn is_advisory_postal_match(country: &str, raw: &str) -> bool {
    let s = raw.trim();
    match country {
        "US" => {
            (s.len() == 5 && s.bytes().all(|b| b.is_ascii_digit()))
                || (s.len() == 10
                    && s.as_bytes()[5] == b'-'
                    && s[..5].bytes().all(|b| b.is_ascii_digit())
                    && s[6..].bytes().all(|b| b.is_ascii_digit()))
        }
        "DE" | "FR" | "ES" | "IT" | "MX" | "KR" => {
            s.len() == 5 && s.bytes().all(|b| b.is_ascii_digit())
        }
        "AU" | "CH" | "NZ" => s.len() == 4 && s.bytes().all(|b| b.is_ascii_digit()),
        "SG" | "IN" | "CN" => s.len() == 6 && s.bytes().all(|b| b.is_ascii_digit()),
        "VN" => (5..=6).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()),
        "JP" => {
            let digits: String = s.chars().filter(|c| *c != '-').collect();
            digits.len() == 7 && digits.bytes().all(|b| b.is_ascii_digit())
        }
        "CA" => {
            let compact: Vec<u8> = s
                .bytes()
                .filter(|b| !b.is_ascii_whitespace())
                .map(|b| b.to_ascii_uppercase())
                .collect();
            compact.len() == 6
                && compact[0].is_ascii_uppercase()
                && compact[1].is_ascii_digit()
                && compact[2].is_ascii_uppercase()
                && compact[3].is_ascii_digit()
                && compact[4].is_ascii_uppercase()
                && compact[5].is_ascii_digit()
        }
        "GB" => {
            let compact: Vec<u8> = s
                .bytes()
                .filter(|b| !b.is_ascii_whitespace())
                .map(|b| b.to_ascii_uppercase())
                .collect();
            (5..=7).contains(&compact.len())
                && compact[0].is_ascii_uppercase()
                && compact[compact.len() - 1].is_ascii_uppercase()
                && compact[compact.len() - 2].is_ascii_uppercase()
                && compact[compact.len() - 3].is_ascii_digit()
        }
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supports_non_postal_and_optional_postal_countries() {
        let hk = InternationalAddress {
            recipient_name: "Mei Ling".to_string(),
            organization: Some("Harbour Co".to_string()),
            line1: "18 Connaught Road Central".to_string(),
            line2: None,
            dependent_locality: Some("Central".to_string()),
            locality: "Hong Kong".to_string(),
            region_code: None,
            subdivision_code: None,
            administrative_areas: vec![],
            postal_code: None,
            country_code: "HK".to_string(),
            delivery_instructions: Some("Leave with building concierge".to_string()),
            phone: Some("+852 2123-4567".to_string()),
            raw_input: None,
        };
        let validated = hk
            .validate_and_normalize()
            .expect("HK without postal code must pass");
        assert_eq!(validated.canonical_country.as_str(), "HK");
        assert_eq!(validated.normalized_postal_code, None);
        assert_eq!(
            validated
                .normalized_phone
                .as_ref()
                .map(|p| p.normalized.as_str()),
            Some("+85221234567")
        );
        assert!(
            validated
                .normalized_phone
                .as_ref()
                .expect("phone")
                .is_e164_candidate
        );

        let ae = InternationalAddress {
            recipient_name: "Layla Hassan".to_string(),
            organization: None,
            line1: "Boulevard Plaza Tower 1".to_string(),
            line2: None,
            dependent_locality: Some("Downtown Dubai".to_string()),
            locality: "Dubai".to_string(),
            region_code: Some("DU".to_string()),
            subdivision_code: None,
            administrative_areas: vec![],
            postal_code: None,
            country_code: "AE".to_string(),
            delivery_instructions: None,
            phone: Some("+971 50 123 4567".to_string()),
            raw_input: None,
        };
        let ae_val = ae
            .validate_and_normalize()
            .expect("AE without postal code must pass");
        assert_eq!(ae_val.normalized_subdivision_code.as_deref(), Some("AE-DU"));
    }

    #[test]
    fn requires_postal_for_us_and_emits_advisory_without_rejecting_unusual_format() {
        let us_missing = InternationalAddress {
            recipient_name: "Ada Lovelace".to_string(),
            organization: None,
            line1: "100 Main St".to_string(),
            line2: None,
            dependent_locality: None,
            locality: "New York".to_string(),
            region_code: Some("NY".to_string()),
            subdivision_code: None,
            administrative_areas: vec![],
            postal_code: None,
            country_code: "US".to_string(),
            delivery_instructions: None,
            phone: None,
            raw_input: None,
        };
        assert!(matches!(
            us_missing.validate_and_normalize().unwrap_err(),
            DomainError::Validation {
                code: "POSTAL_CODE_REQUIRED",
                ..
            }
        ));

        let mut us_unusual = us_missing;
        us_unusual.postal_code = Some("APO 99".to_string());
        let ok = us_unusual
            .validate_and_normalize()
            .expect("advisory postal format mismatch must NOT reject valid address");
        assert_eq!(ok.normalized_subdivision_code.as_deref(), Some("US-NY"));
        assert!(ok
            .advisory_warnings
            .iter()
            .any(|w| w.code == "ADVISORY_POSTAL_FORMAT_MISMATCH"));
    }

    #[test]
    fn preserves_vietnam_province_ward_and_optional_legacy_district_without_requiring_district() {
        // Modern Vietnam address (Province/City + Ward/Commune, NO District, optional postal code)
        let vn_modern = InternationalAddress {
            recipient_name: "Nguyễn Minh Anh".to_string(),
            organization: None,
            line1: "123 Lê Lợi".to_string(),
            line2: None,
            dependent_locality: Some("Phường Bến Nghé".to_string()),
            locality: "Thành phố Hồ Chí Minh".to_string(),
            region_code: Some("SG".to_string()),
            subdivision_code: Some("VN-SG".to_string()),
            administrative_areas: vec![
                AdministrativeAreaEntry {
                    kind: "municipality".to_string(),
                    code: Some("VN-SG".to_string()),
                    name: "Thành phố Hồ Chí Minh".to_string(),
                    is_legacy: false,
                },
                AdministrativeAreaEntry {
                    kind: "ward".to_string(),
                    code: None,
                    name: "Phường Bến Nghé".to_string(),
                    is_legacy: false,
                },
            ],
            postal_code: None,
            country_code: "VN".to_string(),
            delivery_instructions: None,
            phone: Some("+84 90 123 4567".to_string()),
            raw_input: None,
        };
        let res = vn_modern
            .validate_and_normalize()
            .expect("VN without district passes");
        assert_eq!(res.normalized_subdivision_code.as_deref(), Some("VN-SG"));

        // Historical Vietnam address with optional legacy District preserved intact
        let mut vn_legacy = vn_modern;
        vn_legacy.administrative_areas.insert(
            1,
            AdministrativeAreaEntry {
                kind: "district".to_string(),
                code: None,
                name: "Quận 1".to_string(),
                is_legacy: true,
            },
        );
        let res_legacy = vn_legacy
            .validate_and_normalize()
            .expect("VN legacy district preserved");
        assert_eq!(res_legacy.preserved_address.administrative_areas.len(), 3);
        assert!(res_legacy.preserved_address.administrative_areas[1].is_legacy);
        assert!(res_legacy.preserved_address.raw_input.is_some());
    }

    #[test]
    fn rejects_cross_country_forged_subdivision_and_preserves_unknown_user_subdivision() {
        let forged = InternationalAddress {
            recipient_name: "Test".to_string(),
            organization: None,
            line1: "10 Downing St".to_string(),
            line2: None,
            dependent_locality: None,
            locality: "London".to_string(),
            region_code: None,
            subdivision_code: Some("US-CA".to_string()),
            administrative_areas: vec![],
            postal_code: Some("SW1A 2AA".to_string()),
            country_code: "GB".to_string(),
            delivery_instructions: None,
            phone: None,
            raw_input: None,
        };
        assert!(matches!(
            forged.validate_and_normalize().unwrap_err(),
            DomainError::Validation {
                code: "SUBDIVISION_COUNTRY_MISMATCH",
                ..
            }
        ));

        let unknown_sub = InternationalAddress {
            subdivision_code: Some("Greater Central District".to_string()),
            ..forged
        };
        let ok = unknown_sub
            .validate_and_normalize()
            .expect("unknown subdivision safely preserved");
        assert!(ok
            .advisory_warnings
            .iter()
            .any(|w| w.code == "UNKNOWN_SUBDIVISION_PRESERVED"));
    }
}
