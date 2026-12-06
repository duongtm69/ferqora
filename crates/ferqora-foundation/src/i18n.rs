//! Global Internationalization (i18n), Canonical BCP 47 Locale Resolution,
//! Translation Workflow State Machine, Safe Interpolation, and IANA Timezone Validation (`L0`).
//!
//! Governance invariants:
//! - A BCP 47 locale NEVER implies commercial country readiness, transaction currency,
//!   tax jurisdiction, or shipping eligibility.
//! - A country may have multiple IANA timezones; never hardcode one timezone per country.
//! - Machine-generated translations must NEVER auto-publish without merchant approval.

use std::{collections::HashMap, str::FromStr};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::DomainError;

pub const PLATFORM_FALLBACK_LOCALE: &str = "en-US";
pub const MAX_LOCALE_TAG_LEN: usize = 35;
pub const MAX_TRANSLATION_IMPORT_ITEMS: usize = 500;
pub const MAX_TRANSLATION_TEXT_BYTES: usize = 32_768;

// =============================================================================
// 1. CANONICAL BCP 47 LOCALE IDENTIFIER & RTL DETECTION
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TextDirection {
    Ltr,
    Rtl,
}

impl TextDirection {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ltr => "ltr",
            Self::Rtl => "rtl",
        }
    }
}

/// Canonical validated BCP 47 language tag (language[-Script][-REGION]).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LocaleTag {
    pub canonical: String,
    pub language: String,
    pub script: Option<String>,
    pub region: Option<String>,
    pub direction: TextDirection,
}

impl LocaleTag {
    /// Parses and canonicalizes a BCP 47 locale tag while strictly rejecting path traversal,
    /// control characters, HTML/script injection, and oversized tags.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_LOCALE_TAG_LEN {
            return Err(DomainError::Validation {
                code: "INVALID_LOCALE_TAG",
                message: "Locale tag must be between 1 and 35 characters".to_string(),
            });
        }
        if trimmed.contains("..")
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(DomainError::Validation {
                code: "INVALID_LOCALE_TAG",
                message: format!("Malformed or unsafe BCP 47 locale tag '{trimmed}'"),
            });
        }

        let normalized = trimmed.replace('_', "-");
        let parts: Vec<&str> = normalized.split('-').collect();
        if parts.is_empty() || parts.len() > 3 || parts.iter().any(|p| p.is_empty()) {
            return Err(DomainError::Validation {
                code: "INVALID_LOCALE_TAG",
                message: format!("Invalid BCP 47 subtag structure in '{trimmed}'"),
            });
        }

        // Primary language subtag: 2-3 ASCII letters
        let lang_part = parts[0];
        if !(2..=3).contains(&lang_part.len())
            || !lang_part.bytes().all(|b| b.is_ascii_alphabetic())
        {
            return Err(DomainError::Validation {
                code: "INVALID_LOCALE_TAG",
                message: format!("Invalid BCP 47 primary language subtag '{lang_part}'"),
            });
        }
        let language = lang_part.to_ascii_lowercase();

        let mut script: Option<String> = None;
        let mut region: Option<String> = None;

        for subtag in &parts[1..] {
            if subtag.len() == 4
                && subtag.bytes().all(|b| b.is_ascii_alphabetic())
                && script.is_none()
                && region.is_none()
            {
                let mut chars = subtag.chars();
                let first = chars
                    .next()
                    .map(|c| c.to_ascii_uppercase())
                    .unwrap_or_default();
                let rest: String = chars.map(|c| c.to_ascii_lowercase()).collect();
                script = Some(format!("{first}{rest}"));
            } else if region.is_none()
                && ((subtag.len() == 2 && subtag.bytes().all(|b| b.is_ascii_alphabetic()))
                    || (subtag.len() == 3 && subtag.bytes().all(|b| b.is_ascii_digit())))
            {
                region = Some(subtag.to_ascii_uppercase());
            } else {
                return Err(DomainError::Validation {
                    code: "INVALID_LOCALE_TAG",
                    message: format!("Invalid BCP 47 subtag '{subtag}' in '{trimmed}'"),
                });
            }
        }

        let mut canonical = language.clone();
        if let Some(ref sc) = script {
            canonical.push('-');
            canonical.push_str(sc);
        }
        if let Some(ref rg) = region {
            canonical.push('-');
            canonical.push_str(rg);
        }

        let direction = if matches!(
            language.as_str(),
            "ar" | "he" | "fa" | "ur" | "ps" | "yi" | "dv"
        ) {
            TextDirection::Rtl
        } else {
            TextDirection::Ltr
        };

        Ok(Self {
            canonical,
            language,
            script,
            region,
            direction,
        })
    }

    /// Produces a deterministic, guaranteed loop-free fallback chain for content lookup.
    #[must_use]
    pub fn fallback_chain(&self, merchant_default: &str, merchant_fallback: &str) -> Vec<String> {
        let mut chain = Vec::with_capacity(6);
        let mut push_unique = |val: String| {
            if !val.is_empty()
                && !chain
                    .iter()
                    .any(|existing: &String| existing.eq_ignore_ascii_case(&val))
            {
                chain.push(val);
            }
        };

        push_unique(self.canonical.clone());
        if let Some(ref sc) = self.script {
            push_unique(format!("{}-{sc}", self.language));
        }
        push_unique(self.language.clone());
        if let Ok(md) = Self::parse(merchant_default) {
            push_unique(md.canonical);
        }
        if let Ok(mf) = Self::parse(merchant_fallback) {
            push_unique(mf.canonical);
        }
        push_unique(PLATFORM_FALLBACK_LOCALE.to_string());
        chain
    }
}

// =============================================================================
// 2. DETERMINISTIC 5-TIER LOCALE RESOLUTION
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocaleResolutionSource {
    CustomerPreference,
    StorefrontSelection,
    MerchantDefault,
    MerchantFallback,
    PlatformFallback,
}

#[derive(Debug, Clone, Serialize)]
pub struct LocaleResolutionInput<'a> {
    pub customer_preference: Option<&'a str>,
    pub storefront_selected: Option<&'a str>,
    pub accept_language_header: Option<&'a str>,
    pub merchant_default: &'a str,
    pub merchant_fallback: &'a str,
    pub enabled_locales: &'a [String],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocaleResolutionResult {
    pub resolved_locale: String,
    pub direction: TextDirection,
    pub source: LocaleResolutionSource,
    pub fallback_chain: Vec<String>,
    /// Advisory suggestion derived from `Accept-Language` ONLY (never silently overrides saved selection).
    pub browser_suggested_locale: Option<String>,
}

fn match_enabled_locale(candidate: &str, enabled_locales: &[String]) -> Option<LocaleTag> {
    let parsed = LocaleTag::parse(candidate).ok()?;
    // 1. Exact canonical match
    for e in enabled_locales {
        if let Ok(ep) = LocaleTag::parse(e) {
            if ep.canonical.eq_ignore_ascii_case(&parsed.canonical) {
                return Some(ep);
            }
        }
    }
    // 2. Language+script or primary language match
    for e in enabled_locales {
        if let Ok(ep) = LocaleTag::parse(e) {
            if ep.language == parsed.language
                && (parsed.script.is_none() || ep.script == parsed.script)
            {
                return Some(ep);
            }
        }
    }
    None
}

/// Parses an HTTP `Accept-Language` header into an advisory suggestion among `enabled_locales`.
/// Never overrides a saved customer or storefront selection.
#[must_use]
pub fn suggest_locale_from_accept_language(
    header: &str,
    enabled_locales: &[String],
) -> Option<String> {
    let mut ranked: Vec<(f32, usize, &str)> = Vec::new();
    for (idx, part) in header.split(',').enumerate() {
        let mut segs = part.trim().split(';');
        let Some(tag) = segs
            .next()
            .map(str::trim)
            .filter(|t| !t.is_empty() && *t != "*")
        else {
            continue;
        };
        let mut q = 1.0_f32;
        for param in segs {
            if let Some(val) = param.trim().strip_prefix("q=") {
                if let Ok(parsed_q) = val.trim().parse::<f32>() {
                    q = parsed_q.clamp(0.0, 1.0);
                }
            }
        }
        if q > 0.0 {
            ranked.push((q, idx, tag));
        }
    }
    ranked.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.cmp(&b.1))
    });
    for (_, _, tag) in ranked {
        if let Some(matched) = match_enabled_locale(tag, enabled_locales) {
            return Some(matched.canonical);
        }
    }
    None
}

/// Deterministic 5-tier locale resolution that NEVER infers country readiness, currency, or tax.
#[must_use]
pub fn resolve_locale(input: &LocaleResolutionInput<'_>) -> LocaleResolutionResult {
    let browser_suggested_locale = input
        .accept_language_header
        .and_then(|h| suggest_locale_from_accept_language(h, input.enabled_locales));

    let (chosen, source) = if let Some(pref) = input
        .customer_preference
        .and_then(|p| match_enabled_locale(p, input.enabled_locales))
    {
        (pref, LocaleResolutionSource::CustomerPreference)
    } else if let Some(sel) = input
        .storefront_selected
        .and_then(|s| match_enabled_locale(s, input.enabled_locales))
    {
        (sel, LocaleResolutionSource::StorefrontSelection)
    } else if let Ok(md) = LocaleTag::parse(input.merchant_default) {
        (md, LocaleResolutionSource::MerchantDefault)
    } else if let Ok(mf) = LocaleTag::parse(input.merchant_fallback) {
        (mf, LocaleResolutionSource::MerchantFallback)
    } else {
        (
            LocaleTag::parse(PLATFORM_FALLBACK_LOCALE).expect("platform fallback valid"),
            LocaleResolutionSource::PlatformFallback,
        )
    };

    let fallback_chain = chosen.fallback_chain(input.merchant_default, input.merchant_fallback);

    LocaleResolutionResult {
        resolved_locale: chosen.canonical,
        direction: chosen.direction,
        source,
        fallback_chain,
        browser_suggested_locale,
    }
}

// =============================================================================
// 3. IANA TIMEZONE VALIDATION (MULTI-TIMEZONE AWARE)
// =============================================================================

const ALLOWED_IANA_AREAS: &[&str] = &[
    "Africa",
    "America",
    "Antarctica",
    "Arctic",
    "Asia",
    "Atlantic",
    "Australia",
    "Etc",
    "Europe",
    "Indian",
    "Pacific",
];

/// Validates canonical IANA timezone identifiers (e.g., `UTC`, `America/New_York`,
/// `America/Los_Angeles`, `Asia/Ho_Chi_Minh`, `Europe/Berlin`, `Asia/Tokyo`, `Asia/Riyadh`).
/// Supports multiple timezones per country and rejects traversal/malformed values.
pub fn validate_iana_timezone(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed == "UTC" || trimmed == "Etc/UTC" {
        return Ok(trimmed.to_string());
    }
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.contains("..") || trimmed.contains('\\')
    {
        return Err(DomainError::Validation {
            code: "INVALID_IANA_TIMEZONE",
            message: format!("Invalid IANA timezone identifier '{trimmed}'"),
        });
    }
    let segments: Vec<&str> = trimmed.split('/').collect();
    if !(2..=3).contains(&segments.len()) {
        return Err(DomainError::Validation {
            code: "INVALID_IANA_TIMEZONE",
            message: format!("IANA timezone must be 'UTC' or Area/Location (got '{trimmed}')"),
        });
    }
    if !ALLOWED_IANA_AREAS.contains(&segments[0]) {
        return Err(DomainError::Validation {
            code: "INVALID_IANA_TIMEZONE",
            message: format!("Unsupported IANA timezone area '{}'", segments[0]),
        });
    }
    for seg in &segments[1..] {
        if seg.is_empty()
            || !seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'+'))
        {
            return Err(DomainError::Validation {
                code: "INVALID_IANA_TIMEZONE",
                message: format!("Invalid IANA timezone location segment '{seg}'"),
            });
        }
    }
    Ok(trimmed.to_string())
}

// =============================================================================
// 4. TRANSLATION WORKFLOW STATE MACHINE & SAFE INTERPOLATION
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TranslationEntityType {
    Product,
    Variant,
    Category,
    Collection,
    Media,
    ContentBlock,
}

impl TranslationEntityType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Product => "product",
            Self::Variant => "variant",
            Self::Category => "category",
            Self::Collection => "collection",
            Self::Media => "media",
            Self::ContentBlock => "content_block",
        }
    }
}

impl FromStr for TranslationEntityType {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "product" => Ok(Self::Product),
            "variant" => Ok(Self::Variant),
            "category" => Ok(Self::Category),
            "collection" => Ok(Self::Collection),
            "media" => Ok(Self::Media),
            "content_block" => Ok(Self::ContentBlock),
            other => Err(DomainError::Validation {
                code: "INVALID_TRANSLATION_ENTITY_TYPE",
                message: format!("Unsupported translation entity type '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TranslationStatus {
    NotTranslated,
    Draft,
    NeedsReview,
    Approved,
    Published,
}

impl TranslationStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotTranslated => "not_translated",
            Self::Draft => "draft",
            Self::NeedsReview => "needs_review",
            Self::Approved => "approved",
            Self::Published => "published",
        }
    }
}

impl FromStr for TranslationStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "not_translated" => Ok(Self::NotTranslated),
            "draft" => Ok(Self::Draft),
            "needs_review" => Ok(Self::NeedsReview),
            "approved" => Ok(Self::Approved),
            "published" => Ok(Self::Published),
            other => Err(DomainError::Validation {
                code: "INVALID_TRANSLATION_STATUS",
                message: format!("Unsupported translation status '{other}'"),
            }),
        }
    }
}

/// Validates that machine-generated translations cannot be published without explicit merchant approval.
pub fn validate_translation_publication(
    is_machine_generated: bool,
    approved_by: Option<Uuid>,
) -> Result<(), DomainError> {
    if is_machine_generated && approved_by.is_none() {
        return Err(DomainError::Forbidden {
            code: "MACHINE_TRANSLATION_APPROVAL_REQUIRED",
            message: "Machine-generated translations must be reviewed and approved by an authorized merchant user before publishing".to_string(),
        });
    }
    Ok(())
}

/// Validates a localized URL slug (safe lowercase Unicode/ASCII slug, zero traversal/HTML).
pub fn validate_localized_slug(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim().to_lowercase();
    if trimmed.is_empty() || trimmed.len() > 160 {
        return Err(DomainError::Validation {
            code: "INVALID_LOCALIZED_SLUG",
            message: "Localized slug must be 1..=160 characters".to_string(),
        });
    }
    if trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('<')
        || trimmed.contains('>')
        || trimmed.contains('"')
        || trimmed.contains('\'')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(DomainError::Validation {
            code: "INVALID_LOCALIZED_SLUG",
            message: format!("Localized slug '{trimmed}' contains unsafe or disallowed characters"),
        });
    }
    Ok(trimmed)
}

/// Escapes HTML metacharacters to prevent XSS/script injection in interpolated UI messages.
#[must_use]
pub fn escape_html_interpolation(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

/// Formats a parameterized translation template with HTML-escaped parameter substitution
/// and optional simple pluralization (`{count}` + `one`/`other`).
#[must_use]
pub fn render_safe_localized_message(
    singular_template: &str,
    plural_template: Option<&str>,
    count: Option<i64>,
    params: &HashMap<String, String>,
) -> String {
    let base = match (count, plural_template) {
        (Some(n), Some(pl)) if n != 1 => pl,
        _ => singular_template,
    };
    let mut out = base.to_string();
    if let Some(n) = count {
        out = out.replace("{count}", &n.to_string());
    }
    for (k, v) in params {
        let placeholder = format!("{{{k}}}");
        out = out.replace(&placeholder, &escape_html_interpolation(v));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcp47_parser_normalizes_detects_rtl_and_blocks_traversal() {
        let en = LocaleTag::parse("en_us").unwrap();
        assert_eq!(en.canonical, "en-US");
        assert_eq!(en.direction, TextDirection::Ltr);

        let zh = LocaleTag::parse("zh-hans-cn").unwrap();
        assert_eq!(zh.canonical, "zh-Hans-CN");
        assert_eq!(zh.script.as_deref(), Some("Hans"));
        assert_eq!(zh.region.as_deref(), Some("CN"));

        let ar = LocaleTag::parse("ar-sa").unwrap();
        assert_eq!(ar.canonical, "ar-SA");
        assert_eq!(ar.direction, TextDirection::Rtl);

        assert!(LocaleTag::parse("../etc/passwd").is_err());
        assert!(LocaleTag::parse("<script>").is_err());
        assert!(LocaleTag::parse("a".repeat(40).as_str()).is_err());
    }

    #[test]
    fn fallback_chain_is_deterministic_and_loop_free() {
        let tag = LocaleTag::parse("zh-Hans-SG").unwrap();
        let chain = tag.fallback_chain("vi-VN", "en-US");
        assert_eq!(chain, vec!["zh-Hans-SG", "zh-Hans", "zh", "vi-VN", "en-US"]);

        // Same merchant default & fallback produces zero duplicate/loop entries
        let en = LocaleTag::parse("en-US").unwrap();
        let chain_en = en.fallback_chain("en-US", "en-US");
        assert_eq!(chain_en, vec!["en-US", "en"]);
    }

    #[test]
    fn locale_resolution_precedence_never_overrides_customer_preference_with_accept_language() {
        let enabled = vec![
            "en-US".to_string(),
            "vi-VN".to_string(),
            "ja-JP".to_string(),
            "ar-SA".to_string(),
        ];
        let res = resolve_locale(&LocaleResolutionInput {
            customer_preference: Some("ja-JP"),
            storefront_selected: Some("vi-VN"),
            accept_language_header: Some("ar-SA,vi-VN;q=0.9,en-US;q=0.8"),
            merchant_default: "en-US",
            merchant_fallback: "en-US",
            enabled_locales: &enabled,
        });
        assert_eq!(res.resolved_locale, "ja-JP");
        assert_eq!(res.source, LocaleResolutionSource::CustomerPreference);
        // Browser header is suggestion-only
        assert_eq!(res.browser_suggested_locale.as_deref(), Some("ar-SA"));
    }

    #[test]
    fn iana_timezone_supports_multiple_zones_per_country_and_rejects_malformed() {
        assert!(validate_iana_timezone("UTC").is_ok());
        assert!(validate_iana_timezone("America/New_York").is_ok());
        assert!(validate_iana_timezone("America/Los_Angeles").is_ok());
        assert!(validate_iana_timezone("Asia/Ho_Chi_Minh").is_ok());
        assert!(validate_iana_timezone("Asia/Tokyo").is_ok());
        assert!(validate_iana_timezone("Asia/Riyadh").is_ok());
        assert!(validate_iana_timezone("Invalid/Zone").is_err());
        assert!(validate_iana_timezone("../Etc/UTC").is_err());
    }

    #[test]
    fn machine_translation_auto_publish_blocked_and_interpolation_escapes_html() {
        assert!(validate_translation_publication(true, None).is_err());
        assert!(validate_translation_publication(true, Some(Uuid::new_v4())).is_ok());
        assert!(validate_translation_publication(false, None).is_ok());

        let mut params = HashMap::new();
        params.insert("name".to_string(), "<script>alert(1)</script>".to_string());
        let msg = render_safe_localized_message(
            "Hello {name}, {count} item",
            Some("Hello {name}, {count} items"),
            Some(3),
            &params,
        );
        assert_eq!(msg, "Hello &lt;script&gt;alert(1)&lt;/script&gt;, 3 items");
    }
}
