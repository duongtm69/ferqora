//! `ferqora-shipping` — Layer 2 (`L2`) deterministic shipping zones, geographic precedence,
//! tiered & weight-based rate calculation, dimensional weight contracts, and PostgreSQL persistence.
//!
//! Ownership (`docs/02-architecture.md`):
//! - Tables: `shipping_zones`, `shipping_methods`, `shipping_rates`
//! - Allowed internal crate dependencies: `L0`, `ferqora-store`, `ferqora-catalog`

use std::str::FromStr;

use chrono::{DateTime, Utc};
use ferqora_foundation::{
    CurrencyCode, DomainError, Money, OutboxEventId, PaginationLimit, RequestId, UserId, VariantId,
};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

// =============================================================================
// 1. SHIPPING DOMAIN MODEL (P3-04-01)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippingZone {
    pub id: Uuid,
    pub store_id: Uuid,
    pub name: String,
    pub country_codes: Vec<String>,
    pub region_codes: Vec<String>,
    pub postal_prefixes: Vec<String>,
    pub priority: i32,
    pub is_fallback: bool,
    pub active: bool,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippingMethod {
    pub id: Uuid,
    pub store_id: Uuid,
    pub zone_id: Uuid,
    pub code: String,
    pub name: String,
    pub carrier_code: Option<String>,
    pub estimated_days_min: Option<u16>,
    pub estimated_days_max: Option<u16>,
    pub tax_class: String,
    pub priority: i32,
    pub max_weight_grams: Option<u32>,
    pub allowed_shipping_classes: Vec<String>,
    pub active: bool,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShippingRateType {
    Flat,
    SubtotalTiered,
    WeightTiered,
    Free,
}

impl ShippingRateType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Flat => "flat",
            Self::SubtotalTiered => "subtotal_tiered",
            Self::WeightTiered => "weight_tiered",
            Self::Free => "free",
        }
    }
}

impl FromStr for ShippingRateType {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "flat" => Ok(Self::Flat),
            "subtotal_tiered" => Ok(Self::SubtotalTiered),
            "weight_tiered" => Ok(Self::WeightTiered),
            "free" => Ok(Self::Free),
            other => Err(DomainError::Validation {
                code: "INVALID_SHIPPING_RATE_TYPE",
                message: format!(
                    "Unknown shipping rate_type '{other}' (expected flat, subtotal_tiered, weight_tiered, or free)"
                ),
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippingRate {
    pub id: Uuid,
    pub store_id: Uuid,
    pub method_id: Uuid,
    pub currency: CurrencyCode,
    pub rate_type: ShippingRateType,
    pub min_subtotal_minor: i64,
    pub max_subtotal_minor: Option<i64>,
    pub min_weight_grams: u32,
    pub max_weight_grams: Option<u32>,
    pub amount: Money,
    pub free_over_subtotal: Option<Money>,
    pub priority: i32,
    pub active: bool,
    pub version: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippingAddress {
    pub country_code: String,
    pub region_code: Option<String>,
    pub postal_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormalizedDestination {
    pub country_code: String,
    pub region_code: Option<String>,
    pub postal_code: Option<String>,
}

pub fn normalize_postal_token(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

impl ShippingAddress {
    pub fn validate_and_normalize(&self) -> Result<NormalizedDestination, DomainError> {
        let cc = self.country_code.trim().to_ascii_uppercase();
        if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(DomainError::Validation {
                code: "INVALID_COUNTRY_CODE",
                message: format!(
                    "Destination country_code '{}' must be a 2-letter ISO-3166-1 alpha-2 code",
                    self.country_code
                ),
            });
        }

        let region_code = self
            .region_code
            .as_deref()
            .map(|r| r.trim().to_ascii_uppercase())
            .filter(|r| !r.is_empty());

        if let Some(ref reg) = region_code {
            if reg.len() > 32
                || !reg
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
            {
                return Err(DomainError::Validation {
                    code: "INVALID_REGION_CODE",
                    message: format!("Invalid region_code '{reg}'"),
                });
            }
        }

        let postal_code = self
            .postal_code
            .as_deref()
            .map(normalize_postal_token)
            .filter(|p| !p.is_empty());

        if let Some(ref p) = postal_code {
            if p.len() < 2 || p.len() > 16 {
                return Err(DomainError::Validation {
                    code: "INVALID_POSTAL_CODE",
                    message:
                        "Normalized postal_code must be between 2 and 16 alphanumeric characters"
                            .to_string(),
                });
            }
        }

        Ok(NormalizedDestination {
            country_code: cc,
            region_code,
            postal_code,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippingPackageLine {
    pub variant_id: VariantId,
    pub sku: String,
    pub quantity: u32,
    pub requires_shipping: bool,
    pub weight_grams: u32,
    pub length_mm: Option<u32>,
    pub width_mm: Option<u32>,
    pub height_mm: Option<u32>,
    #[serde(default = "default_standard_shipping_class")]
    pub shipping_class: String,
}

fn default_standard_shipping_class() -> String {
    "standard".to_string()
}

/// Extensible dimensional-weight contract (`P3-04-03`).
/// Only active when a carrier/store explicitly configures `divisor_mm3_per_gram > 0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DimensionalWeightConfig {
    pub divisor_mm3_per_gram: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippingPackage {
    pub physical_item_count: u32,
    pub total_physical_weight_grams: u32,
    pub dimensional_weight_grams: Option<u32>,
    pub billable_weight_grams: u32,
    pub shipping_classes: Vec<String>,
}

impl ShippingPackage {
    /// Aggregates physical package weight using checked integer arithmetic (`SUM(weight_grams * quantity)`).
    /// Rejects arithmetic overflow with `SHIPPING_WEIGHT_OVERFLOW`.
    pub fn from_lines(
        lines: &[ShippingPackageLine],
        dim_config: Option<DimensionalWeightConfig>,
    ) -> Result<Self, DomainError> {
        let mut physical_item_count: u32 = 0;
        let mut total_physical_weight_grams: u32 = 0;
        let mut total_volume_mm3: u128 = 0;
        let mut has_all_dimensions = false;
        let mut shipping_classes: Vec<String> = Vec::new();

        for line in lines {
            if line.quantity == 0 {
                return Err(DomainError::Validation {
                    code: "INVALID_SHIPPING_LINE_QUANTITY",
                    message: "Shipping line quantity must be >= 1".to_string(),
                });
            }
            if !line.requires_shipping {
                continue;
            }

            physical_item_count =
                physical_item_count
                    .checked_add(line.quantity)
                    .ok_or(DomainError::Validation {
                        code: "SHIPPING_QUANTITY_OVERFLOW",
                        message: "Total physical item quantity overflowed u32".to_string(),
                    })?;

            let line_weight =
                line.weight_grams
                    .checked_mul(line.quantity)
                    .ok_or(DomainError::Validation {
                        code: "SHIPPING_WEIGHT_OVERFLOW",
                        message: format!(
                            "Line weight overflow for SKU '{}' ({}g * {})",
                            line.sku, line.weight_grams, line.quantity
                        ),
                    })?;

            total_physical_weight_grams = total_physical_weight_grams
                .checked_add(line_weight)
                .ok_or(DomainError::Validation {
                    code: "SHIPPING_WEIGHT_OVERFLOW",
                    message: "Cumulative package weight_grams overflowed u32".to_string(),
                })?;

            if let (Some(l), Some(w), Some(h)) = (line.length_mm, line.width_mm, line.height_mm) {
                if l > 0 && w > 0 && h > 0 {
                    has_all_dimensions = true;
                    let unit_vol = u128::from(l) * u128::from(w) * u128::from(h);
                    let line_vol = unit_vol * u128::from(line.quantity);
                    total_volume_mm3 = total_volume_mm3.saturating_add(line_vol);
                }
            }

            let cls = line.shipping_class.trim().to_ascii_lowercase();
            let cls_norm = if cls.is_empty() {
                "standard".to_string()
            } else {
                cls
            };
            if !shipping_classes.contains(&cls_norm) {
                shipping_classes.push(cls_norm);
            }
        }

        shipping_classes.sort();

        let dimensional_weight_grams = match dim_config {
            Some(cfg) if cfg.divisor_mm3_per_gram > 0 && has_all_dimensions => {
                let div = u128::from(cfg.divisor_mm3_per_gram);
                let dim_g = total_volume_mm3.div_ceil(div);
                let dim_u32 = u32::try_from(dim_g).map_err(|_| DomainError::Validation {
                    code: "SHIPPING_WEIGHT_OVERFLOW",
                    message: "Dimensional weight_grams overflowed u32".to_string(),
                })?;
                Some(dim_u32)
            }
            _ => None,
        };

        let billable_weight_grams = match dimensional_weight_grams {
            Some(dw) => total_physical_weight_grams.max(dw),
            None => total_physical_weight_grams,
        };

        Ok(Self {
            physical_item_count,
            total_physical_weight_grams,
            dimensional_weight_grams,
            billable_weight_grams,
            shipping_classes,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "level", rename_all = "snake_case")]
pub enum ZoneMatchLevel {
    PostalPrefix { matched_prefix_len: usize },
    Region,
    Country,
    Fallback,
}

impl ZoneMatchLevel {
    #[must_use]
    pub const fn specificity_rank(self) -> (u8, usize) {
        match self {
            Self::PostalPrefix { matched_prefix_len } => (4, matched_prefix_len),
            Self::Region => (3, 0),
            Self::Country => (2, 0),
            Self::Fallback => (1, 0),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PostalPrefix { .. } => "postal_prefix",
            Self::Region => "region",
            Self::Country => "country",
            Self::Fallback => "fallback",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ShippingEligibility {
    Eligible,
    Ineligible { code: String, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippingQuoteLine {
    pub description: String,
    pub amount: Money,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippingQuote {
    pub method_id: Uuid,
    pub zone_id: Uuid,
    pub zone_name: String,
    pub method_code: String,
    pub method_name: String,
    pub carrier_code: Option<String>,
    pub tax_class: String,
    pub estimated_days_min: Option<u16>,
    pub estimated_days_max: Option<u16>,
    pub rate_id: Uuid,
    pub rate_type: ShippingRateType,
    pub base_amount: Money,
    pub free_threshold_applied: bool,
    pub effective_amount: Money,
    pub zone_match_level: ZoneMatchLevel,
    pub zone_priority: i32,
    pub method_priority: i32,
    pub rate_priority: i32,
    pub config_version: i64,
    pub breakdown_lines: Vec<ShippingQuoteLine>,
    pub rationale: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippingSelection {
    pub selected_quote: ShippingQuote,
    pub available_quotes: Vec<ShippingQuote>,
    pub requires_shipping: bool,
    pub package: ShippingPackage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippingRateContext {
    pub store_id: Uuid,
    pub currency: CurrencyCode,
    pub destination: Option<ShippingAddress>,
    /// Pre-discount merchandise subtotal
    pub pre_discount_subtotal: Money,
    /// Post-discount merchandise subtotal (authoritative basis for subtotal-tiered rates and free-shipping thresholds)
    pub post_discount_subtotal: Money,
    pub lines: Vec<ShippingPackageLine>,
    pub selected_method_id: Option<Uuid>,
    pub dimensional_config: Option<DimensionalWeightConfig>,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippingCalculationResult {
    pub requires_shipping: bool,
    pub package: ShippingPackage,
    pub eligible_quotes: Vec<ShippingQuote>,
    pub selected_quote: Option<ShippingQuote>,
    pub shipping_base_amount: Money,
    pub free_shipping_threshold_applied: bool,
    pub config_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippingCatalogSnapshot {
    pub zones: Vec<ShippingZone>,
    pub methods: Vec<ShippingMethod>,
    pub rates: Vec<ShippingRate>,
}

// Backwards-compatible helper preserved for existing Phase 1/2 unit tests
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum ShippingRateRule {
    Flat {
        amount: Money,
    },
    FreeOverSubtotal {
        threshold: Money,
        standard_amount: Money,
    },
    WeightTiered {
        min_grams: u32,
        max_grams: u32,
        amount: Money,
    },
}

pub struct ShippingQuoteCalculator;

impl ShippingQuoteCalculator {
    pub fn evaluate_rate(
        rule: &ShippingRateRule,
        cart_subtotal: Money,
        total_weight_grams: u32,
        requires_shipping: bool,
    ) -> Result<Money, DomainError> {
        if !requires_shipping {
            return Ok(Money::zero(cart_subtotal.currency()));
        }
        match rule {
            ShippingRateRule::Flat { amount } => {
                if amount.currency() != cart_subtotal.currency() {
                    return Err(DomainError::CurrencyMismatch {
                        expected: cart_subtotal.currency(),
                        actual: amount.currency(),
                    });
                }
                Ok(*amount)
            }
            ShippingRateRule::FreeOverSubtotal {
                threshold,
                standard_amount,
            } => {
                if threshold.currency() != cart_subtotal.currency() {
                    return Err(DomainError::CurrencyMismatch {
                        expected: cart_subtotal.currency(),
                        actual: threshold.currency(),
                    });
                }
                if cart_subtotal.amount_minor() >= threshold.amount_minor() {
                    Ok(Money::zero(cart_subtotal.currency()))
                } else {
                    Ok(*standard_amount)
                }
            }
            ShippingRateRule::WeightTiered {
                min_grams,
                max_grams,
                amount,
            } => {
                if total_weight_grams < *min_grams || total_weight_grams > *max_grams {
                    return Err(DomainError::Validation {
                        code: "SHIPPING_WEIGHT_OUT_OF_RANGE",
                        message: format!(
                            "Weight {total_weight_grams}g outside tier [{min_grams}g, {max_grams}g]"
                        ),
                    });
                }
                Ok(*amount)
            }
        }
    }
}

// =============================================================================
// 2. GEOGRAPHIC ZONE MATCHING & RATE RESOLUTION ENGINE (P3-04-02 & P3-04-03)
// =============================================================================

pub struct ShippingEngine;

impl ShippingEngine {
    /// Evaluates whether `zone` matches `dest` and returns its geographic specificity level.
    #[must_use]
    pub fn match_zone(
        zone: &ShippingZone,
        store_id: Uuid,
        dest: &NormalizedDestination,
    ) -> Option<ZoneMatchLevel> {
        if zone.store_id != store_id || !zone.active {
            return None;
        }

        let country_matches = zone
            .country_codes
            .iter()
            .any(|c| c.trim().eq_ignore_ascii_case(&dest.country_code));

        if !country_matches {
            if zone.is_fallback && zone.country_codes.is_empty() {
                return Some(ZoneMatchLevel::Fallback);
            }
            return None;
        }

        // If region_codes are configured on the zone, destination must match one of them
        let has_region_filter = !zone.region_codes.is_empty();
        if has_region_filter {
            let dest_reg = dest.region_code.as_deref()?;
            let reg_matched = zone
                .region_codes
                .iter()
                .any(|r| r.trim().eq_ignore_ascii_case(dest_reg));
            if !reg_matched {
                return None;
            }
        }

        // If postal_prefixes are configured on the zone, destination must match at least one prefix
        let has_postal_filter = !zone.postal_prefixes.is_empty();
        if has_postal_filter {
            let dest_postal = dest.postal_code.as_deref()?;
            let mut best_prefix_len: Option<usize> = None;
            for raw_prefix in &zone.postal_prefixes {
                let norm_prefix = normalize_postal_token(raw_prefix);
                if !norm_prefix.is_empty() && dest_postal.starts_with(&norm_prefix) {
                    let len = norm_prefix.len();
                    best_prefix_len = Some(best_prefix_len.map_or(len, |cur| cur.max(len)));
                }
            }
            return best_prefix_len.map(|len| ZoneMatchLevel::PostalPrefix {
                matched_prefix_len: len,
            });
        }

        if has_region_filter {
            return Some(ZoneMatchLevel::Region);
        }

        if zone.is_fallback {
            Some(ZoneMatchLevel::Fallback)
        } else {
            Some(ZoneMatchLevel::Country)
        }
    }

    /// Deterministic shipping rate resolution engine.
    ///
    /// Rules:
    /// 1. Digital-only carts (`package.physical_item_count == 0`) require no shipping (`shipping_base_amount = 0`).
    /// 2. Physical/mixed carts require a valid `destination` and at least one eligible zone/method/rate.
    /// 3. Overlapping zone precedence:
    ///    - Zones are matched by specificity (`PostalPrefix(4, len) > Region(3, 0) > Country(2, 0) > Fallback(1, 0)`).
    ///    - Only zones at the highest matched specificity tier that produces at least one eligible method are used,
    ///      so a specific postal/region zone cleanly overrides a broader country/fallback zone.
    /// 4. Subtotal-tiered rates and `free_over_subtotal` thresholds evaluate against `ctx.post_discount_subtotal`.
    /// 5. Weight-tiered rates and `method.max_weight_grams` evaluate against `package.billable_weight_grams`.
    /// 6. Tie-breaking is 100% deterministic:
    ///    `(zone_specificity DESC, zone_priority DESC, method_priority DESC, rate_priority DESC, effective_amount ASC, method_code ASC, rate_id ASC)`.
    pub fn evaluate(
        catalog: &ShippingCatalogSnapshot,
        ctx: &ShippingRateContext,
    ) -> Result<ShippingCalculationResult, DomainError> {
        let currency = ctx.currency;
        if ctx.pre_discount_subtotal.currency() != currency {
            return Err(DomainError::CurrencyMismatch {
                expected: currency,
                actual: ctx.pre_discount_subtotal.currency(),
            });
        }
        if ctx.post_discount_subtotal.currency() != currency {
            return Err(DomainError::CurrencyMismatch {
                expected: currency,
                actual: ctx.post_discount_subtotal.currency(),
            });
        }

        let package = ShippingPackage::from_lines(&ctx.lines, ctx.dimensional_config)?;
        if package.physical_item_count == 0 {
            if ctx.selected_method_id.is_some() {
                return Err(DomainError::Validation {
                    code: "SHIPPING_METHOD_NOT_APPLICABLE_FOR_DIGITAL_CART",
                    message: "Digital-only carts do not accept a physical shipping_method_id"
                        .to_string(),
                });
            }
            return Ok(ShippingCalculationResult {
                requires_shipping: false,
                package,
                eligible_quotes: Vec::new(),
                selected_quote: None,
                shipping_base_amount: Money::zero(currency),
                free_shipping_threshold_applied: false,
                config_fingerprint: "digital:v1".to_string(),
            });
        }

        let raw_dest = ctx
            .destination
            .as_ref()
            .ok_or_else(|| DomainError::Validation {
                code: "SHIPPING_ADDRESS_REQUIRED",
                message: "shipping_address is required when cart contains physical items"
                    .to_string(),
            })?;
        let dest = raw_dest.validate_and_normalize()?;

        // Step 1: Match active zones for store and destination
        let mut matched_zones: Vec<(&ShippingZone, ZoneMatchLevel)> = catalog
            .zones
            .iter()
            .filter_map(|z| Self::match_zone(z, ctx.store_id, &dest).map(|lvl| (z, lvl)))
            .collect();

        if matched_zones.is_empty() {
            return Err(DomainError::Validation {
                code: "SHIPPING_UNAVAILABLE",
                message: format!(
                    "No active shipping zone covers destination country '{}' (region: {:?}, postal: {:?})",
                    dest.country_code, dest.region_code, dest.postal_code
                ),
            });
        }

        matched_zones.sort_by(|(za, la), (zb, lb)| {
            lb.specificity_rank()
                .cmp(&la.specificity_rank())
                .then_with(|| zb.priority.cmp(&za.priority))
                .then_with(|| za.id.cmp(&zb.id))
        });

        let eligible_subtotal_minor = ctx.post_discount_subtotal.amount_minor();
        let billable_weight = package.billable_weight_grams;

        // Step 2: Evaluate methods & rates within matched zones
        let mut all_candidate_quotes: Vec<ShippingQuote> = Vec::new();

        for (zone, match_level) in &matched_zones {
            let zone_methods: Vec<&ShippingMethod> = catalog
                .methods
                .iter()
                .filter(|m| m.store_id == ctx.store_id && m.zone_id == zone.id && m.active)
                .collect();

            for method in zone_methods {
                // Max package weight guard
                if let Some(max_w) = method.max_weight_grams {
                    if billable_weight > max_w {
                        continue;
                    }
                }

                // Shipping class restriction guard
                if !method.allowed_shipping_classes.is_empty() {
                    let all_classes_allowed = package.shipping_classes.iter().all(|pkg_cls| {
                        method
                            .allowed_shipping_classes
                            .iter()
                            .any(|allowed| allowed.trim().eq_ignore_ascii_case(pkg_cls))
                    });
                    if !all_classes_allowed {
                        continue;
                    }
                }

                // Find eligible active rates in `ctx.currency` for this method
                let mut matching_rates: Vec<(&ShippingRate, Money, bool)> = Vec::new();
                for rate in catalog.rates.iter().filter(|r| {
                    r.store_id == ctx.store_id
                        && r.method_id == method.id
                        && r.active
                        && r.currency == currency
                }) {
                    let sub_ok = eligible_subtotal_minor >= rate.min_subtotal_minor
                        && rate
                            .max_subtotal_minor
                            .is_none_or(|max_s| eligible_subtotal_minor <= max_s);
                    let weight_ok = billable_weight >= rate.min_weight_grams
                        && rate
                            .max_weight_grams
                            .is_none_or(|max_w| billable_weight <= max_w);

                    let tier_matches = match rate.rate_type {
                        ShippingRateType::Flat | ShippingRateType::Free => sub_ok && weight_ok,
                        ShippingRateType::SubtotalTiered => sub_ok && weight_ok,
                        ShippingRateType::WeightTiered => weight_ok && sub_ok,
                    };
                    if !tier_matches {
                        continue;
                    }

                    let base_amount = if rate.rate_type == ShippingRateType::Free {
                        Money::zero(currency)
                    } else {
                        rate.amount
                    };

                    let mut free_threshold_applied = false;
                    let effective_amount = if let Some(threshold) = rate.free_over_subtotal {
                        if threshold.currency() != currency {
                            return Err(DomainError::CurrencyMismatch {
                                expected: currency,
                                actual: threshold.currency(),
                            });
                        }
                        if eligible_subtotal_minor >= threshold.amount_minor() {
                            free_threshold_applied = true;
                            Money::zero(currency)
                        } else {
                            base_amount
                        }
                    } else {
                        base_amount
                    };

                    matching_rates.push((rate, effective_amount, free_threshold_applied));
                }

                if matching_rates.is_empty() {
                    continue;
                }

                // Deterministically select the winning rate tier for this method
                matching_rates.sort_by(|(ra, ea, _), (rb, eb, _)| {
                    rb.priority
                        .cmp(&ra.priority)
                        .then_with(|| rb.min_subtotal_minor.cmp(&ra.min_subtotal_minor))
                        .then_with(|| rb.min_weight_grams.cmp(&ra.min_weight_grams))
                        .then_with(|| ea.amount_minor().cmp(&eb.amount_minor()))
                        .then_with(|| ra.id.cmp(&rb.id))
                });

                let (win_rate, effective_amount, free_threshold_applied) = matching_rates[0];
                let base_amount = if win_rate.rate_type == ShippingRateType::Free {
                    Money::zero(currency)
                } else {
                    win_rate.amount
                };

                let config_version = zone
                    .version
                    .saturating_add(method.version)
                    .saturating_add(win_rate.version);

                let mut breakdown_lines = vec![ShippingQuoteLine {
                    description: format!(
                        "{} ({}) base rate",
                        method.name,
                        win_rate.rate_type.as_str()
                    ),
                    amount: base_amount,
                }];
                if free_threshold_applied && base_amount.amount_minor() > 0 {
                    breakdown_lines.push(ShippingQuoteLine {
                        description: "Free shipping threshold met".to_string(),
                        amount: Money::zero(currency),
                    });
                }

                let rationale = format!(
                    "zone={} ({}) method={} rate_type={} weight={}g post_discount_subtotal_minor={} free_threshold={}",
                    zone.name,
                    match_level.as_str(),
                    method.code,
                    win_rate.rate_type.as_str(),
                    billable_weight,
                    eligible_subtotal_minor,
                    free_threshold_applied
                );

                all_candidate_quotes.push(ShippingQuote {
                    method_id: method.id,
                    zone_id: zone.id,
                    zone_name: zone.name.clone(),
                    method_code: method.code.clone(),
                    method_name: method.name.clone(),
                    carrier_code: method.carrier_code.clone(),
                    tax_class: method.tax_class.clone(),
                    estimated_days_min: method.estimated_days_min,
                    estimated_days_max: method.estimated_days_max,
                    rate_id: win_rate.id,
                    rate_type: win_rate.rate_type,
                    base_amount,
                    free_threshold_applied,
                    effective_amount,
                    zone_match_level: *match_level,
                    zone_priority: zone.priority,
                    method_priority: method.priority,
                    rate_priority: win_rate.priority,
                    config_version,
                    breakdown_lines,
                    rationale,
                });
            }
        }

        if all_candidate_quotes.is_empty() {
            return Err(DomainError::Validation {
                code: "SHIPPING_UNAVAILABLE",
                message: format!(
                    "No eligible shipping method/rate found for country '{}', currency {}, weight {}g, subtotal {}",
                    dest.country_code,
                    currency.as_str(),
                    billable_weight,
                    eligible_subtotal_minor
                ),
            });
        }

        // Overlapping zone precedence: if a more specific geographic tier (e.g. PostalPrefix or Region)
        // produced eligible quotes, restrict eligible_quotes to that highest geographic specificity tier
        // (and highest zone_priority within that tier) so broad Country/Fallback zones do not bleed through.
        let top_specificity = all_candidate_quotes
            .iter()
            .map(|q| (q.zone_match_level.specificity_rank(), q.zone_priority))
            .max()
            .unwrap();

        let mut eligible_quotes: Vec<ShippingQuote> = all_candidate_quotes
            .into_iter()
            .filter(|q| (q.zone_match_level.specificity_rank(), q.zone_priority) == top_specificity)
            .collect();

        // Deterministic sort of eligible quotes:
        // 1. method_priority DESC
        // 2. rate_priority DESC
        // 3. effective_amount ASC (customer-favorable lowest shipping fee on priority tie)
        // 4. method_code ASC
        // 5. rate_id ASC
        eligible_quotes.sort_by(|a, b| {
            b.method_priority
                .cmp(&a.method_priority)
                .then_with(|| b.rate_priority.cmp(&a.rate_priority))
                .then_with(|| {
                    a.effective_amount
                        .amount_minor()
                        .cmp(&b.effective_amount.amount_minor())
                })
                .then_with(|| a.method_code.cmp(&b.method_code))
                .then_with(|| a.rate_id.cmp(&b.rate_id))
        });

        let selected_quote = if let Some(req_method_id) = ctx.selected_method_id {
            eligible_quotes
                .iter()
                .find(|q| q.method_id == req_method_id)
                .cloned()
                .ok_or_else(|| DomainError::Validation {
                    code: "SHIPPING_METHOD_INELIGIBLE",
                    message: format!(
                        "Selected shipping_method_id {req_method_id} is not eligible for destination or package constraints"
                    ),
                })?
        } else {
            eligible_quotes[0].clone()
        };

        let mut hasher = Sha256::new();
        hasher.update(selected_quote.method_id.as_bytes());
        hasher.update(selected_quote.rate_id.as_bytes());
        hasher.update(selected_quote.effective_amount.amount_minor().to_le_bytes());
        hasher.update(selected_quote.config_version.to_le_bytes());
        hasher.update(billable_weight.to_le_bytes());
        let config_fingerprint = hex::encode(hasher.finalize());

        Ok(ShippingCalculationResult {
            requires_shipping: true,
            package,
            eligible_quotes,
            shipping_base_amount: selected_quote.effective_amount,
            free_shipping_threshold_applied: selected_quote.free_threshold_applied,
            selected_quote: Some(selected_quote),
            config_fingerprint,
        })
    }
}

// =============================================================================
// 3. POSTGRESQL SHIPPING REPOSITORY (P3-04-04)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateShippingZoneInput {
    pub name: String,
    #[serde(default)]
    pub country_codes: Vec<String>,
    #[serde(default)]
    pub region_codes: Vec<String>,
    #[serde(default)]
    pub postal_prefixes: Vec<String>,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub is_fallback: bool,
    #[serde(default = "default_active_true")]
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateShippingZoneInput {
    pub name: Option<String>,
    pub country_codes: Option<Vec<String>>,
    pub region_codes: Option<Vec<String>>,
    pub postal_prefixes: Option<Vec<String>>,
    pub priority: Option<i32>,
    pub is_fallback: Option<bool>,
    pub active: Option<bool>,
    pub expected_version: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateShippingMethodInput {
    pub zone_id: Uuid,
    pub code: String,
    pub name: String,
    pub carrier_code: Option<String>,
    pub estimated_days_min: Option<u16>,
    pub estimated_days_max: Option<u16>,
    #[serde(default = "default_standard_tax_class")]
    pub tax_class: String,
    #[serde(default)]
    pub priority: i32,
    pub max_weight_grams: Option<u32>,
    #[serde(default)]
    pub allowed_shipping_classes: Vec<String>,
    #[serde(default = "default_active_true")]
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateShippingMethodInput {
    pub name: Option<String>,
    pub carrier_code: Option<String>,
    pub estimated_days_min: Option<u16>,
    pub estimated_days_max: Option<u16>,
    pub priority: Option<i32>,
    pub max_weight_grams: Option<u32>,
    pub allowed_shipping_classes: Option<Vec<String>>,
    pub active: Option<bool>,
    pub expected_version: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateShippingRateInput {
    pub method_id: Uuid,
    pub currency: String,
    #[serde(default = "default_rate_type_flat")]
    pub rate_type: String,
    #[serde(default)]
    pub min_subtotal_minor: i64,
    pub max_subtotal_minor: Option<i64>,
    #[serde(default)]
    pub min_weight_grams: u32,
    pub max_weight_grams: Option<u32>,
    pub amount_minor: i64,
    pub free_over_subtotal_minor: Option<i64>,
    #[serde(default)]
    pub priority: i32,
    #[serde(default = "default_active_true")]
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateShippingRateInput {
    pub amount_minor: Option<i64>,
    pub min_subtotal_minor: Option<i64>,
    pub max_subtotal_minor: Option<i64>,
    pub min_weight_grams: Option<u32>,
    pub max_weight_grams: Option<u32>,
    pub free_over_subtotal_minor: Option<i64>,
    pub priority: Option<i32>,
    pub active: Option<bool>,
    pub expected_version: Option<i64>,
}

fn default_active_true() -> bool {
    true
}

fn default_standard_tax_class() -> String {
    "standard".to_string()
}

fn default_rate_type_flat() -> String {
    "flat".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippingZoneAdminView {
    pub zone: ShippingZone,
    pub methods: Vec<ShippingMethodAdminView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippingMethodAdminView {
    pub method: ShippingMethod,
    pub rates: Vec<ShippingRate>,
}

pub struct PgShippingRepository;

impl PgShippingRepository {
    pub async fn load_catalog_snapshot_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
    ) -> Result<ShippingCatalogSnapshot, DomainError> {
        let store_uuid = scope.store_id().as_uuid();

        type ZoneRowTuple = (
            Uuid,
            String,
            Vec<String>,
            Vec<String>,
            Vec<String>,
            i32,
            bool,
            bool,
            i64,
            DateTime<Utc>,
            DateTime<Utc>,
        );
        let zone_rows: Vec<ZoneRowTuple> = sqlx::query_as(
            r#"
            SELECT
                id,
                name,
                country_codes::text[],
                region_codes,
                postal_prefixes,
                priority,
                is_fallback,
                active,
                version,
                created_at,
                updated_at
              FROM shipping_zones
             WHERE store_id = $1
             ORDER BY priority DESC, id ASC
            "#,
        )
        .bind(store_uuid)
        .fetch_all(&mut **tx)
        .await?;

        let zones: Vec<ShippingZone> = zone_rows
            .into_iter()
            .map(
                |(
                    id,
                    name,
                    cc,
                    rc,
                    pp,
                    priority,
                    is_fallback,
                    active,
                    version,
                    created_at,
                    updated_at,
                )| {
                    ShippingZone {
                        id,
                        store_id: store_uuid,
                        name,
                        country_codes: cc.into_iter().map(|s| s.trim().to_string()).collect(),
                        region_codes: rc,
                        postal_prefixes: pp,
                        priority,
                        is_fallback,
                        active,
                        version,
                        created_at,
                        updated_at,
                    }
                },
            )
            .collect();

        type MethodRowTuple = (
            Uuid,
            Uuid,
            String,
            String,
            Option<String>,
            Option<i16>,
            Option<i16>,
            String,
            i32,
            Option<i32>,
            Vec<String>,
            bool,
            i64,
            DateTime<Utc>,
            DateTime<Utc>,
        );
        let method_rows: Vec<MethodRowTuple> = sqlx::query_as(
            r#"
            SELECT
                id,
                zone_id,
                code,
                name,
                carrier_code,
                estimated_days_min,
                estimated_days_max,
                tax_class,
                priority,
                max_weight_grams,
                allowed_shipping_classes,
                active,
                version,
                created_at,
                updated_at
              FROM shipping_methods
             WHERE store_id = $1
             ORDER BY priority DESC, code ASC
            "#,
        )
        .bind(store_uuid)
        .fetch_all(&mut **tx)
        .await?;

        let methods: Vec<ShippingMethod> = method_rows
            .into_iter()
            .map(
                |(
                    id,
                    zone_id,
                    code,
                    name,
                    carrier_code,
                    d_min,
                    d_max,
                    tax_class,
                    priority,
                    max_w,
                    classes,
                    active,
                    version,
                    created_at,
                    updated_at,
                )| {
                    ShippingMethod {
                        id,
                        store_id: store_uuid,
                        zone_id,
                        code,
                        name,
                        carrier_code,
                        estimated_days_min: d_min.and_then(|v| u16::try_from(v).ok()),
                        estimated_days_max: d_max.and_then(|v| u16::try_from(v).ok()),
                        tax_class,
                        priority,
                        max_weight_grams: max_w.and_then(|v| u32::try_from(v).ok()),
                        allowed_shipping_classes: classes,
                        active,
                        version,
                        created_at,
                        updated_at,
                    }
                },
            )
            .collect();

        type RateRowTuple = (
            Uuid,
            Uuid,
            String,
            String,
            i64,
            Option<i64>,
            i32,
            Option<i32>,
            i64,
            Option<i64>,
            i32,
            bool,
            i64,
            DateTime<Utc>,
            DateTime<Utc>,
        );
        let rate_rows: Vec<RateRowTuple> = sqlx::query_as(
            r#"
            SELECT
                id,
                method_id,
                trim(currency),
                rate_type,
                min_subtotal_minor,
                max_subtotal_minor,
                min_weight_grams,
                max_weight_grams,
                amount_minor,
                free_over_subtotal_minor,
                priority,
                active,
                version,
                created_at,
                updated_at
              FROM shipping_rates
             WHERE store_id = $1
             ORDER BY priority DESC, id ASC
            "#,
        )
        .bind(store_uuid)
        .fetch_all(&mut **tx)
        .await?;

        let mut rates = Vec::with_capacity(rate_rows.len());
        for (
            id,
            method_id,
            curr_str,
            rt_str,
            min_sub,
            max_sub,
            min_w,
            max_w,
            amt_m,
            free_over_m,
            priority,
            active,
            version,
            created_at,
            updated_at,
        ) in rate_rows
        {
            let currency = CurrencyCode::from_str(&curr_str)?;
            let rate_type = ShippingRateType::from_str(&rt_str)?;
            let amount = Money::new(amt_m, currency)?;
            let free_over_subtotal = match free_over_m {
                Some(f) => Some(Money::new(f, currency)?),
                None => None,
            };
            rates.push(ShippingRate {
                id,
                store_id: store_uuid,
                method_id,
                currency,
                rate_type,
                min_subtotal_minor: min_sub,
                max_subtotal_minor: max_sub,
                min_weight_grams: u32::try_from(min_w).unwrap_or(0),
                max_weight_grams: max_w.and_then(|v| u32::try_from(v).ok()),
                amount,
                free_over_subtotal,
                priority,
                active,
                version,
                created_at,
                updated_at,
            });
        }

        Ok(ShippingCatalogSnapshot {
            zones,
            methods,
            rates,
        })
    }

    pub async fn list_zones_admin(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: PaginationLimit,
    ) -> Result<Vec<ShippingZoneAdminView>, DomainError> {
        let mut tx = pool.begin().await?;
        let snap = Self::load_catalog_snapshot_in_tx(&mut tx, scope).await?;
        tx.commit().await?;

        let cap = usize::try_from(limit.get()).unwrap_or(20);
        let mut out = Vec::with_capacity(snap.zones.len().min(cap));
        for z in snap.zones.into_iter().take(cap) {
            let mut m_views = Vec::new();
            for m in snap.methods.iter().filter(|m| m.zone_id == z.id).cloned() {
                let r_views: Vec<ShippingRate> = snap
                    .rates
                    .iter()
                    .filter(|r| r.method_id == m.id)
                    .cloned()
                    .collect();
                m_views.push(ShippingMethodAdminView {
                    method: m,
                    rates: r_views,
                });
            }
            out.push(ShippingZoneAdminView {
                zone: z,
                methods: m_views,
            });
        }
        Ok(out)
    }

    pub async fn create_zone_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &CreateShippingZoneInput,
    ) -> Result<ShippingZone, DomainError> {
        let name_clean = input.name.trim();
        if name_clean.is_empty() || name_clean.len() > 120 {
            return Err(DomainError::Validation {
                code: "INVALID_SHIPPING_ZONE_NAME",
                message: "Shipping zone name must be between 1 and 120 characters".to_string(),
            });
        }

        let mut country_codes = Vec::with_capacity(input.country_codes.len());
        for c in &input.country_codes {
            let cc = c.trim().to_ascii_uppercase();
            if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err(DomainError::Validation {
                    code: "INVALID_COUNTRY_CODE",
                    message: format!("Invalid 2-letter ISO country code '{c}'"),
                });
            }
            if !country_codes.contains(&cc) {
                country_codes.push(cc);
            }
        }

        if country_codes.is_empty() && !input.is_fallback {
            return Err(DomainError::Validation {
                code: "EMPTY_ZONE_COUNTRIES",
                message: "Non-fallback shipping zone must specify at least one country_code"
                    .to_string(),
            });
        }

        let region_codes: Vec<String> = input
            .region_codes
            .iter()
            .map(|r| r.trim().to_ascii_uppercase())
            .filter(|r| !r.is_empty())
            .collect();

        let postal_prefixes: Vec<String> = input
            .postal_prefixes
            .iter()
            .map(|p| normalize_postal_token(p))
            .filter(|p| !p.is_empty())
            .collect();

        let id = Uuid::new_v4();
        let store_uuid = scope.store_id().as_uuid();
        let now = Utc::now();

        sqlx::query(
            r#"
            INSERT INTO shipping_zones (
                id, store_id, name, country_codes, region_codes, postal_prefixes,
                priority, is_fallback, active, version, created_at, updated_at
            ) VALUES ($1, $2, $3, $4::char(2)[], $5, $6, $7, $8, $9, 1, $10, $10)
            "#,
        )
        .bind(id)
        .bind(store_uuid)
        .bind(name_clean)
        .bind(&country_codes)
        .bind(&region_codes)
        .bind(&postal_prefixes)
        .bind(input.priority)
        .bind(input.is_fallback)
        .bind(input.active)
        .bind(now)
        .execute(&mut **tx)
        .await?;

        Self::invalidate_store_quoted_checkouts_in_tx(tx, store_uuid).await?;
        Self::record_shipping_audit_and_outbox_in_tx(
            tx,
            scope,
            actor_id,
            request_id,
            "shipping.zone_created",
            "shipping_zone",
            id,
            serde_json::json!({
                "name": name_clean,
                "country_codes": country_codes,
                "region_codes": region_codes,
                "postal_prefixes": postal_prefixes,
                "priority": input.priority,
                "is_fallback": input.is_fallback,
                "active": input.active
            }),
        )
        .await?;

        Ok(ShippingZone {
            id,
            store_id: store_uuid,
            name: name_clean.to_string(),
            country_codes,
            region_codes,
            postal_prefixes,
            priority: input.priority,
            is_fallback: input.is_fallback,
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
        input: &UpdateShippingZoneInput,
    ) -> Result<ShippingZone, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type ZoneLockTuple = (
            String,
            Vec<String>,
            Vec<String>,
            Vec<String>,
            i32,
            bool,
            bool,
            i64,
            DateTime<Utc>,
        );
        let row: Option<ZoneLockTuple> = sqlx::query_as(
            r#"
            SELECT
                name, country_codes::text[], region_codes, postal_prefixes,
                priority, is_fallback, active, version, created_at
              FROM shipping_zones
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
            cur_cc,
            cur_rc,
            cur_pp,
            cur_prio,
            cur_fallback,
            cur_active,
            cur_ver,
            created_at,
        ) = row.ok_or_else(|| DomainError::NotFound {
            code: "SHIPPING_ZONE_NOT_FOUND",
            message: format!("Shipping zone {zone_id} not found in store scope"),
        })?;

        if let Some(exp) = input.expected_version {
            if cur_ver != exp {
                return Err(DomainError::Conflict {
                    code: "SHIPPING_ZONE_VERSION_CONFLICT",
                    message: format!(
                        "Shipping zone version conflict: expected {exp}, current is {cur_ver}"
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
        let country_codes: Vec<String> = match input.country_codes {
            Some(ref ccs) => ccs
                .iter()
                .map(|c| c.trim().to_ascii_uppercase())
                .filter(|c| !c.is_empty())
                .collect(),
            None => cur_cc.into_iter().map(|s| s.trim().to_string()).collect(),
        };
        let region_codes: Vec<String> = match input.region_codes {
            Some(ref rcs) => rcs
                .iter()
                .map(|r| r.trim().to_ascii_uppercase())
                .filter(|r| !r.is_empty())
                .collect(),
            None => cur_rc,
        };
        let postal_prefixes: Vec<String> = match input.postal_prefixes {
            Some(ref pps) => pps
                .iter()
                .map(|p| normalize_postal_token(p))
                .filter(|p| !p.is_empty())
                .collect(),
            None => cur_pp,
        };
        let priority = input.priority.unwrap_or(cur_prio);
        let is_fallback = input.is_fallback.unwrap_or(cur_fallback);
        let active = input.active.unwrap_or(cur_active);
        let next_ver = cur_ver + 1;
        let now = Utc::now();

        sqlx::query(
            r#"
            UPDATE shipping_zones
               SET name = $1,
                   country_codes = $2::char(2)[],
                   region_codes = $3,
                   postal_prefixes = $4,
                   priority = $5,
                   is_fallback = $6,
                   active = $7,
                   version = $8,
                   updated_at = $9
             WHERE store_id = $10 AND id = $11
            "#,
        )
        .bind(&name)
        .bind(&country_codes)
        .bind(&region_codes)
        .bind(&postal_prefixes)
        .bind(priority)
        .bind(is_fallback)
        .bind(active)
        .bind(next_ver)
        .bind(now)
        .bind(store_uuid)
        .bind(zone_id)
        .execute(&mut **tx)
        .await?;

        Self::invalidate_store_quoted_checkouts_in_tx(tx, store_uuid).await?;
        Self::record_shipping_audit_and_outbox_in_tx(
            tx,
            scope,
            actor_id,
            request_id,
            "shipping.zone_updated",
            "shipping_zone",
            zone_id,
            serde_json::json!({
                "priority": priority,
                "active": active,
                "version": next_ver
            }),
        )
        .await?;

        Ok(ShippingZone {
            id: zone_id,
            store_id: store_uuid,
            name,
            country_codes,
            region_codes,
            postal_prefixes,
            priority,
            is_fallback,
            active,
            version: next_ver,
            created_at,
            updated_at: now,
        })
    }

    pub async fn create_method_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &CreateShippingMethodInput,
    ) -> Result<ShippingMethod, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let code_clean = input.code.trim().to_ascii_lowercase();
        if code_clean.len() < 2 || code_clean.len() > 64 {
            return Err(DomainError::Validation {
                code: "INVALID_SHIPPING_METHOD_CODE",
                message: "Shipping method code must be between 2 and 64 characters".to_string(),
            });
        }
        let name_clean = input.name.trim();
        if name_clean.is_empty() {
            return Err(DomainError::Validation {
                code: "INVALID_SHIPPING_METHOD_NAME",
                message: "Shipping method name is required".to_string(),
            });
        }
        if !matches!(
            input.tax_class.as_str(),
            "standard" | "reduced" | "zero" | "exempt" | "non_taxable"
        ) {
            return Err(DomainError::Validation {
                code: "INVALID_TAX_CLASS",
                message: format!("Invalid tax_class '{}'", input.tax_class),
            });
        }
        if let (Some(min_d), Some(max_d)) = (input.estimated_days_min, input.estimated_days_max) {
            if max_d < min_d {
                return Err(DomainError::Validation {
                    code: "INVALID_ESTIMATED_DAYS_RANGE",
                    message: "estimated_days_max must be >= estimated_days_min".to_string(),
                });
            }
        }
        if input.max_weight_grams == Some(0) {
            return Err(DomainError::Validation {
                code: "INVALID_MAX_WEIGHT",
                message: "max_weight_grams must be > 0 when specified".to_string(),
            });
        }

        // Verify zone belongs to store
        let zone_exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM shipping_zones WHERE store_id = $1 AND id = $2")
                .bind(store_uuid)
                .bind(input.zone_id)
                .fetch_optional(&mut **tx)
                .await?;
        if zone_exists.is_none() {
            return Err(DomainError::NotFound {
                code: "SHIPPING_ZONE_NOT_FOUND",
                message: format!("Shipping zone {} not found in store scope", input.zone_id),
            });
        }

        let allowed_classes: Vec<String> = input
            .allowed_shipping_classes
            .iter()
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty())
            .collect();

        let id = Uuid::new_v4();
        let now = Utc::now();

        sqlx::query(
            r#"
            INSERT INTO shipping_methods (
                id, store_id, zone_id, code, name, carrier_code,
                estimated_days_min, estimated_days_max, tax_class,
                priority, max_weight_grams, allowed_shipping_classes,
                active, version, created_at, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 1, $14, $14)
            "#,
        )
        .bind(id)
        .bind(store_uuid)
        .bind(input.zone_id)
        .bind(&code_clean)
        .bind(name_clean)
        .bind(&input.carrier_code)
        .bind(input.estimated_days_min.and_then(|v| i16::try_from(v).ok()))
        .bind(input.estimated_days_max.and_then(|v| i16::try_from(v).ok()))
        .bind(&input.tax_class)
        .bind(input.priority)
        .bind(input.max_weight_grams.and_then(|v| i32::try_from(v).ok()))
        .bind(&allowed_classes)
        .bind(input.active)
        .bind(now)
        .execute(&mut **tx)
        .await
        .map_err(|e| {
            if e.to_string().contains("shipping_methods_store_id_code_key") {
                DomainError::Conflict {
                    code: "DUPLICATE_SHIPPING_METHOD_CODE",
                    message: format!("Shipping method code '{code_clean}' already exists in store"),
                }
            } else {
                DomainError::from(e)
            }
        })?;

        Self::invalidate_store_quoted_checkouts_in_tx(tx, store_uuid).await?;
        Self::record_shipping_audit_and_outbox_in_tx(
            tx,
            scope,
            actor_id,
            request_id,
            "shipping.method_created",
            "shipping_method",
            id,
            serde_json::json!({
                "zone_id": input.zone_id,
                "code": code_clean,
                "priority": input.priority,
                "max_weight_grams": input.max_weight_grams,
                "active": input.active
            }),
        )
        .await?;

        Ok(ShippingMethod {
            id,
            store_id: store_uuid,
            zone_id: input.zone_id,
            code: code_clean,
            name: name_clean.to_string(),
            carrier_code: input.carrier_code.clone(),
            estimated_days_min: input.estimated_days_min,
            estimated_days_max: input.estimated_days_max,
            tax_class: input.tax_class.clone(),
            priority: input.priority,
            max_weight_grams: input.max_weight_grams,
            allowed_shipping_classes: allowed_classes,
            active: input.active,
            version: 1,
            created_at: now,
            updated_at: now,
        })
    }

    pub async fn update_method_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        method_id: Uuid,
        input: &UpdateShippingMethodInput,
    ) -> Result<ShippingMethod, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type MethodLockTuple = (
            Uuid,
            String,
            String,
            Option<String>,
            Option<i16>,
            Option<i16>,
            String,
            i32,
            Option<i32>,
            Vec<String>,
            bool,
            i64,
            DateTime<Utc>,
        );
        let row: Option<MethodLockTuple> = sqlx::query_as(
            r#"
            SELECT
                zone_id, code, name, carrier_code, estimated_days_min, estimated_days_max,
                tax_class, priority, max_weight_grams, allowed_shipping_classes,
                active, version, created_at
              FROM shipping_methods
             WHERE store_id = $1 AND id = $2
               FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(method_id)
        .fetch_optional(&mut **tx)
        .await?;

        let (
            zone_id,
            code,
            cur_name,
            cur_carrier,
            cur_dmin,
            cur_dmax,
            tax_class,
            cur_prio,
            cur_max_w,
            cur_classes,
            cur_active,
            cur_ver,
            created_at,
        ) = row.ok_or_else(|| DomainError::NotFound {
            code: "SHIPPING_METHOD_NOT_FOUND",
            message: format!("Shipping method {method_id} not found in store scope"),
        })?;

        if let Some(exp) = input.expected_version {
            if cur_ver != exp {
                return Err(DomainError::Conflict {
                    code: "SHIPPING_METHOD_VERSION_CONFLICT",
                    message: format!(
                        "Shipping method version conflict: expected {exp}, current is {cur_ver}"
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
        let carrier_code = input.carrier_code.clone().or(cur_carrier);
        let dmin = input
            .estimated_days_min
            .or_else(|| cur_dmin.and_then(|v| u16::try_from(v).ok()));
        let dmax = input
            .estimated_days_max
            .or_else(|| cur_dmax.and_then(|v| u16::try_from(v).ok()));
        let priority = input.priority.unwrap_or(cur_prio);
        let max_weight_grams = input
            .max_weight_grams
            .or_else(|| cur_max_w.and_then(|v| u32::try_from(v).ok()));
        let allowed_shipping_classes = match input.allowed_shipping_classes {
            Some(ref cls) => cls
                .iter()
                .map(|c| c.trim().to_ascii_lowercase())
                .filter(|c| !c.is_empty())
                .collect(),
            None => cur_classes,
        };
        let active = input.active.unwrap_or(cur_active);
        let next_ver = cur_ver + 1;
        let now = Utc::now();

        sqlx::query(
            r#"
            UPDATE shipping_methods
               SET name = $1,
                   carrier_code = $2,
                   estimated_days_min = $3,
                   estimated_days_max = $4,
                   priority = $5,
                   max_weight_grams = $6,
                   allowed_shipping_classes = $7,
                   active = $8,
                   version = $9,
                   updated_at = $10
             WHERE store_id = $11 AND id = $12
            "#,
        )
        .bind(&name)
        .bind(&carrier_code)
        .bind(dmin.and_then(|v| i16::try_from(v).ok()))
        .bind(dmax.and_then(|v| i16::try_from(v).ok()))
        .bind(priority)
        .bind(max_weight_grams.and_then(|v| i32::try_from(v).ok()))
        .bind(&allowed_shipping_classes)
        .bind(active)
        .bind(next_ver)
        .bind(now)
        .bind(store_uuid)
        .bind(method_id)
        .execute(&mut **tx)
        .await?;

        Self::invalidate_store_quoted_checkouts_in_tx(tx, store_uuid).await?;
        Self::record_shipping_audit_and_outbox_in_tx(
            tx,
            scope,
            actor_id,
            request_id,
            "shipping.method_updated",
            "shipping_method",
            method_id,
            serde_json::json!({
                "code": code,
                "priority": priority,
                "active": active,
                "version": next_ver
            }),
        )
        .await?;

        Ok(ShippingMethod {
            id: method_id,
            store_id: store_uuid,
            zone_id,
            code,
            name,
            carrier_code,
            estimated_days_min: dmin,
            estimated_days_max: dmax,
            tax_class,
            priority,
            max_weight_grams,
            allowed_shipping_classes,
            active,
            version: next_ver,
            created_at,
            updated_at: now,
        })
    }

    pub async fn create_rate_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &CreateShippingRateInput,
    ) -> Result<ShippingRate, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let currency = CurrencyCode::from_str(&input.currency)?;
        let rate_type = ShippingRateType::from_str(&input.rate_type)?;

        if input.amount_minor < 0 {
            return Err(DomainError::Validation {
                code: "NEGATIVE_SHIPPING_RATE_FORBIDDEN",
                message: "Shipping rate amount_minor cannot be negative".to_string(),
            });
        }
        if input.min_subtotal_minor < 0 {
            return Err(DomainError::Validation {
                code: "INVALID_SUBTOTAL_BOUNDS",
                message: "min_subtotal_minor must be >= 0".to_string(),
            });
        }
        if let Some(max_s) = input.max_subtotal_minor {
            if max_s < input.min_subtotal_minor {
                return Err(DomainError::Validation {
                    code: "INVALID_SUBTOTAL_BOUNDS",
                    message: "max_subtotal_minor must be >= min_subtotal_minor".to_string(),
                });
            }
        }
        if let Some(max_w) = input.max_weight_grams {
            if max_w < input.min_weight_grams {
                return Err(DomainError::Validation {
                    code: "INVALID_WEIGHT_BOUNDS",
                    message: "max_weight_grams must be >= min_weight_grams".to_string(),
                });
            }
        }

        let amount = if rate_type == ShippingRateType::Free {
            Money::zero(currency)
        } else {
            Money::new(input.amount_minor, currency)?
        };
        let free_over_subtotal = match input.free_over_subtotal_minor {
            Some(f) => {
                if f < 0 {
                    return Err(DomainError::Validation {
                        code: "INVALID_FREE_SHIPPING_THRESHOLD",
                        message: "free_over_subtotal_minor must be >= 0".to_string(),
                    });
                }
                Some(Money::new(f, currency)?)
            }
            None => None,
        };

        // Verify method belongs to store
        let method_exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM shipping_methods WHERE store_id = $1 AND id = $2")
                .bind(store_uuid)
                .bind(input.method_id)
                .fetch_optional(&mut **tx)
                .await?;
        if method_exists.is_none() {
            return Err(DomainError::NotFound {
                code: "SHIPPING_METHOD_NOT_FOUND",
                message: format!(
                    "Shipping method {} not found in store scope",
                    input.method_id
                ),
            });
        }

        let id = Uuid::new_v4();
        let now = Utc::now();

        sqlx::query(
            r#"
            INSERT INTO shipping_rates (
                id, store_id, method_id, currency, rate_type,
                min_subtotal_minor, max_subtotal_minor,
                min_weight_grams, max_weight_grams,
                amount_minor, free_over_subtotal_minor,
                priority, active, version, created_at, updated_at
            ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7,
                $8, $9,
                $10, $11,
                $12, $13, 1, $14, $14
            )
            "#,
        )
        .bind(id)
        .bind(store_uuid)
        .bind(input.method_id)
        .bind(currency.as_str())
        .bind(rate_type.as_str())
        .bind(input.min_subtotal_minor)
        .bind(input.max_subtotal_minor)
        .bind(i32::try_from(input.min_weight_grams).unwrap_or(0))
        .bind(input.max_weight_grams.and_then(|v| i32::try_from(v).ok()))
        .bind(amount.amount_minor())
        .bind(input.free_over_subtotal_minor)
        .bind(input.priority)
        .bind(input.active)
        .bind(now)
        .execute(&mut **tx)
        .await?;

        Self::invalidate_store_quoted_checkouts_in_tx(tx, store_uuid).await?;
        Self::record_shipping_audit_and_outbox_in_tx(
            tx,
            scope,
            actor_id,
            request_id,
            "shipping.rate_created",
            "shipping_rate",
            id,
            serde_json::json!({
                "method_id": input.method_id,
                "currency": currency.as_str(),
                "rate_type": rate_type.as_str(),
                "amount_minor": amount.amount_minor(),
                "free_over_subtotal_minor": input.free_over_subtotal_minor,
                "priority": input.priority
            }),
        )
        .await?;

        Ok(ShippingRate {
            id,
            store_id: store_uuid,
            method_id: input.method_id,
            currency,
            rate_type,
            min_subtotal_minor: input.min_subtotal_minor,
            max_subtotal_minor: input.max_subtotal_minor,
            min_weight_grams: input.min_weight_grams,
            max_weight_grams: input.max_weight_grams,
            amount,
            free_over_subtotal,
            priority: input.priority,
            active: input.active,
            version: 1,
            created_at: now,
            updated_at: now,
        })
    }

    pub async fn update_rate_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        rate_id: Uuid,
        input: &UpdateShippingRateInput,
    ) -> Result<ShippingRate, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type RateLockTuple = (
            Uuid,
            String,
            String,
            i64,
            Option<i64>,
            i32,
            Option<i32>,
            i64,
            Option<i64>,
            i32,
            bool,
            i64,
            DateTime<Utc>,
        );
        let row: Option<RateLockTuple> = sqlx::query_as(
            r#"
            SELECT
                method_id, trim(currency), rate_type,
                min_subtotal_minor, max_subtotal_minor,
                min_weight_grams, max_weight_grams,
                amount_minor, free_over_subtotal_minor,
                priority, active, version, created_at
              FROM shipping_rates
             WHERE store_id = $1 AND id = $2
               FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(rate_id)
        .fetch_optional(&mut **tx)
        .await?;

        let (
            method_id,
            curr_str,
            rt_str,
            cur_min_sub,
            cur_max_sub,
            cur_min_w,
            cur_max_w,
            cur_amt,
            cur_free_over,
            cur_prio,
            cur_active,
            cur_ver,
            created_at,
        ) = row.ok_or_else(|| DomainError::NotFound {
            code: "SHIPPING_RATE_NOT_FOUND",
            message: format!("Shipping rate {rate_id} not found in store scope"),
        })?;

        if let Some(exp) = input.expected_version {
            if cur_ver != exp {
                return Err(DomainError::Conflict {
                    code: "SHIPPING_RATE_VERSION_CONFLICT",
                    message: format!(
                        "Shipping rate version conflict: expected {exp}, current is {cur_ver}"
                    ),
                });
            }
        }

        let currency = CurrencyCode::from_str(&curr_str)?;
        let rate_type = ShippingRateType::from_str(&rt_str)?;
        let amount_minor = input.amount_minor.unwrap_or(cur_amt);
        if amount_minor < 0 {
            return Err(DomainError::Validation {
                code: "NEGATIVE_SHIPPING_RATE_FORBIDDEN",
                message: "Shipping rate amount_minor cannot be negative".to_string(),
            });
        }
        let min_subtotal_minor = input.min_subtotal_minor.unwrap_or(cur_min_sub);
        let max_subtotal_minor = input.max_subtotal_minor.or(cur_max_sub);
        let min_weight_grams = input
            .min_weight_grams
            .unwrap_or_else(|| u32::try_from(cur_min_w).unwrap_or(0));
        let max_weight_grams = input
            .max_weight_grams
            .or_else(|| cur_max_w.and_then(|v| u32::try_from(v).ok()));
        let free_over_minor = input.free_over_subtotal_minor.or(cur_free_over);
        let priority = input.priority.unwrap_or(cur_prio);
        let active = input.active.unwrap_or(cur_active);
        let next_ver = cur_ver + 1;
        let now = Utc::now();

        let amount = Money::new(amount_minor, currency)?;
        let free_over_subtotal = match free_over_minor {
            Some(f) => Some(Money::new(f, currency)?),
            None => None,
        };

        sqlx::query(
            r#"
            UPDATE shipping_rates
               SET amount_minor = $1,
                   min_subtotal_minor = $2,
                   max_subtotal_minor = $3,
                   min_weight_grams = $4,
                   max_weight_grams = $5,
                   free_over_subtotal_minor = $6,
                   priority = $7,
                   active = $8,
                   version = $9,
                   updated_at = $10
             WHERE store_id = $11 AND id = $12
            "#,
        )
        .bind(amount_minor)
        .bind(min_subtotal_minor)
        .bind(max_subtotal_minor)
        .bind(i32::try_from(min_weight_grams).unwrap_or(0))
        .bind(max_weight_grams.and_then(|v| i32::try_from(v).ok()))
        .bind(free_over_minor)
        .bind(priority)
        .bind(active)
        .bind(next_ver)
        .bind(now)
        .bind(store_uuid)
        .bind(rate_id)
        .execute(&mut **tx)
        .await?;

        Self::invalidate_store_quoted_checkouts_in_tx(tx, store_uuid).await?;
        Self::record_shipping_audit_and_outbox_in_tx(
            tx,
            scope,
            actor_id,
            request_id,
            "shipping.rate_updated",
            "shipping_rate",
            rate_id,
            serde_json::json!({
                "method_id": method_id,
                "amount_minor": amount_minor,
                "priority": priority,
                "active": active,
                "version": next_ver
            }),
        )
        .await?;

        Ok(ShippingRate {
            id: rate_id,
            store_id: store_uuid,
            method_id,
            currency,
            rate_type,
            min_subtotal_minor,
            max_subtotal_minor,
            min_weight_grams,
            max_weight_grams,
            amount,
            free_over_subtotal,
            priority,
            active,
            version: next_ver,
            created_at,
            updated_at: now,
        })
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
    async fn record_shipping_audit_and_outbox_in_tx(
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

    fn make_zone(
        store_id: Uuid,
        name: &str,
        countries: Vec<&str>,
        regions: Vec<&str>,
        postals: Vec<&str>,
        priority: i32,
        is_fallback: bool,
    ) -> ShippingZone {
        let now = Utc::now();
        ShippingZone {
            id: Uuid::new_v4(),
            store_id,
            name: name.to_string(),
            country_codes: countries.into_iter().map(ToString::to_string).collect(),
            region_codes: regions.into_iter().map(ToString::to_string).collect(),
            postal_prefixes: postals.into_iter().map(ToString::to_string).collect(),
            priority,
            is_fallback,
            active: true,
            version: 1,
            created_at: now,
            updated_at: now,
        }
    }

    fn make_method(
        store_id: Uuid,
        zone_id: Uuid,
        code: &str,
        priority: i32,
        max_weight_grams: Option<u32>,
    ) -> ShippingMethod {
        let now = Utc::now();
        ShippingMethod {
            id: Uuid::new_v4(),
            store_id,
            zone_id,
            code: code.to_string(),
            name: code.to_string(),
            carrier_code: Some("UPS".to_string()),
            estimated_days_min: Some(2),
            estimated_days_max: Some(5),
            tax_class: "standard".to_string(),
            priority,
            max_weight_grams,
            allowed_shipping_classes: vec![],
            active: true,
            version: 1,
            created_at: now,
            updated_at: now,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_rate(
        store_id: Uuid,
        method_id: Uuid,
        currency: CurrencyCode,
        rate_type: ShippingRateType,
        amount_minor: i64,
        min_sub: i64,
        max_sub: Option<i64>,
        min_w: u32,
        max_w: Option<u32>,
        free_over: Option<i64>,
    ) -> ShippingRate {
        let now = Utc::now();
        ShippingRate {
            id: Uuid::new_v4(),
            store_id,
            method_id,
            currency,
            rate_type,
            min_subtotal_minor: min_sub,
            max_subtotal_minor: max_sub,
            min_weight_grams: min_w,
            max_weight_grams: max_w,
            amount: Money::new(amount_minor, currency).unwrap(),
            free_over_subtotal: free_over.map(|f| Money::new(f, currency).unwrap()),
            priority: 10,
            active: true,
            version: 1,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn shipping_calculator_handles_digital_and_free_threshold() {
        let rule = ShippingRateRule::FreeOverSubtotal {
            threshold: Money::new(10_000, CurrencyCode::USD).unwrap(),
            standard_amount: Money::new(799, CurrencyCode::USD).unwrap(),
        };
        let sub_low = Money::new(5_000, CurrencyCode::USD).unwrap();
        let sub_high = Money::new(12_000, CurrencyCode::USD).unwrap();

        assert_eq!(
            ShippingQuoteCalculator::evaluate_rate(&rule, sub_low, 500, true)
                .unwrap()
                .amount_minor(),
            799
        );
        assert_eq!(
            ShippingQuoteCalculator::evaluate_rate(&rule, sub_high, 500, true)
                .unwrap()
                .amount_minor(),
            0
        );
        assert_eq!(
            ShippingQuoteCalculator::evaluate_rate(&rule, sub_low, 0, false)
                .unwrap()
                .amount_minor(),
            0
        );
    }

    #[test]
    fn shipping_engine_enforces_geographic_specificity_precedence_and_tie_breaking() {
        let store_id = Uuid::new_v4();
        let z_fallback = make_zone(store_id, "Rest of World", vec![], vec![], vec![], 1, true);
        let z_country = make_zone(
            store_id,
            "US National",
            vec!["US"],
            vec![],
            vec![],
            5,
            false,
        );
        let z_region = make_zone(
            store_id,
            "California Regional",
            vec!["US"],
            vec!["CA"],
            vec![],
            5,
            false,
        );
        let z_postal = make_zone(
            store_id,
            "SF Bay Metro 941",
            vec!["US"],
            vec!["CA"],
            vec!["941"],
            5,
            false,
        );

        let m_fallback = make_method(store_id, z_fallback.id, "intl-std", 1, None);
        let m_country = make_method(store_id, z_country.id, "us-ground", 1, None);
        let m_region = make_method(store_id, z_region.id, "ca-regional", 1, None);
        let m_postal = make_method(store_id, z_postal.id, "sf-courier", 1, None);

        let r_fallback = make_rate(
            store_id,
            m_fallback.id,
            CurrencyCode::USD,
            ShippingRateType::Flat,
            3_500,
            0,
            None,
            0,
            None,
            None,
        );
        let r_country = make_rate(
            store_id,
            m_country.id,
            CurrencyCode::USD,
            ShippingRateType::Flat,
            1_500,
            0,
            None,
            0,
            None,
            None,
        );
        let r_region = make_rate(
            store_id,
            m_region.id,
            CurrencyCode::USD,
            ShippingRateType::Flat,
            1_000,
            0,
            None,
            0,
            None,
            None,
        );
        let r_postal = make_rate(
            store_id,
            m_postal.id,
            CurrencyCode::USD,
            ShippingRateType::Flat,
            600,
            0,
            None,
            0,
            None,
            None,
        );

        let catalog = ShippingCatalogSnapshot {
            zones: vec![z_fallback, z_country, z_region, z_postal],
            methods: vec![m_fallback, m_country, m_region, m_postal],
            rates: vec![r_fallback, r_country, r_region, r_postal],
        };

        let line = ShippingPackageLine {
            variant_id: VariantId::new(),
            sku: "ITEM-1".to_string(),
            quantity: 2,
            requires_shipping: true,
            weight_grams: 400,
            length_mm: None,
            width_mm: None,
            height_mm: None,
            shipping_class: "standard".to_string(),
        };

        // 1. Postal match (US + CA + 94105) -> selects SF Bay Metro 941 ($6.00)
        let ctx_sf = ShippingRateContext {
            store_id,
            currency: CurrencyCode::USD,
            destination: Some(ShippingAddress {
                country_code: "US".to_string(),
                region_code: Some("CA".to_string()),
                postal_code: Some("94105-1234".to_string()),
            }),
            pre_discount_subtotal: Money::new(5_000, CurrencyCode::USD).unwrap(),
            post_discount_subtotal: Money::new(5_000, CurrencyCode::USD).unwrap(),
            lines: vec![line.clone()],
            selected_method_id: None,
            dimensional_config: None,
            at: Utc::now(),
        };
        let res_sf = ShippingEngine::evaluate(&catalog, &ctx_sf).unwrap();
        assert_eq!(res_sf.shipping_base_amount.amount_minor(), 600);
        assert_eq!(
            res_sf.selected_quote.as_ref().unwrap().method_code,
            "sf-courier"
        );

        // 2. Region match (US + CA + 90210) -> selects California Regional ($10.00)
        let ctx_la = ShippingRateContext {
            destination: Some(ShippingAddress {
                country_code: "US".to_string(),
                region_code: Some("CA".to_string()),
                postal_code: Some("90210".to_string()),
            }),
            ..ctx_sf.clone()
        };
        let res_la = ShippingEngine::evaluate(&catalog, &ctx_la).unwrap();
        assert_eq!(res_la.shipping_base_amount.amount_minor(), 1_000);
        assert_eq!(
            res_la.selected_quote.as_ref().unwrap().method_code,
            "ca-regional"
        );

        // 3. Country match (US + NY + 10001) -> selects US National ($15.00)
        let ctx_ny = ShippingRateContext {
            destination: Some(ShippingAddress {
                country_code: "US".to_string(),
                region_code: Some("NY".to_string()),
                postal_code: Some("10001".to_string()),
            }),
            ..ctx_sf.clone()
        };
        let res_ny = ShippingEngine::evaluate(&catalog, &ctx_ny).unwrap();
        assert_eq!(res_ny.shipping_base_amount.amount_minor(), 1_500);
        assert_eq!(
            res_ny.selected_quote.as_ref().unwrap().method_code,
            "us-ground"
        );

        // 4. Fallback match (DE + 10115) -> selects Rest of World ($35.00)
        let ctx_de = ShippingRateContext {
            destination: Some(ShippingAddress {
                country_code: "DE".to_string(),
                region_code: None,
                postal_code: Some("10115".to_string()),
            }),
            ..ctx_sf
        };
        let res_de = ShippingEngine::evaluate(&catalog, &ctx_de).unwrap();
        assert_eq!(res_de.shipping_base_amount.amount_minor(), 3_500);
        assert_eq!(
            res_de.selected_quote.as_ref().unwrap().method_code,
            "intl-std"
        );
    }

    #[test]
    fn shipping_engine_enforces_weight_tiers_overflow_and_vnd_zero_decimal() {
        let store_id = Uuid::new_v4();
        let z_vn = make_zone(
            store_id,
            "Vietnam Domestic",
            vec!["VN"],
            vec![],
            vec![],
            10,
            false,
        );
        let m_vn = make_method(store_id, z_vn.id, "vn-express", 10, Some(5_000));
        let r_light = make_rate(
            store_id,
            m_vn.id,
            CurrencyCode::VND,
            ShippingRateType::WeightTiered,
            30_000,
            0,
            None,
            0,
            Some(1_000),
            Some(500_000),
        );
        let r_heavy = make_rate(
            store_id,
            m_vn.id,
            CurrencyCode::VND,
            ShippingRateType::WeightTiered,
            65_000,
            0,
            None,
            1_001,
            Some(5_000),
            Some(500_000),
        );

        let catalog = ShippingCatalogSnapshot {
            zones: vec![z_vn],
            methods: vec![m_vn],
            rates: vec![r_light, r_heavy],
        };

        // 1. 2 items * 800g = 1600g -> hits 65,000 VND heavy tier
        let ctx_heavy = ShippingRateContext {
            store_id,
            currency: CurrencyCode::VND,
            destination: Some(ShippingAddress {
                country_code: "VN".to_string(),
                region_code: Some("HCM".to_string()),
                postal_code: Some("700000".to_string()),
            }),
            pre_discount_subtotal: Money::new(400_000, CurrencyCode::VND).unwrap(),
            post_discount_subtotal: Money::new(400_000, CurrencyCode::VND).unwrap(),
            lines: vec![ShippingPackageLine {
                variant_id: VariantId::new(),
                sku: "AO-DAI".to_string(),
                quantity: 2,
                requires_shipping: true,
                weight_grams: 800,
                length_mm: None,
                width_mm: None,
                height_mm: None,
                shipping_class: "standard".to_string(),
            }],
            selected_method_id: None,
            dimensional_config: None,
            at: Utc::now(),
        };
        let res_heavy = ShippingEngine::evaluate(&catalog, &ctx_heavy).unwrap();
        assert_eq!(res_heavy.package.billable_weight_grams, 1_600);
        assert_eq!(res_heavy.shipping_base_amount.amount_minor(), 65_000);

        // 2. Post-discount subtotal >= 500,000 VND unlocks free_over_subtotal threshold (0 VND)
        let ctx_free = ShippingRateContext {
            post_discount_subtotal: Money::new(500_000, CurrencyCode::VND).unwrap(),
            ..ctx_heavy.clone()
        };
        let res_free = ShippingEngine::evaluate(&catalog, &ctx_free).unwrap();
        assert_eq!(res_free.shipping_base_amount.amount_minor(), 0);
        assert!(res_free.free_shipping_threshold_applied);

        // 3. Weight overflow rejection (u32::MAX grams * 2)
        let ctx_overflow = ShippingRateContext {
            lines: vec![ShippingPackageLine {
                variant_id: VariantId::new(),
                sku: "ANVIL".to_string(),
                quantity: 2,
                requires_shipping: true,
                weight_grams: u32::MAX,
                length_mm: None,
                width_mm: None,
                height_mm: None,
                shipping_class: "standard".to_string(),
            }],
            ..ctx_heavy
        };
        let err = ShippingEngine::evaluate(&catalog, &ctx_overflow).unwrap_err();
        assert!(matches!(
            err,
            DomainError::Validation {
                code: "SHIPPING_WEIGHT_OVERFLOW",
                ..
            }
        ));
    }
}
