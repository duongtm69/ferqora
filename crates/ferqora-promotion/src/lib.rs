//! `ferqora-promotion` — Layer 2 (`L2`) promotions, coupon codes, deterministic rule evaluation,
//! pro-rata line allocation, and concurrency-safe PostgreSQL coupon reservations.
//!
//! Ownership (`docs/02-architecture.md` & `ADR-011`):
//! - Tables: `promotions`, `promotion_rules`, `coupon_codes`, `coupon_redemptions`
//! - Allowed internal crate dependencies: `L0`, `ferqora-store`, `ferqora-catalog`, `ferqora-pricing`, `ferqora-customer`

use std::{collections::HashMap, str::FromStr};

use chrono::{DateTime, Duration, Utc};
use ferqora_foundation::{
    CurrencyCode, DomainError, Money, OrderId, PaginationLimit, RequestId, UserId, VariantId,
};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

// =============================================================================
// 1. PROMOTION & REDEMPTION STATE MACHINES (P3-03-01)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromotionStatus {
    Draft,
    Active,
    Paused,
    Expired,
    Archived,
}

impl PromotionStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Active => "active",
            Self::Paused => "paused",
            Self::Expired => "expired",
            Self::Archived => "archived",
        }
    }

    pub fn transition_to(self, next: Self) -> Result<Self, DomainError> {
        use PromotionStatus::*;
        if self == next {
            return Ok(self);
        }
        let valid = matches!(
            (self, next),
            (Draft, Active | Archived)
                | (Active, Paused | Expired | Archived)
                | (Paused, Active | Expired | Archived)
                | (Expired, Archived)
        );
        if valid {
            Ok(next)
        } else {
            Err(DomainError::InvalidStateTransition {
                machine: "PromotionStatus",
                from: self.as_str(),
                to: next.as_str(),
            })
        }
    }
}

impl FromStr for PromotionStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "draft" => Ok(Self::Draft),
            "active" => Ok(Self::Active),
            "paused" => Ok(Self::Paused),
            "expired" => Ok(Self::Expired),
            "archived" => Ok(Self::Archived),
            other => Err(DomainError::Validation {
                code: "INVALID_PROMOTION_STATUS",
                message: format!("Unknown promotion status '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PromotionStackingPolicy {
    Exclusive,
    Combinable,
}

impl PromotionStackingPolicy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exclusive => "exclusive",
            Self::Combinable => "combinable",
        }
    }
}

impl FromStr for PromotionStackingPolicy {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "exclusive" => Ok(Self::Exclusive),
            "combinable" => Ok(Self::Combinable),
            other => Err(DomainError::Validation {
                code: "INVALID_STACKING_POLICY",
                message: format!(
                    "Invalid promotion stacking_policy '{other}' (expected 'exclusive' or 'combinable')"
                ),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedemptionState {
    Eligible,
    Reserved,
    Committed,
    Released,
    Expired,
}

impl RedemptionState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Eligible => "eligible",
            Self::Reserved => "reserved",
            Self::Committed => "committed",
            Self::Released => "released",
            Self::Expired => "expired",
        }
    }

    pub fn transition_to(self, next: Self) -> Result<Self, DomainError> {
        use RedemptionState::*;
        if self == next {
            return Ok(self);
        }
        let valid = matches!(
            (self, next),
            (Eligible, Reserved) | (Reserved, Committed | Released | Expired)
        );
        if valid {
            Ok(next)
        } else {
            Err(DomainError::InvalidStateTransition {
                machine: "RedemptionState",
                from: self.as_str(),
                to: next.as_str(),
            })
        }
    }
}

impl FromStr for RedemptionState {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "eligible" => Ok(Self::Eligible),
            "reserved" => Ok(Self::Reserved),
            "committed" => Ok(Self::Committed),
            "released" => Ok(Self::Released),
            "expired" => Ok(Self::Expired),
            other => Err(DomainError::Validation {
                code: "INVALID_REDEMPTION_STATE",
                message: format!("Unknown redemption state '{other}'"),
            }),
        }
    }
}

// =============================================================================
// 2. PROMOTION DOMAIN ENTITIES & VALUE OBJECTS (P3-03-01)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PromotionBenefit {
    PercentageDiscount {
        bps: u32,
        max_discount: Option<Money>,
    },
    FixedAmountDiscount(Money),
    FreeShipping {
        max_discount: Option<Money>,
    },
}

impl PromotionBenefit {
    pub fn validate(&self) -> Result<(), DomainError> {
        match self {
            Self::PercentageDiscount { bps, max_discount } => {
                if *bps == 0 || *bps > 10_000 {
                    return Err(DomainError::Validation {
                        code: "INVALID_PROMOTION_BPS",
                        message: format!(
                            "Percentage promotion bps must be between 1 and 10000 (got {bps})"
                        ),
                    });
                }
                if let Some(cap) = max_discount {
                    if cap.amount_minor() <= 0 {
                        return Err(DomainError::Validation {
                            code: "INVALID_MAX_DISCOUNT_CAP",
                            message: "max_discount cap must be > 0 minor units".to_string(),
                        });
                    }
                }
                Ok(())
            }
            Self::FixedAmountDiscount(amount) => {
                if amount.amount_minor() <= 0 {
                    return Err(DomainError::Validation {
                        code: "INVALID_FIXED_DISCOUNT_AMOUNT",
                        message: "Fixed discount amount_minor must be > 0".to_string(),
                    });
                }
                Ok(())
            }
            Self::FreeShipping { max_discount } => {
                if let Some(cap) = max_discount {
                    if cap.amount_minor() <= 0 {
                        return Err(DomainError::Validation {
                            code: "INVALID_MAX_DISCOUNT_CAP",
                            message: "FreeShipping max_discount cap must be > 0".to_string(),
                        });
                    }
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionCondition {
    pub min_order_amount: Option<Money>,
    pub min_quantity: Option<u32>,
    pub customer_group_id: Option<Uuid>,
    pub eligible_product_ids: Option<Vec<Uuid>>,
    pub eligible_variant_ids: Option<Vec<VariantId>>,
    pub eligible_category_ids: Option<Vec<Uuid>>,
    #[serde(default)]
    pub first_order_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionEligibility {
    pub id: Uuid,
    pub promotion_id: Uuid,
    pub condition: PromotionCondition,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Promotion {
    pub id: Uuid,
    pub store_id: Uuid,
    pub code: String,
    pub name: String,
    pub description: Option<String>,
    pub status: PromotionStatus,
    pub priority: i32,
    pub stacking_policy: PromotionStackingPolicy,
    pub is_automatic: bool,
    pub benefit: PromotionBenefit,
    pub condition: PromotionCondition,
    pub starts_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
    pub is_exclusive: bool,
    pub version: i64,
}

impl Promotion {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.code.trim().len() < 2 || self.code.trim().len() > 64 {
            return Err(DomainError::Validation {
                code: "INVALID_PROMOTION_CODE",
                message: "Promotion code must be between 2 and 64 characters".to_string(),
            });
        }
        if self.name.trim().is_empty() {
            return Err(DomainError::Validation {
                code: "INVALID_PROMOTION_NAME",
                message: "Promotion name cannot be empty".to_string(),
            });
        }
        if let (Some(s), Some(e)) = (self.starts_at, self.ends_at) {
            if e <= s {
                return Err(DomainError::Validation {
                    code: "INVALID_PROMOTION_SCHEDULE",
                    message: "Promotion ends_at must be strictly after starts_at".to_string(),
                });
            }
        }
        if let Some(min_q) = self.condition.min_quantity {
            if min_q == 0 {
                return Err(DomainError::Validation {
                    code: "INVALID_MIN_QUANTITY",
                    message: "Promotion min_quantity must be >= 1".to_string(),
                });
            }
        }
        self.benefit.validate()
    }
}

pub fn normalize_coupon_code(raw: &str) -> Result<String, DomainError> {
    let normalized = raw.trim().to_ascii_uppercase();
    if normalized.len() < 3 || normalized.len() > 64 {
        return Err(DomainError::Validation {
            code: "INVALID_COUPON_CODE",
            message: "Coupon code must be between 3 and 64 characters".to_string(),
        });
    }
    if !normalized
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(DomainError::Validation {
            code: "INVALID_COUPON_CODE_FORMAT",
            message: "Coupon code may only contain A-Z, 0-9, '-', and '_'".to_string(),
        });
    }
    Ok(normalized)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CouponCode {
    pub id: Uuid,
    pub store_id: Uuid,
    pub promotion_id: Uuid,
    pub code: String,
    pub total_usage_limit: Option<u32>,
    pub usage_count: u32,
    pub per_customer_limit: Option<u32>,
    pub starts_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
    pub active: bool,
    pub version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionReservation {
    pub id: Uuid,
    pub store_id: Uuid,
    pub promotion_id: Uuid,
    pub coupon_code_id: Uuid,
    pub coupon_code: String,
    pub checkout_session_id: Option<Uuid>,
    pub order_id: Option<Uuid>,
    pub customer_id: Option<Uuid>,
    pub customer_email: Option<String>,
    pub discount_amount: Money,
    pub state: RedemptionState,
    pub idempotency_key: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionRedemption {
    pub id: Uuid,
    pub store_id: Uuid,
    pub promotion_id: Option<Uuid>,
    pub coupon_code_id: Uuid,
    pub order_id: Option<Uuid>,
    pub checkout_session_id: Option<Uuid>,
    pub customer_id: Option<Uuid>,
    pub customer_email: Option<String>,
    pub discount_amount: Money,
    pub state: RedemptionState,
    pub idempotency_key: Option<String>,
    pub expires_at: Option<DateTime<Utc>>,
    pub redeemed_at: DateTime<Utc>,
    pub committed_at: Option<DateTime<Utc>>,
    pub released_at: Option<DateTime<Utc>>,
}

// =============================================================================
// 3. DETERMINISTIC PROMOTION EVALUATION ENGINE (P3-03-02)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationLine {
    pub variant_id: VariantId,
    #[serde(default)]
    pub product_id: Option<Uuid>,
    #[serde(default)]
    pub category_ids: Vec<Uuid>,
    pub quantity: u32,
    pub unit_price: Money,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionEvaluationContext {
    pub store_id: Uuid,
    pub currency: CurrencyCode,
    pub customer_id: Option<Uuid>,
    pub customer_email: Option<String>,
    pub customer_group_ids: Vec<Uuid>,
    #[serde(default)]
    pub is_first_order: bool,
    #[serde(default)]
    pub applied_coupon_codes: Vec<String>,
    pub cart_total: Money,
    pub shipping_amount: Money,
    pub lines: Vec<EvaluationLine>,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionCandidate {
    pub promotion: Promotion,
    pub coupon: Option<CouponCode>,
    #[serde(default)]
    pub customer_redemption_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineAllocation {
    pub variant_id: VariantId,
    pub amount: Money,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedDiscount {
    pub promotion_id: Uuid,
    pub promotion_code: String,
    pub promotion_name: String,
    pub coupon_code_id: Option<Uuid>,
    pub coupon_code: Option<String>,
    pub stacking_policy: PromotionStackingPolicy,
    pub is_shipping_discount: bool,
    pub amount: Money,
    pub line_allocations: Vec<LineAllocation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionEvaluationResult {
    pub applied_discounts: Vec<AppliedDiscount>,
    pub line_discount_totals: Vec<LineAllocation>,
    pub subtotal_discount: Money,
    pub shipping_discount: Money,
    pub total_discount: Money,
    pub net_subtotal: Money,
    pub net_shipping: Money,
}

pub struct PromotionEngine;

impl PromotionEngine {
    /// Deterministic, integer-only promotion evaluation engine.
    ///
    /// Guarantees:
    /// 1. Only `Active` promotions within `[starts_at, ends_at)` for `ctx.store_id` are eligible.
    /// 2. Non-automatic promotions require a matching normalized coupon code in `ctx.applied_coupon_codes`
    ///    whose `CouponCode` is active, within schedule, under `total_usage_limit`, and under `per_customer_limit`.
    /// 3. Enforces `customer_group_id`, `first_order_only`, `min_quantity`, `min_order_amount`, and
    ///    eligible product/variant/category scope.
    /// 4. Candidates are sorted deterministically by:
    ///    `(priority DESC, is_exclusive DESC, tentative_discount_minor DESC, promotion.id ASC)`.
    /// 5. Enforces `Exclusive` vs `Combinable` stacking policies.
    /// 6. Allocates item/order discounts across eligible lines using `Money::allocate_pro_rata`
    ///    with exact sum preservation (zero penny drift) and caps discounts so no line or order total ever goes negative.
    pub fn evaluate(
        candidates: &[PromotionCandidate],
        ctx: &PromotionEvaluationContext,
    ) -> Result<PromotionEvaluationResult, DomainError> {
        let currency = ctx.currency;
        if ctx.shipping_amount.currency() != currency {
            return Err(DomainError::CurrencyMismatch {
                expected: currency,
                actual: ctx.shipping_amount.currency(),
            });
        }

        let mut remaining_line_minor = Vec::with_capacity(ctx.lines.len());
        let mut computed_subtotal_minor: i64 = 0;

        for line in &ctx.lines {
            if line.quantity == 0 {
                return Err(DomainError::Validation {
                    code: "INVALID_EVALUATION_LINE_QUANTITY",
                    message: "Evaluation line quantity must be >= 1".to_string(),
                });
            }
            let line_sub = line.unit_price.checked_mul_qty(line.quantity)?;
            if line_sub.currency() != currency {
                return Err(DomainError::CurrencyMismatch {
                    expected: currency,
                    actual: line_sub.currency(),
                });
            }
            computed_subtotal_minor = computed_subtotal_minor
                .checked_add(line_sub.amount_minor())
                .ok_or(DomainError::ArithmeticOverflow)?;
            remaining_line_minor.push(line_sub.amount_minor());
        }

        let cart_subtotal = Money::new(computed_subtotal_minor, currency)?;
        let normalized_applied_codes: Vec<String> = ctx
            .applied_coupon_codes
            .iter()
            .map(|c| c.trim().to_ascii_uppercase())
            .collect();

        // Step 1: Filter eligible candidates and compute tentative discount for deterministic tie-breaking
        struct EligibleEntry<'a> {
            candidate: &'a PromotionCandidate,
            eligible_line_indices: Vec<usize>,
            tentative_discount_minor: i64,
        }

        let mut eligible_entries: Vec<EligibleEntry<'_>> = Vec::new();

        for cand in candidates {
            let promo = &cand.promotion;
            if promo.store_id != ctx.store_id || promo.status != PromotionStatus::Active {
                continue;
            }
            if let Some(starts) = promo.starts_at {
                if ctx.at < starts {
                    continue;
                }
            }
            if let Some(ends) = promo.ends_at {
                if ctx.at >= ends {
                    continue;
                }
            }

            // Trigger validation: either automatic OR matched by an applied coupon code
            if let Some(ref coupon) = cand.coupon {
                if !coupon.active {
                    continue;
                }
                if let Some(cs) = coupon.starts_at {
                    if ctx.at < cs {
                        continue;
                    }
                }
                if let Some(ce) = coupon.ends_at {
                    if ctx.at >= ce {
                        continue;
                    }
                }
                if let Some(max_total) = coupon.total_usage_limit {
                    if coupon.usage_count >= max_total {
                        continue;
                    }
                }
                if let Some(max_cust) = coupon.per_customer_limit {
                    if cand.customer_redemption_count >= max_cust {
                        continue;
                    }
                }
                let code_upper = coupon.code.trim().to_ascii_uppercase();
                if !promo.is_automatic && !normalized_applied_codes.contains(&code_upper) {
                    continue;
                }
            } else if !promo.is_automatic {
                // Non-automatic promotion without a matching coupon cannot fire
                let promo_code_upper = promo.code.trim().to_ascii_uppercase();
                if !normalized_applied_codes.contains(&promo_code_upper) {
                    continue;
                }
            }

            // Customer group check
            if let Some(req_group) = promo.condition.customer_group_id {
                if !ctx.customer_group_ids.contains(&req_group) {
                    continue;
                }
            }

            // First-order check
            if promo.condition.first_order_only && !ctx.is_first_order {
                continue;
            }

            // Determine eligible lines
            let mut eligible_indices = Vec::new();
            let mut eligible_qty: u32 = 0;
            let mut eligible_subtotal_minor: i64 = 0;

            for (idx, line) in ctx.lines.iter().enumerate() {
                if let Some(ref allowed_vars) = promo.condition.eligible_variant_ids {
                    if !allowed_vars.is_empty() && !allowed_vars.contains(&line.variant_id) {
                        continue;
                    }
                }
                if let Some(ref allowed_prods) = promo.condition.eligible_product_ids {
                    if !allowed_prods.is_empty() {
                        match line.product_id {
                            Some(pid) if allowed_prods.contains(&pid) => {}
                            _ => continue,
                        }
                    }
                }
                if let Some(ref allowed_cats) = promo.condition.eligible_category_ids {
                    if !allowed_cats.is_empty()
                        && !line
                            .category_ids
                            .iter()
                            .any(|cid| allowed_cats.contains(cid))
                    {
                        continue;
                    }
                }

                eligible_indices.push(idx);
                eligible_qty = eligible_qty.saturating_add(line.quantity);
                eligible_subtotal_minor = eligible_subtotal_minor
                    .checked_add(remaining_line_minor[idx])
                    .ok_or(DomainError::ArithmeticOverflow)?;
            }

            let is_free_shipping = matches!(promo.benefit, PromotionBenefit::FreeShipping { .. });
            if eligible_indices.is_empty() && !is_free_shipping {
                continue;
            }

            if let Some(min_q) = promo.condition.min_quantity {
                if eligible_qty < min_q {
                    continue;
                }
            }

            if let Some(min_amt) = promo.condition.min_order_amount {
                if min_amt.currency() != currency {
                    continue;
                }
                if eligible_subtotal_minor < min_amt.amount_minor() {
                    continue;
                }
            }

            // Compute tentative discount against initial eligible subtotal / shipping
            let tentative_minor = Self::compute_benefit_minor(
                &promo.benefit,
                currency,
                eligible_subtotal_minor,
                ctx.shipping_amount.amount_minor(),
            )?;

            if tentative_minor <= 0 {
                continue;
            }

            eligible_entries.push(EligibleEntry {
                candidate: cand,
                eligible_line_indices: eligible_indices,
                tentative_discount_minor: tentative_minor,
            });
        }

        // Step 2: Deterministic sorting
        // 1. priority DESC
        // 2. Exclusive before Combinable
        // 3. tentative_discount_minor DESC
        // 4. promotion.id ASC
        eligible_entries.sort_by(|a, b| {
            let a_excl = a.candidate.promotion.stacking_policy
                == PromotionStackingPolicy::Exclusive
                || a.candidate.promotion.is_exclusive;
            let b_excl = b.candidate.promotion.stacking_policy
                == PromotionStackingPolicy::Exclusive
                || b.candidate.promotion.is_exclusive;

            b.candidate
                .promotion
                .priority
                .cmp(&a.candidate.promotion.priority)
                .then_with(|| b_excl.cmp(&a_excl))
                .then_with(|| b.tentative_discount_minor.cmp(&a.tentative_discount_minor))
                .then_with(|| a.candidate.promotion.id.cmp(&b.candidate.promotion.id))
        });

        // Step 3: Stacking enforcement & Pro-Rata Line Allocation
        let mut applied_discounts = Vec::new();
        let mut per_line_accumulated = vec![0_i64; ctx.lines.len()];
        let mut remaining_shipping_minor = ctx.shipping_amount.amount_minor();
        let mut subtotal_discount_minor: i64 = 0;
        let mut shipping_discount_minor: i64 = 0;
        let mut applied_any = false;
        let mut applied_exclusive = false;

        for entry in eligible_entries {
            if applied_exclusive {
                break;
            }
            let promo = &entry.candidate.promotion;
            let is_excl =
                promo.stacking_policy == PromotionStackingPolicy::Exclusive || promo.is_exclusive;
            if is_excl && applied_any {
                continue;
            }

            let current_eligible_subtotal_minor: i64 = entry
                .eligible_line_indices
                .iter()
                .map(|&idx| remaining_line_minor[idx])
                .sum();

            let actual_discount_minor = Self::compute_benefit_minor(
                &promo.benefit,
                currency,
                current_eligible_subtotal_minor,
                remaining_shipping_minor,
            )?;

            if actual_discount_minor <= 0 {
                continue;
            }

            let is_shipping = matches!(promo.benefit, PromotionBenefit::FreeShipping { .. });
            let mut line_allocations = Vec::new();

            if is_shipping {
                remaining_shipping_minor = remaining_shipping_minor
                    .checked_sub(actual_discount_minor)
                    .ok_or(DomainError::ArithmeticOverflow)?;
                shipping_discount_minor = shipping_discount_minor
                    .checked_add(actual_discount_minor)
                    .ok_or(DomainError::ArithmeticOverflow)?;
            } else {
                // Allocate pro-rata across eligible lines with positive remaining balance
                let active_indices: Vec<usize> = entry
                    .eligible_line_indices
                    .iter()
                    .copied()
                    .filter(|&idx| remaining_line_minor[idx] > 0)
                    .collect();

                let weights: Vec<u64> = active_indices
                    .iter()
                    .map(|&idx| u64::try_from(remaining_line_minor[idx]).unwrap_or(0))
                    .collect();

                let discount_money = Money::new(actual_discount_minor, currency)?;
                let allocated_shares = discount_money.allocate_pro_rata(&weights)?;

                for (pos, &line_idx) in active_indices.iter().enumerate() {
                    let share_minor = allocated_shares[pos].amount_minor();
                    if share_minor > 0 {
                        remaining_line_minor[line_idx] = remaining_line_minor[line_idx]
                            .checked_sub(share_minor)
                            .ok_or(DomainError::ArithmeticOverflow)?;
                        per_line_accumulated[line_idx] = per_line_accumulated[line_idx]
                            .checked_add(share_minor)
                            .ok_or(DomainError::ArithmeticOverflow)?;
                        line_allocations.push(LineAllocation {
                            variant_id: ctx.lines[line_idx].variant_id,
                            amount: Money::new(share_minor, currency)?,
                        });
                    }
                }

                subtotal_discount_minor = subtotal_discount_minor
                    .checked_add(actual_discount_minor)
                    .ok_or(DomainError::ArithmeticOverflow)?;
            }

            applied_discounts.push(AppliedDiscount {
                promotion_id: promo.id,
                promotion_code: promo.code.clone(),
                promotion_name: promo.name.clone(),
                coupon_code_id: entry.candidate.coupon.as_ref().map(|c| c.id),
                coupon_code: entry.candidate.coupon.as_ref().map(|c| c.code.clone()),
                stacking_policy: if is_excl {
                    PromotionStackingPolicy::Exclusive
                } else {
                    PromotionStackingPolicy::Combinable
                },
                is_shipping_discount: is_shipping,
                amount: Money::new(actual_discount_minor, currency)?,
                line_allocations,
            });

            applied_any = true;
            if is_excl {
                applied_exclusive = true;
            }
        }

        let mut line_discount_totals = Vec::with_capacity(ctx.lines.len());
        for (idx, line) in ctx.lines.iter().enumerate() {
            line_discount_totals.push(LineAllocation {
                variant_id: line.variant_id,
                amount: Money::new(per_line_accumulated[idx], currency)?,
            });
        }

        let subtotal_discount = Money::new(subtotal_discount_minor, currency)?;
        let shipping_discount = Money::new(shipping_discount_minor, currency)?;
        let total_discount = subtotal_discount.checked_add(shipping_discount)?;
        let net_subtotal = cart_subtotal.checked_sub(subtotal_discount)?;
        let net_shipping = ctx.shipping_amount.checked_sub(shipping_discount)?;

        Ok(PromotionEvaluationResult {
            applied_discounts,
            line_discount_totals,
            subtotal_discount,
            shipping_discount,
            total_discount,
            net_subtotal,
            net_shipping,
        })
    }

    fn compute_benefit_minor(
        benefit: &PromotionBenefit,
        currency: CurrencyCode,
        eligible_subtotal_minor: i64,
        remaining_shipping_minor: i64,
    ) -> Result<i64, DomainError> {
        match benefit {
            PromotionBenefit::PercentageDiscount { bps, max_discount } => {
                if eligible_subtotal_minor <= 0 {
                    return Ok(0);
                }
                let base = Money::new(eligible_subtotal_minor, currency)?;
                let mut disc_minor = base.apply_bps_half_up(*bps)?.amount_minor();
                if let Some(cap) = max_discount {
                    if cap.currency() != currency {
                        return Err(DomainError::CurrencyMismatch {
                            expected: currency,
                            actual: cap.currency(),
                        });
                    }
                    disc_minor = disc_minor.min(cap.amount_minor());
                }
                Ok(disc_minor.min(eligible_subtotal_minor))
            }
            PromotionBenefit::FixedAmountDiscount(fixed) => {
                if fixed.currency() != currency {
                    return Err(DomainError::CurrencyMismatch {
                        expected: currency,
                        actual: fixed.currency(),
                    });
                }
                if eligible_subtotal_minor <= 0 {
                    return Ok(0);
                }
                Ok(fixed.amount_minor().min(eligible_subtotal_minor))
            }
            PromotionBenefit::FreeShipping { max_discount } => {
                if remaining_shipping_minor <= 0 {
                    return Ok(0);
                }
                let mut disc_minor = remaining_shipping_minor;
                if let Some(cap) = max_discount {
                    if cap.currency() != currency {
                        return Err(DomainError::CurrencyMismatch {
                            expected: currency,
                            actual: cap.currency(),
                        });
                    }
                    disc_minor = disc_minor.min(cap.amount_minor());
                }
                Ok(disc_minor.min(remaining_shipping_minor))
            }
        }
    }
}

// =============================================================================
// 4. POSTGRESQL PROMOTION & CONCURRENCY-SAFE COUPON REPOSITORY (P3-03-03)
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateCouponCodeInput {
    pub code: String,
    pub max_uses: Option<u32>,
    #[serde(default = "default_per_customer_one")]
    pub max_uses_per_customer: u32,
    pub starts_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
}

fn default_per_customer_one() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatePromotionInput {
    pub code: String,
    pub name: String,
    pub description: Option<String>,
    #[serde(default = "default_status_active")]
    pub status: String,
    #[serde(default)]
    pub priority: i32,
    #[serde(default = "default_stacking_combinable")]
    pub stacking_policy: String,
    #[serde(default)]
    pub is_automatic: bool,
    pub discount_type: String,
    pub discount_value: i64,
    pub currency: Option<String>,
    #[serde(default)]
    pub min_subtotal_minor: i64,
    pub max_discount_minor: Option<i64>,
    #[serde(default = "default_min_qty_one")]
    pub min_quantity: u32,
    pub customer_group_id: Option<Uuid>,
    #[serde(default)]
    pub first_order_only: bool,
    pub eligible_product_ids: Option<Vec<Uuid>>,
    pub eligible_variant_ids: Option<Vec<VariantId>>,
    pub eligible_category_ids: Option<Vec<Uuid>>,
    pub starts_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub coupons: Vec<CreateCouponCodeInput>,
}

fn default_status_active() -> String {
    "active".to_string()
}

fn default_stacking_combinable() -> String {
    "combinable".to_string()
}

fn default_min_qty_one() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdatePromotionInput {
    pub status: Option<String>,
    pub priority: Option<i32>,
    pub ends_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotionAdminView {
    pub promotion: Promotion,
    pub coupons: Vec<CouponCode>,
}

pub struct PgPromotionRepository;

impl PgPromotionRepository {
    pub async fn create_promotion_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &CreatePromotionInput,
    ) -> Result<PromotionAdminView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let status = PromotionStatus::from_str(&input.status)?;
        let stacking_policy = PromotionStackingPolicy::from_str(&input.stacking_policy)?;
        let code_clean = input.code.trim().to_ascii_uppercase();
        if code_clean.len() < 2 || code_clean.len() > 64 {
            return Err(DomainError::Validation {
                code: "INVALID_PROMOTION_CODE",
                message: "Promotion code must be between 2 and 64 characters".to_string(),
            });
        }
        let name_clean = input.name.trim();
        if name_clean.is_empty() {
            return Err(DomainError::Validation {
                code: "INVALID_PROMOTION_NAME",
                message: "Promotion name cannot be empty".to_string(),
            });
        }
        if input.min_subtotal_minor < 0 {
            return Err(DomainError::Validation {
                code: "INVALID_MIN_SUBTOTAL",
                message: "min_subtotal_minor cannot be negative".to_string(),
            });
        }
        if input.min_quantity == 0 {
            return Err(DomainError::Validation {
                code: "INVALID_MIN_QUANTITY",
                message: "min_quantity must be >= 1".to_string(),
            });
        }

        let currency_opt = match input.currency.as_deref() {
            Some("") | None => None,
            Some(c) => Some(CurrencyCode::from_str(c)?),
        };

        let benefit = match input.discount_type.trim() {
            "percentage_bps" => {
                let bps = u32::try_from(input.discount_value).map_err(|_| {
                    DomainError::Validation {
                        code: "INVALID_PROMOTION_BPS",
                        message: "percentage_bps discount_value must be between 1 and 10000"
                            .to_string(),
                    }
                })?;
                let max_discount = match (input.max_discount_minor, currency_opt) {
                    (Some(m), Some(curr)) => Some(Money::new(m, curr)?),
                    (Some(_), None) => {
                        return Err(DomainError::Validation {
                            code: "CURRENCY_REQUIRED_FOR_MAX_DISCOUNT",
                            message: "currency is required when max_discount_minor is specified"
                                .to_string(),
                        })
                    }
                    _ => None,
                };
                PromotionBenefit::PercentageDiscount { bps, max_discount }
            }
            "fixed_amount_minor" => {
                let curr = currency_opt.ok_or_else(|| DomainError::Validation {
                    code: "CURRENCY_REQUIRED_FOR_FIXED_DISCOUNT",
                    message: "currency is required for fixed_amount_minor promotions".to_string(),
                })?;
                PromotionBenefit::FixedAmountDiscount(Money::new(input.discount_value, curr)?)
            }
            "free_shipping" => {
                let max_discount = match (input.max_discount_minor, currency_opt) {
                    (Some(m), Some(curr)) => Some(Money::new(m, curr)?),
                    _ => None,
                };
                PromotionBenefit::FreeShipping { max_discount }
            }
            other => {
                return Err(DomainError::Validation {
                    code: "INVALID_DISCOUNT_TYPE",
                    message: format!(
                        "Unknown discount_type '{other}' (expected percentage_bps, fixed_amount_minor, or free_shipping)"
                    ),
                })
            }
        };

        let min_order_amount = if input.min_subtotal_minor > 0 {
            let curr = currency_opt.unwrap_or(CurrencyCode::USD);
            Some(Money::new(input.min_subtotal_minor, curr)?)
        } else {
            None
        };

        let starts_at = input.starts_at.unwrap_or_else(Utc::now);
        let promo_id = Uuid::new_v4();
        let promotion = Promotion {
            id: promo_id,
            store_id: store_uuid,
            code: code_clean.clone(),
            name: name_clean.to_string(),
            description: input.description.clone(),
            status,
            priority: input.priority,
            stacking_policy,
            is_automatic: input.is_automatic,
            benefit,
            condition: PromotionCondition {
                min_order_amount,
                min_quantity: Some(input.min_quantity),
                customer_group_id: input.customer_group_id,
                eligible_product_ids: input.eligible_product_ids.clone(),
                eligible_variant_ids: input.eligible_variant_ids.clone(),
                eligible_category_ids: input.eligible_category_ids.clone(),
                first_order_only: input.first_order_only,
            },
            starts_at: Some(starts_at),
            ends_at: input.ends_at,
            is_exclusive: stacking_policy == PromotionStackingPolicy::Exclusive,
            version: 1,
        };
        promotion.validate()?;

        sqlx::query(
            r#"
            INSERT INTO promotions (
                id, store_id, code, name, description, status, priority,
                stacking_policy, is_automatic, discount_type, discount_value,
                currency, min_subtotal_minor, max_discount_minor, min_quantity,
                customer_group_id, first_order_only, starts_at, ends_at, active, version
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7,
                $8, $9, $10, $11,
                $12, $13, $14, $15,
                $16, $17, $18, $19, $20, 1
            )
            "#,
        )
        .bind(promo_id)
        .bind(store_uuid)
        .bind(&code_clean)
        .bind(name_clean)
        .bind(&input.description)
        .bind(status.as_str())
        .bind(input.priority)
        .bind(stacking_policy.as_str())
        .bind(input.is_automatic)
        .bind(input.discount_type.trim())
        .bind(input.discount_value)
        .bind(currency_opt.map(|c| c.as_str()))
        .bind(input.min_subtotal_minor)
        .bind(input.max_discount_minor)
        .bind(i32::try_from(input.min_quantity).unwrap_or(1))
        .bind(input.customer_group_id)
        .bind(input.first_order_only)
        .bind(starts_at)
        .bind(input.ends_at)
        .bind(status == PromotionStatus::Active)
        .execute(&mut **tx)
        .await
        .map_err(|e| {
            if e.to_string().contains("promotions_store_code_unique_idx") {
                DomainError::Conflict {
                    code: "DUPLICATE_PROMOTION_CODE",
                    message: format!("Promotion code '{code_clean}' already exists in store"),
                }
            } else {
                DomainError::from(e)
            }
        })?;

        // Persist eligibility rules in promotion_rules
        if let Some(ref var_ids) = input.eligible_variant_ids {
            if !var_ids.is_empty() {
                sqlx::query(
                    "INSERT INTO promotion_rules (store_id, promotion_id, rule_type, rule_config) VALUES ($1, $2, 'eligible_variant', $3)",
                )
                .bind(store_uuid)
                .bind(promo_id)
                .bind(serde_json::json!({ "variant_ids": var_ids }))
                .execute(&mut **tx)
                .await?;
            }
        }
        if let Some(ref prod_ids) = input.eligible_product_ids {
            if !prod_ids.is_empty() {
                sqlx::query(
                    "INSERT INTO promotion_rules (store_id, promotion_id, rule_type, rule_config) VALUES ($1, $2, 'eligible_product', $3)",
                )
                .bind(store_uuid)
                .bind(promo_id)
                .bind(serde_json::json!({ "product_ids": prod_ids }))
                .execute(&mut **tx)
                .await?;
            }
        }
        if let Some(ref cat_ids) = input.eligible_category_ids {
            if !cat_ids.is_empty() {
                sqlx::query(
                    "INSERT INTO promotion_rules (store_id, promotion_id, rule_type, rule_config) VALUES ($1, $2, 'eligible_category', $3)",
                )
                .bind(store_uuid)
                .bind(promo_id)
                .bind(serde_json::json!({ "category_ids": cat_ids }))
                .execute(&mut **tx)
                .await?;
            }
        }

        // Persist coupon codes
        let mut created_coupons = Vec::with_capacity(input.coupons.len());
        for c_in in &input.coupons {
            let norm_code = normalize_coupon_code(&c_in.code)?;
            if c_in.max_uses == Some(0) || c_in.max_uses_per_customer == 0 {
                return Err(DomainError::Validation {
                    code: "INVALID_COUPON_USAGE_LIMIT",
                    message: "Coupon usage limits must be >= 1".to_string(),
                });
            }
            let coupon_id = Uuid::new_v4();
            sqlx::query(
                r#"
                INSERT INTO coupon_codes (
                    id, store_id, promotion_id, code, max_uses,
                    max_uses_per_customer, current_uses, starts_at, ends_at, active, version
                ) VALUES ($1, $2, $3, $4, $5, $6, 0, $7, $8, true, 1)
                "#,
            )
            .bind(coupon_id)
            .bind(store_uuid)
            .bind(promo_id)
            .bind(&norm_code)
            .bind(c_in.max_uses.and_then(|v| i32::try_from(v).ok()))
            .bind(i32::try_from(c_in.max_uses_per_customer).unwrap_or(1))
            .bind(c_in.starts_at)
            .bind(c_in.ends_at)
            .execute(&mut **tx)
            .await
            .map_err(|e| {
                if e.to_string().contains("coupon_codes_store_id_code_key") {
                    DomainError::Conflict {
                        code: "DUPLICATE_COUPON_CODE",
                        message: format!("Coupon code '{norm_code}' already exists in store"),
                    }
                } else {
                    DomainError::from(e)
                }
            })?;

            created_coupons.push(CouponCode {
                id: coupon_id,
                store_id: store_uuid,
                promotion_id: promo_id,
                code: norm_code,
                total_usage_limit: c_in.max_uses,
                usage_count: 0,
                per_customer_limit: Some(c_in.max_uses_per_customer),
                starts_at: c_in.starts_at,
                ends_at: c_in.ends_at,
                active: true,
                version: 1,
            });
        }

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "promotion.created".to_string(),
                target_type: "promotion".to_string(),
                target_id: promo_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "code": code_clean,
                    "status": status.as_str(),
                    "priority": input.priority,
                    "stacking_policy": stacking_policy.as_str(),
                    "coupons_count": created_coupons.len()
                }),
            },
        )
        .await?;

        Ok(PromotionAdminView {
            promotion,
            coupons: created_coupons,
        })
    }

    pub async fn update_promotion_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        promotion_id: Uuid,
        input: &UpdatePromotionInput,
    ) -> Result<PromotionAdminView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let row: Option<(String, i32, Option<DateTime<Utc>>, i64)> = sqlx::query_as(
            "SELECT status, priority, ends_at, version FROM promotions WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(promotion_id)
        .fetch_optional(&mut **tx)
        .await?;

        let (cur_status_str, cur_priority, cur_ends_at, cur_ver) =
            row.ok_or_else(|| DomainError::NotFound {
                code: "PROMOTION_NOT_FOUND",
                message: format!("Promotion {promotion_id} not found in store scope"),
            })?;

        let cur_status = PromotionStatus::from_str(&cur_status_str)?;
        let next_status = if let Some(ref s) = input.status {
            let target = PromotionStatus::from_str(s)?;
            cur_status.transition_to(target)?
        } else {
            cur_status
        };
        let next_priority = input.priority.unwrap_or(cur_priority);
        let next_ends_at = input.ends_at.or(cur_ends_at);
        let next_ver = cur_ver + 1;

        sqlx::query(
            r#"
            UPDATE promotions
               SET status = $1,
                   active = $2,
                   priority = $3,
                   ends_at = $4,
                   version = $5,
                   updated_at = now()
             WHERE store_id = $6 AND id = $7
            "#,
        )
        .bind(next_status.as_str())
        .bind(next_status == PromotionStatus::Active)
        .bind(next_priority)
        .bind(next_ends_at)
        .bind(next_ver)
        .bind(store_uuid)
        .bind(promotion_id)
        .execute(&mut **tx)
        .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "promotion.updated".to_string(),
                target_type: "promotion".to_string(),
                target_id: promotion_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "from_status": cur_status.as_str(),
                    "to_status": next_status.as_str(),
                    "priority": next_priority,
                    "version": next_ver
                }),
            },
        )
        .await?;

        Self::get_promotion_in_tx(tx, scope, promotion_id).await
    }

    pub async fn get_promotion_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        promotion_id: Uuid,
    ) -> Result<PromotionAdminView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let promo = Self::load_single_promotion_in_tx(tx, store_uuid, promotion_id).await?;
        let coupons = Self::load_coupons_for_promotion_in_tx(tx, store_uuid, promotion_id).await?;
        Ok(PromotionAdminView {
            promotion: promo,
            coupons,
        })
    }

    pub async fn list_promotions(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: PaginationLimit,
    ) -> Result<Vec<PromotionAdminView>, DomainError> {
        let mut tx = pool.begin().await?;
        let store_uuid = scope.store_id().as_uuid();
        let ids: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM promotions WHERE store_id = $1 ORDER BY priority DESC, created_at DESC LIMIT $2",
        )
        .bind(store_uuid)
        .bind(limit.get())
        .fetch_all(&mut *tx)
        .await?;

        let mut out = Vec::with_capacity(ids.len());
        for (pid,) in ids {
            out.push(Self::get_promotion_in_tx(&mut tx, scope, pid).await?);
        }
        tx.commit().await?;
        Ok(out)
    }

    /// Validates that a coupon code exists in `scope`, is active, its parent promotion is `active`
    /// and within `[starts_at, ends_at)`, and its usage limits have not been exhausted.
    pub async fn validate_coupon_for_cart_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        raw_code: &str,
        currency: CurrencyCode,
        customer_id: Option<Uuid>,
        at: DateTime<Utc>,
    ) -> Result<CouponCode, DomainError> {
        let norm_code = normalize_coupon_code(raw_code)?;
        let store_uuid = scope.store_id().as_uuid();

        type CouponLookupRow = (
            Uuid,
            Uuid,
            String,
            Option<i32>,
            i32,
            i32,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            bool,
            i64,
            String,
            Option<String>,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
        );
        let row: Option<CouponLookupRow> = sqlx::query_as(
            r#"
            SELECT
                cc.id,
                cc.promotion_id,
                cc.code,
                cc.max_uses,
                cc.max_uses_per_customer,
                cc.current_uses,
                cc.starts_at,
                cc.ends_at,
                cc.active,
                cc.version,
                p.status,
                trim(p.currency),
                p.starts_at,
                p.ends_at
              FROM coupon_codes cc
              JOIN promotions p ON p.store_id = cc.store_id AND p.id = cc.promotion_id
             WHERE cc.store_id = $1 AND cc.code = $2
            "#,
        )
        .bind(store_uuid)
        .bind(&norm_code)
        .fetch_optional(&mut **tx)
        .await?;

        let (
            cid,
            promo_id,
            code_db,
            max_uses_opt,
            max_per_cust,
            cur_uses,
            c_starts,
            c_ends,
            c_active,
            c_ver,
            p_status,
            p_curr_opt,
            p_starts,
            p_ends,
        ) = row.ok_or_else(|| DomainError::NotFound {
            code: "COUPON_NOT_FOUND",
            message: format!("Coupon code '{norm_code}' not found"),
        })?;

        if !c_active || p_status != "active" {
            return Err(DomainError::Validation {
                code: "COUPON_INACTIVE",
                message: format!("Coupon code '{norm_code}' is not active"),
            });
        }

        if at < p_starts || c_starts.is_some_and(|s| at < s) {
            return Err(DomainError::Validation {
                code: "COUPON_NOT_STARTED",
                message: format!("Coupon code '{norm_code}' is not yet active"),
            });
        }

        if p_ends.is_some_and(|e| at >= e) || c_ends.is_some_and(|e| at >= e) {
            return Err(DomainError::Validation {
                code: "COUPON_EXPIRED",
                message: format!("Coupon code '{norm_code}' has expired"),
            });
        }

        if let Some(ref p_curr) = p_curr_opt {
            if !p_curr.is_empty() && !p_curr.eq_ignore_ascii_case(currency.as_str()) {
                return Err(DomainError::Validation {
                    code: "COUPON_CURRENCY_MISMATCH",
                    message: format!(
                        "Coupon '{norm_code}' is valid for currency {p_curr}, not {}",
                        currency.as_str()
                    ),
                });
            }
        }

        if let Some(max_u) = max_uses_opt {
            if cur_uses >= max_u {
                return Err(DomainError::Conflict {
                    code: "COUPON_USAGE_LIMIT_EXCEEDED",
                    message: format!(
                        "Coupon code '{norm_code}' has reached its maximum redemptions"
                    ),
                });
            }
        }

        if let Some(cust_id) = customer_id {
            let (cust_uses,): (i64,) = sqlx::query_as(
                r#"
                SELECT COUNT(*)
                  FROM coupon_redemptions
                 WHERE store_id = $1
                   AND coupon_code_id = $2
                   AND customer_id = $3
                   AND status IN ('reserved', 'committed')
                "#,
            )
            .bind(store_uuid)
            .bind(cid)
            .bind(cust_id)
            .fetch_one(&mut **tx)
            .await?;
            if cust_uses >= i64::from(max_per_cust) {
                return Err(DomainError::Conflict {
                    code: "COUPON_PER_CUSTOMER_LIMIT_EXCEEDED",
                    message: format!(
                        "Customer has already reached the redemption limit for coupon '{norm_code}'"
                    ),
                });
            }
        }

        Ok(CouponCode {
            id: cid,
            store_id: store_uuid,
            promotion_id: promo_id,
            code: code_db,
            total_usage_limit: max_uses_opt.and_then(|v| u32::try_from(v).ok()),
            usage_count: u32::try_from(cur_uses).unwrap_or(0),
            per_customer_limit: u32::try_from(max_per_cust).ok(),
            starts_at: c_starts,
            ends_at: c_ends,
            active: c_active,
            version: c_ver,
        })
    }

    /// Loads all active candidate promotions (automatic promotions + any coupon-linked promotion matching
    /// `applied_coupon_id`) inside `tx` so `PromotionEngine::evaluate` can run deterministically.
    pub async fn load_evaluation_candidates_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        currency: CurrencyCode,
        applied_coupon_id: Option<Uuid>,
        customer_id: Option<Uuid>,
        customer_email: Option<&str>,
    ) -> Result<Vec<PromotionCandidate>, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let promo_ids: Vec<(Uuid,)> = sqlx::query_as(
            r#"
            SELECT DISTINCT p.id
              FROM promotions p
              LEFT JOIN coupon_codes cc ON cc.store_id = p.store_id AND cc.promotion_id = p.id
             WHERE p.store_id = $1
               AND p.status = 'active'
               AND p.active = true
               AND (p.currency IS NULL OR trim(p.currency) = $2)
               AND (p.is_automatic = true OR ($3::uuid IS NOT NULL AND cc.id = $3))
            "#,
        )
        .bind(store_uuid)
        .bind(currency.as_str())
        .bind(applied_coupon_id)
        .fetch_all(&mut **tx)
        .await?;

        let mut candidates = Vec::with_capacity(promo_ids.len());
        for (pid,) in promo_ids {
            let promo = Self::load_single_promotion_in_tx(tx, store_uuid, pid).await?;
            let coupons = Self::load_coupons_for_promotion_in_tx(tx, store_uuid, pid).await?;
            let matched_coupon = if let Some(cid) = applied_coupon_id {
                coupons.into_iter().find(|c| c.id == cid)
            } else {
                None
            };

            let customer_redemption_count = if let Some(ref c) = matched_coupon {
                Self::count_customer_redemptions_in_tx(
                    tx,
                    store_uuid,
                    c.id,
                    customer_id,
                    customer_email,
                )
                .await?
            } else {
                0
            };

            candidates.push(PromotionCandidate {
                promotion: promo,
                coupon: matched_coupon,
                customer_redemption_count,
            });
        }

        Ok(candidates)
    }

    /// Concurrency-safe, idempotent coupon reservation (`FOR UPDATE` row lock on `coupon_codes`).
    ///
    /// Guarantees:
    /// 1. If `idempotency_key` was already reserved in `store_id`, returns the existing reservation without double-counting.
    /// 2. Locks `coupon_codes` `FOR UPDATE` so concurrent checkouts serialize on the coupon row.
    /// 3. Sweeps any expired `reserved` holds on that coupon before checking `max_uses` and `max_uses_per_customer`.
    /// 4. Atomically increments `coupon_codes.current_uses` and inserts `coupon_redemptions(status = 'reserved')`.
    #[allow(clippy::too_many_arguments)]
    pub async fn reserve_coupon_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        coupon_code_id: Uuid,
        checkout_session_id: Option<Uuid>,
        order_id: Option<OrderId>,
        customer_id: Option<Uuid>,
        customer_email: Option<&str>,
        discount_amount: Money,
        idempotency_key: &str,
        ttl_minutes: i64,
    ) -> Result<PromotionReservation, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let idem_clean = idempotency_key.trim();
        if idem_clean.is_empty() {
            return Err(DomainError::Validation {
                code: "MISSING_RESERVATION_IDEMPOTENCY_KEY",
                message: "Coupon reservation requires a non-empty idempotency_key".to_string(),
            });
        }

        // 1. Lock the coupon_codes row FOR UPDATE first to serialize concurrent callers
        type LockedCouponRow = (
            Uuid,
            String,
            Option<i32>,
            i32,
            i32,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            bool,
            String,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
        );
        let locked_row: Option<LockedCouponRow> = sqlx::query_as(
            r#"
            SELECT
                cc.promotion_id,
                cc.code,
                cc.max_uses,
                cc.max_uses_per_customer,
                cc.current_uses,
                cc.starts_at,
                cc.ends_at,
                cc.active,
                p.status,
                p.starts_at,
                p.ends_at
              FROM coupon_codes cc
              JOIN promotions p ON p.store_id = cc.store_id AND p.id = cc.promotion_id
             WHERE cc.store_id = $1 AND cc.id = $2
             FOR UPDATE OF cc
            "#,
        )
        .bind(store_uuid)
        .bind(coupon_code_id)
        .fetch_optional(&mut **tx)
        .await?;

        let (
            promotion_id,
            code_str,
            max_uses_opt,
            max_per_customer,
            _cur_uses_snapshot,
            c_starts,
            c_ends,
            c_active,
            p_status,
            p_starts,
            p_ends,
        ) = locked_row.ok_or_else(|| DomainError::NotFound {
            code: "COUPON_NOT_FOUND",
            message: format!("Coupon {coupon_code_id} not found in store scope"),
        })?;

        // 2. Check idempotent replay under lock
        type ExistingResRow = (
            Uuid,
            Option<Uuid>,
            Option<Uuid>,
            Option<Uuid>,
            Option<String>,
            i64,
            String,
            Option<DateTime<Utc>>,
        );
        let existing: Option<ExistingResRow> = sqlx::query_as(
            r#"
            SELECT
                id, checkout_session_id, order_id, customer_id, customer_email,
                discount_amount_minor, status, expires_at
              FROM coupon_redemptions
             WHERE store_id = $1 AND idempotency_key = $2
            "#,
        )
        .bind(store_uuid)
        .bind(idem_clean)
        .fetch_optional(&mut **tx)
        .await?;

        if let Some((
            res_id,
            ex_co_id,
            ex_ord_id,
            ex_cust_id,
            ex_email,
            ex_disc_m,
            ex_status,
            ex_exp,
        )) = existing
        {
            return Ok(PromotionReservation {
                id: res_id,
                store_id: store_uuid,
                promotion_id,
                coupon_code_id,
                coupon_code: code_str,
                checkout_session_id: ex_co_id,
                order_id: ex_ord_id,
                customer_id: ex_cust_id,
                customer_email: ex_email,
                discount_amount: Money::new(ex_disc_m, discount_amount.currency())?,
                state: RedemptionState::from_str(&ex_status)?,
                idempotency_key: Some(idem_clean.to_string()),
                expires_at: ex_exp,
            });
        }

        let now = Utc::now();
        if !c_active || p_status != "active" {
            return Err(DomainError::Conflict {
                code: "COUPON_INACTIVE",
                message: format!("Coupon '{code_str}' or its promotion is no longer active"),
            });
        }
        if now < p_starts || c_starts.is_some_and(|s| now < s) {
            return Err(DomainError::Conflict {
                code: "COUPON_NOT_STARTED",
                message: format!("Coupon '{code_str}' is not yet within its active schedule"),
            });
        }
        if p_ends.is_some_and(|e| now >= e) || c_ends.is_some_and(|e| now >= e) {
            return Err(DomainError::Conflict {
                code: "COUPON_EXPIRED",
                message: format!("Coupon '{code_str}' has expired"),
            });
        }

        // 3. Reclaim any expired 'reserved' holds for this coupon before enforcing quota
        let expired_cleanup = sqlx::query(
            r#"
            UPDATE coupon_redemptions
               SET status = 'expired',
                   released_at = $1,
                   release_reason = 'reservation_ttl_expired',
                   updated_at = $1
             WHERE store_id = $2
               AND coupon_code_id = $3
               AND status = 'reserved'
               AND expires_at IS NOT NULL
               AND expires_at <= $1
            "#,
        )
        .bind(now)
        .bind(store_uuid)
        .bind(coupon_code_id)
        .execute(&mut **tx)
        .await?;

        if expired_cleanup.rows_affected() > 0 {
            let reclaimed = i32::try_from(expired_cleanup.rows_affected()).unwrap_or(0);
            sqlx::query(
                "UPDATE coupon_codes SET current_uses = GREATEST(current_uses - $1, 0), version = version + 1 WHERE store_id = $2 AND id = $3",
            )
            .bind(reclaimed)
            .bind(store_uuid)
            .bind(coupon_code_id)
            .execute(&mut **tx)
            .await?;
        }

        // 4. Authoritative active usage count ('reserved' + 'committed')
        let (active_uses,): (i64,) = sqlx::query_as(
            r#"
            SELECT COUNT(*)
              FROM coupon_redemptions
             WHERE store_id = $1
               AND coupon_code_id = $2
               AND status IN ('reserved', 'committed')
            "#,
        )
        .bind(store_uuid)
        .bind(coupon_code_id)
        .fetch_one(&mut **tx)
        .await?;

        let (current_uses_db,): (i32,) =
            sqlx::query_as("SELECT current_uses FROM coupon_codes WHERE store_id = $1 AND id = $2")
                .bind(store_uuid)
                .bind(coupon_code_id)
                .fetch_one(&mut **tx)
                .await?;

        let effective_uses = active_uses.max(i64::from(current_uses_db));
        if let Some(max_u) = max_uses_opt {
            if effective_uses >= i64::from(max_u) {
                return Err(DomainError::Conflict {
                    code: "COUPON_USAGE_LIMIT_EXCEEDED",
                    message: format!(
                        "Coupon '{code_str}' has reached its maximum usage limit ({max_u})"
                    ),
                });
            }
        }

        // 5. Enforce per-customer usage limit across (customer_id OR normalized customer_email)
        let cust_uses = Self::count_customer_redemptions_in_tx(
            tx,
            store_uuid,
            coupon_code_id,
            customer_id,
            customer_email,
        )
        .await?;
        if cust_uses >= u32::try_from(max_per_customer).unwrap_or(1) {
            return Err(DomainError::Conflict {
                code: "COUPON_PER_CUSTOMER_LIMIT_EXCEEDED",
                message: format!(
                    "Customer has reached the per-customer usage limit ({max_per_customer}) for coupon '{code_str}'"
                ),
            });
        }

        // 6. State transition Eligible -> Reserved, increment coupon_codes.current_uses, insert coupon_redemptions
        let state = RedemptionState::Eligible.transition_to(RedemptionState::Reserved)?;
        let expires_at = now + Duration::minutes(ttl_minutes.max(1));
        let redemption_id = Uuid::new_v4();
        let email_norm = customer_email.map(|e| e.trim().to_ascii_lowercase());

        sqlx::query(
            r#"
            UPDATE coupon_codes
               SET current_uses = current_uses + 1,
                   version = version + 1
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(store_uuid)
        .bind(coupon_code_id)
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO coupon_redemptions (
                id, store_id, promotion_id, coupon_code_id, checkout_session_id, order_id,
                customer_id, customer_email, discount_amount_minor, status,
                idempotency_key, expires_at, redeemed_at, updated_at
            ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9, $10,
                $11, $12, $13, $13
            )
            "#,
        )
        .bind(redemption_id)
        .bind(store_uuid)
        .bind(promotion_id)
        .bind(coupon_code_id)
        .bind(checkout_session_id)
        .bind(order_id.map(|o| o.as_uuid()))
        .bind(customer_id)
        .bind(&email_norm)
        .bind(discount_amount.amount_minor().max(1))
        .bind(state.as_str())
        .bind(idem_clean)
        .bind(expires_at)
        .bind(now)
        .execute(&mut **tx)
        .await?;

        Ok(PromotionReservation {
            id: redemption_id,
            store_id: store_uuid,
            promotion_id,
            coupon_code_id,
            coupon_code: code_str,
            checkout_session_id,
            order_id: order_id.map(|o| o.as_uuid()),
            customer_id,
            customer_email: email_norm,
            discount_amount,
            state,
            idempotency_key: Some(idem_clean.to_string()),
            expires_at: Some(expires_at),
        })
    }

    /// Commits any coupon redemptions linked to `order_id` when payment succeeds.
    ///
    /// - Idempotent if already `committed`.
    /// - If `reserved`, transitions `Reserved -> Committed`.
    /// - If `expired` or `released` before a late payment webhook arrived, attempts to re-acquire
    ///   quota on `coupon_codes FOR UPDATE`; if quota is still available, increments `current_uses`
    ///   and commits; otherwise returns `DELAYED_PAYMENT_COUPON_EXHAUSTED`.
    pub async fn commit_redemptions_for_order_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        order_id: OrderId,
    ) -> Result<u32, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let rows: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
            r#"
            SELECT id, coupon_code_id, status
              FROM coupon_redemptions
             WHERE store_id = $1 AND order_id = $2
              ORDER BY id ASC
               FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .fetch_all(&mut **tx)
        .await?;

        let mut committed_count = 0;
        for (redemption_id, coupon_code_id, status_str) in rows {
            match status_str.as_str() {
                "committed" => {
                    committed_count += 1;
                }
                "reserved" => {
                    let next =
                        RedemptionState::Reserved.transition_to(RedemptionState::Committed)?;
                    sqlx::query(
                        r#"
                        UPDATE coupon_redemptions
                           SET status = $1,
                               committed_at = now(),
                               updated_at = now()
                         WHERE store_id = $2 AND id = $3
                        "#,
                    )
                    .bind(next.as_str())
                    .bind(store_uuid)
                    .bind(redemption_id)
                    .execute(&mut **tx)
                    .await?;
                    committed_count += 1;
                }
                "expired" | "released" => {
                    // Delayed payment arrived after reservation expired/released -> lock coupon and check quota
                    let (max_uses_opt, cur_uses): (Option<i32>, i32) = sqlx::query_as(
                        "SELECT max_uses, current_uses FROM coupon_codes WHERE store_id = $1 AND id = $2 FOR UPDATE",
                    )
                    .bind(store_uuid)
                    .bind(coupon_code_id)
                    .fetch_one(&mut **tx)
                    .await?;

                    if let Some(max_u) = max_uses_opt {
                        if cur_uses >= max_u {
                            return Err(DomainError::Conflict {
                                code: "DELAYED_PAYMENT_COUPON_EXHAUSTED",
                                message: format!(
                                    "Late payment arrived after coupon reservation expired and coupon {coupon_code_id} is now exhausted"
                                ),
                            });
                        }
                    }

                    sqlx::query(
                        "UPDATE coupon_codes SET current_uses = current_uses + 1, version = version + 1 WHERE store_id = $1 AND id = $2",
                    )
                    .bind(store_uuid)
                    .bind(coupon_code_id)
                    .execute(&mut **tx)
                    .await?;

                    sqlx::query(
                        r#"
                        UPDATE coupon_redemptions
                           SET status = 'committed',
                               committed_at = now(),
                               released_at = NULL,
                               release_reason = 'late_payment_recovered',
                               updated_at = now()
                         WHERE store_id = $1 AND id = $2
                        "#,
                    )
                    .bind(store_uuid)
                    .bind(redemption_id)
                    .execute(&mut **tx)
                    .await?;
                    committed_count += 1;
                }
                _ => {}
            }
        }

        Ok(committed_count)
    }

    /// Releases coupon redemptions for `order_id` on payment failure or pre-fulfillment order cancellation.
    ///
    /// If `release_committed_on_order_cancel` is `false` (e.g. payment failure webhook), only `reserved`
    /// redemptions are released (a `committed` redemption is never released by a late failure webhook).
    pub async fn release_redemptions_for_order_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        order_id: OrderId,
        reason: &str,
        release_committed_on_order_cancel: bool,
    ) -> Result<u32, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let rows: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
            r#"
            SELECT id, coupon_code_id, status
              FROM coupon_redemptions
             WHERE store_id = $1 AND order_id = $2
              ORDER BY id ASC
               FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .fetch_all(&mut **tx)
        .await?;

        let mut released_count = 0;
        for (redemption_id, coupon_code_id, status_str) in rows {
            let should_release = status_str == "reserved"
                || (release_committed_on_order_cancel && status_str == "committed");
            if !should_release {
                continue;
            }

            sqlx::query(
                r#"
                UPDATE coupon_redemptions
                   SET status = 'released',
                       released_at = now(),
                       release_reason = $1,
                       updated_at = now()
                 WHERE store_id = $2 AND id = $3
                "#,
            )
            .bind(reason)
            .bind(store_uuid)
            .bind(redemption_id)
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                r#"
                UPDATE coupon_codes
                   SET current_uses = GREATEST(current_uses - 1, 0),
                       version = version + 1
                 WHERE store_id = $1 AND id = $2
                "#,
            )
            .bind(store_uuid)
            .bind(coupon_code_id)
            .execute(&mut **tx)
            .await?;

            released_count += 1;
        }

        Ok(released_count)
    }

    /// Sweeps expired `reserved` coupon holds across `store_id` without ever touching `committed` redemptions.
    pub async fn sweep_expired_reservations(
        pool: &PgPool,
        scope: StoreScopeGuard,
        now: DateTime<Utc>,
    ) -> Result<u32, DomainError> {
        let mut tx = pool.begin().await?;
        let store_uuid = scope.store_id().as_uuid();

        let expired_rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
            r#"
            SELECT id, coupon_code_id
              FROM coupon_redemptions
             WHERE store_id = $1
               AND status = 'reserved'
               AND expires_at IS NOT NULL
               AND expires_at <= $2
              ORDER BY id ASC
               FOR UPDATE SKIP LOCKED
            "#,
        )
        .bind(store_uuid)
        .bind(now)
        .fetch_all(&mut *tx)
        .await?;

        let mut swept = 0;
        for (redemption_id, coupon_code_id) in expired_rows {
            let next = RedemptionState::Reserved.transition_to(RedemptionState::Expired)?;
            sqlx::query(
                r#"
                UPDATE coupon_redemptions
                   SET status = $1,
                       released_at = $2,
                       release_reason = 'expired_sweep',
                       updated_at = $2
                 WHERE store_id = $3 AND id = $4 AND status = 'reserved'
                "#,
            )
            .bind(next.as_str())
            .bind(now)
            .bind(store_uuid)
            .bind(redemption_id)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                r#"
                UPDATE coupon_codes
                   SET current_uses = GREATEST(current_uses - 1, 0),
                       version = version + 1
                 WHERE store_id = $1 AND id = $2
                "#,
            )
            .bind(store_uuid)
            .bind(coupon_code_id)
            .execute(&mut *tx)
            .await?;

            swept += 1;
        }

        tx.commit().await?;
        Ok(swept)
    }

    async fn count_customer_redemptions_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        store_uuid: Uuid,
        coupon_code_id: Uuid,
        customer_id: Option<Uuid>,
        customer_email: Option<&str>,
    ) -> Result<u32, DomainError> {
        let email_norm = customer_email
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty());

        if customer_id.is_none() && email_norm.is_none() {
            return Ok(0);
        }

        let (cnt,): (i64,) = sqlx::query_as(
            r#"
            SELECT COUNT(*)
              FROM coupon_redemptions
             WHERE store_id = $1
               AND coupon_code_id = $2
               AND status IN ('reserved', 'committed')
               AND (
                   ($3::uuid IS NOT NULL AND customer_id = $3)
                   OR ($4::text IS NOT NULL AND customer_email = $4)
               )
            "#,
        )
        .bind(store_uuid)
        .bind(coupon_code_id)
        .bind(customer_id)
        .bind(email_norm)
        .fetch_one(&mut **tx)
        .await?;

        Ok(u32::try_from(cnt).unwrap_or(0))
    }

    async fn load_single_promotion_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        store_uuid: Uuid,
        promotion_id: Uuid,
    ) -> Result<Promotion, DomainError> {
        type PromoCoreTuple = (
            Uuid,
            Option<String>,
            String,
            Option<String>,
            String,
            i32,
            String,
            bool,
            String,
            i64,
            Option<String>,
            i64,
            Option<i64>,
            i64,
        );
        let core_row: Option<PromoCoreTuple> = sqlx::query_as(
            r#"
            SELECT
                id,
                code,
                name,
                description,
                status,
                priority,
                stacking_policy,
                is_automatic,
                discount_type,
                discount_value,
                trim(currency),
                min_subtotal_minor,
                max_discount_minor,
                version
              FROM promotions
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(store_uuid)
        .bind(promotion_id)
        .fetch_optional(&mut **tx)
        .await?;

        let (
            id,
            code_opt,
            name,
            description,
            status_str,
            priority,
            stacking_str,
            is_automatic,
            discount_type,
            discount_value,
            curr_opt,
            min_sub_m,
            max_disc_m,
            version,
        ) = core_row.ok_or_else(|| DomainError::NotFound {
            code: "PROMOTION_NOT_FOUND",
            message: format!("Promotion {promotion_id} not found in store scope"),
        })?;

        type PromoCondTuple = (
            i32,
            Option<Uuid>,
            bool,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
        );
        let (min_qty_i32, customer_group_id, first_order_only, starts_at, ends_at): PromoCondTuple =
            sqlx::query_as(
                r#"
                SELECT
                    min_quantity,
                    customer_group_id,
                    first_order_only,
                    starts_at,
                    ends_at
                  FROM promotions
                 WHERE store_id = $1 AND id = $2
                "#,
            )
            .bind(store_uuid)
            .bind(promotion_id)
            .fetch_one(&mut **tx)
            .await?;

        let curr = match curr_opt.as_deref() {
            Some(c) if !c.is_empty() => CurrencyCode::from_str(c)?,
            _ => CurrencyCode::USD,
        };

        let benefit = match discount_type.as_str() {
            "percentage_bps" => PromotionBenefit::PercentageDiscount {
                bps: u32::try_from(discount_value).unwrap_or(0),
                max_discount: match max_disc_m {
                    Some(m) => Some(Money::new(m, curr)?),
                    None => None,
                },
            },
            "fixed_amount_minor" => {
                PromotionBenefit::FixedAmountDiscount(Money::new(discount_value, curr)?)
            }
            "free_shipping" => PromotionBenefit::FreeShipping {
                max_discount: match max_disc_m {
                    Some(m) => Some(Money::new(m, curr)?),
                    None => None,
                },
            },
            other => {
                return Err(DomainError::Validation {
                    code: "INVALID_DISCOUNT_TYPE",
                    message: format!("Unsupported discount_type '{other}'"),
                })
            }
        };

        let rule_rows: Vec<(String, serde_json::Value)> = sqlx::query_as(
            "SELECT rule_type, rule_config FROM promotion_rules WHERE store_id = $1 AND promotion_id = $2",
        )
        .bind(store_uuid)
        .bind(promotion_id)
        .fetch_all(&mut **tx)
        .await?;

        let mut eligible_variant_ids: Option<Vec<VariantId>> = None;
        let mut eligible_product_ids: Option<Vec<Uuid>> = None;
        let mut eligible_category_ids: Option<Vec<Uuid>> = None;

        for (r_type, r_cfg) in rule_rows {
            match r_type.as_str() {
                "eligible_variant" => {
                    if let Some(arr) = r_cfg.get("variant_ids").and_then(|v| v.as_array()) {
                        let parsed: Vec<VariantId> = arr
                            .iter()
                            .filter_map(|v| v.as_str())
                            .filter_map(|s| VariantId::from_str(s).ok())
                            .collect();
                        if !parsed.is_empty() {
                            eligible_variant_ids = Some(parsed);
                        }
                    }
                }
                "eligible_product" => {
                    if let Some(arr) = r_cfg.get("product_ids").and_then(|v| v.as_array()) {
                        let parsed: Vec<Uuid> = arr
                            .iter()
                            .filter_map(|v| v.as_str())
                            .filter_map(|s| Uuid::parse_str(s).ok())
                            .collect();
                        if !parsed.is_empty() {
                            eligible_product_ids = Some(parsed);
                        }
                    }
                }
                "eligible_category" => {
                    if let Some(arr) = r_cfg.get("category_ids").and_then(|v| v.as_array()) {
                        let parsed: Vec<Uuid> = arr
                            .iter()
                            .filter_map(|v| v.as_str())
                            .filter_map(|s| Uuid::parse_str(s).ok())
                            .collect();
                        if !parsed.is_empty() {
                            eligible_category_ids = Some(parsed);
                        }
                    }
                }
                _ => {}
            }
        }

        let stacking_policy = PromotionStackingPolicy::from_str(&stacking_str)?;
        let status = PromotionStatus::from_str(&status_str)?;
        let min_order_amount = if min_sub_m > 0 {
            Some(Money::new(min_sub_m, curr)?)
        } else {
            None
        };
        let min_q = u32::try_from(min_qty_i32).unwrap_or(1);

        Ok(Promotion {
            id,
            store_id: store_uuid,
            code: code_opt.unwrap_or_else(|| format!("PROMO-{}", &id.simple().to_string()[..8])),
            name,
            description,
            status,
            priority,
            stacking_policy,
            is_automatic,
            benefit,
            condition: PromotionCondition {
                min_order_amount,
                min_quantity: if min_q > 1 { Some(min_q) } else { None },
                customer_group_id,
                eligible_product_ids,
                eligible_variant_ids,
                eligible_category_ids,
                first_order_only,
            },
            starts_at: Some(starts_at),
            ends_at,
            is_exclusive: stacking_policy == PromotionStackingPolicy::Exclusive,
            version,
        })
    }

    async fn load_coupons_for_promotion_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        store_uuid: Uuid,
        promotion_id: Uuid,
    ) -> Result<Vec<CouponCode>, DomainError> {
        type CouponRowTuple = (
            Uuid,
            String,
            Option<i32>,
            i32,
            i32,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            bool,
            i64,
        );
        let rows: Vec<CouponRowTuple> = sqlx::query_as(
            r#"
            SELECT
                id, code, max_uses, max_uses_per_customer, current_uses,
                starts_at, ends_at, active, version
              FROM coupon_codes
             WHERE store_id = $1 AND promotion_id = $2
             ORDER BY code ASC
            "#,
        )
        .bind(store_uuid)
        .bind(promotion_id)
        .fetch_all(&mut **tx)
        .await?;

        Ok(rows
            .into_iter()
            .map(
                |(id, code, max_u, max_cust, cur_u, starts_at, ends_at, active, version)| {
                    CouponCode {
                        id,
                        store_id: store_uuid,
                        promotion_id,
                        code,
                        total_usage_limit: max_u.and_then(|v| u32::try_from(v).ok()),
                        usage_count: u32::try_from(cur_u).unwrap_or(0),
                        per_customer_limit: u32::try_from(max_cust).ok(),
                        starts_at,
                        ends_at,
                        active,
                        version,
                    }
                },
            )
            .collect())
    }

    /// Aggregates line-level discount allocations from `PromotionEvaluationResult` into a map keyed by `VariantId`.
    #[must_use]
    pub fn line_discount_map(result: &PromotionEvaluationResult) -> HashMap<VariantId, i64> {
        let mut map = HashMap::with_capacity(result.line_discount_totals.len());
        for alloc in &result.line_discount_totals {
            *map.entry(alloc.variant_id).or_insert(0) += alloc.amount.amount_minor();
        }
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn sample_promo(
        store_id: Uuid,
        code: &str,
        priority: i32,
        policy: PromotionStackingPolicy,
        benefit: PromotionBenefit,
    ) -> Promotion {
        Promotion {
            id: Uuid::new_v4(),
            store_id,
            code: code.to_string(),
            name: code.to_string(),
            description: None,
            status: PromotionStatus::Active,
            priority,
            stacking_policy: policy,
            is_automatic: true,
            benefit,
            condition: PromotionCondition::default(),
            starts_at: None,
            ends_at: None,
            is_exclusive: policy == PromotionStackingPolicy::Exclusive,
            version: 1,
        }
    }

    #[test]
    fn promotion_and_redemption_state_machines_enforce_valid_transitions() {
        let mut st = PromotionStatus::Draft;
        st = st.transition_to(PromotionStatus::Active).unwrap();
        st = st.transition_to(PromotionStatus::Paused).unwrap();
        st = st.transition_to(PromotionStatus::Active).unwrap();
        st = st.transition_to(PromotionStatus::Expired).unwrap();
        st = st.transition_to(PromotionStatus::Archived).unwrap();
        assert!(st.transition_to(PromotionStatus::Active).is_err());

        let mut red = RedemptionState::Eligible;
        red = red.transition_to(RedemptionState::Reserved).unwrap();
        red = red.transition_to(RedemptionState::Committed).unwrap();
        // Committed redemptions can never transition to Released or Expired
        assert!(red.transition_to(RedemptionState::Released).is_err());
        assert!(red.transition_to(RedemptionState::Expired).is_err());

        let res2 = RedemptionState::Reserved;
        assert_eq!(
            res2.transition_to(RedemptionState::Released).unwrap(),
            RedemptionState::Released
        );
        assert_eq!(
            res2.transition_to(RedemptionState::Expired).unwrap(),
            RedemptionState::Expired
        );
    }

    #[test]
    fn promotion_basic_benefit_calculation_and_vnd_zero_decimal_safety() {
        let store_id = Uuid::new_v4();
        let v1 = VariantId::new();
        let v2 = VariantId::new();
        let v3 = VariantId::new();
        let now = Utc.with_ymd_and_hms(2026, 6, 1, 12, 0, 0).unwrap();

        // VND zero-decimal test: 3 lines of 100,000 VND = 300,000 VND with 10,000 VND fixed discount
        // Pro-rata allocation must split 10,000 VND into [3334, 3333, 3333] summing to exactly 10,000 VND!
        let promo_vnd = sample_promo(
            store_id,
            "VND10K",
            10,
            PromotionStackingPolicy::Combinable,
            PromotionBenefit::FixedAmountDiscount(Money::new(10_000, CurrencyCode::VND).unwrap()),
        );
        let ctx_vnd = PromotionEvaluationContext {
            store_id,
            currency: CurrencyCode::VND,
            customer_id: None,
            customer_email: None,
            customer_group_ids: vec![],
            is_first_order: false,
            applied_coupon_codes: vec![],
            cart_total: Money::new(300_000, CurrencyCode::VND).unwrap(),
            shipping_amount: Money::zero(CurrencyCode::VND),
            lines: vec![
                EvaluationLine {
                    variant_id: v1,
                    product_id: None,
                    category_ids: vec![],
                    quantity: 1,
                    unit_price: Money::new(100_000, CurrencyCode::VND).unwrap(),
                },
                EvaluationLine {
                    variant_id: v2,
                    product_id: None,
                    category_ids: vec![],
                    quantity: 1,
                    unit_price: Money::new(100_000, CurrencyCode::VND).unwrap(),
                },
                EvaluationLine {
                    variant_id: v3,
                    product_id: None,
                    category_ids: vec![],
                    quantity: 1,
                    unit_price: Money::new(100_000, CurrencyCode::VND).unwrap(),
                },
            ],
            at: now,
        };

        let res = PromotionEngine::evaluate(
            &[PromotionCandidate {
                promotion: promo_vnd,
                coupon: None,
                customer_redemption_count: 0,
            }],
            &ctx_vnd,
        )
        .unwrap();

        assert_eq!(res.total_discount.amount_minor(), 10_000);
        assert_eq!(res.net_subtotal.amount_minor(), 290_000);
        let alloc_amounts: Vec<i64> = res
            .line_discount_totals
            .iter()
            .map(|a| a.amount.amount_minor())
            .collect();
        assert_eq!(alloc_amounts, vec![3334, 3333, 3333]);
        assert_eq!(alloc_amounts.iter().sum::<i64>(), 10_000);
    }

    #[test]
    fn promotion_engine_enforces_exclusive_vs_combinable_and_caps_at_subtotal() {
        let store_id = Uuid::new_v4();
        let v1 = VariantId::new();
        let now = Utc::now();

        let excl_promo = sample_promo(
            store_id,
            "EXCL30",
            20,
            PromotionStackingPolicy::Exclusive,
            PromotionBenefit::PercentageDiscount {
                bps: 3000,
                max_discount: Some(Money::new(2_500, CurrencyCode::USD).unwrap()),
            },
        );
        let comb_promo = sample_promo(
            store_id,
            "COMB10",
            10,
            PromotionStackingPolicy::Combinable,
            PromotionBenefit::FixedAmountDiscount(Money::new(1_000, CurrencyCode::USD).unwrap()),
        );

        let ctx = PromotionEvaluationContext {
            store_id,
            currency: CurrencyCode::USD,
            customer_id: None,
            customer_email: None,
            customer_group_ids: vec![],
            is_first_order: true,
            applied_coupon_codes: vec![],
            cart_total: Money::new(10_000, CurrencyCode::USD).unwrap(),
            shipping_amount: Money::new(1_500, CurrencyCode::USD).unwrap(),
            lines: vec![EvaluationLine {
                variant_id: v1,
                product_id: None,
                category_ids: vec![],
                quantity: 1,
                unit_price: Money::new(10_000, CurrencyCode::USD).unwrap(),
            }],
            at: now,
        };

        // Exclusive promo has priority 20 > Combinable priority 10, so ONLY EXCL30 applies (capped at $25.00 = 2500 minor)
        let res = PromotionEngine::evaluate(
            &[
                PromotionCandidate {
                    promotion: comb_promo.clone(),
                    coupon: None,
                    customer_redemption_count: 0,
                },
                PromotionCandidate {
                    promotion: excl_promo,
                    coupon: None,
                    customer_redemption_count: 0,
                },
            ],
            &ctx,
        )
        .unwrap();

        assert_eq!(res.applied_discounts.len(), 1);
        assert_eq!(res.applied_discounts[0].promotion_code, "EXCL30");
        assert_eq!(res.total_discount.amount_minor(), 2_500);
        assert_eq!(res.net_subtotal.amount_minor(), 7_500);

        // Two combinable promotions + huge fixed discount capped at cart subtotal (never negative!)
        let huge_comb = sample_promo(
            store_id,
            "HUGE500",
            5,
            PromotionStackingPolicy::Combinable,
            PromotionBenefit::FixedAmountDiscount(Money::new(50_000, CurrencyCode::USD).unwrap()),
        );
        let res_comb = PromotionEngine::evaluate(
            &[
                PromotionCandidate {
                    promotion: comb_promo,
                    coupon: None,
                    customer_redemption_count: 0,
                },
                PromotionCandidate {
                    promotion: huge_comb,
                    coupon: None,
                    customer_redemption_count: 0,
                },
            ],
            &ctx,
        )
        .unwrap();

        assert_eq!(res_comb.applied_discounts.len(), 2);
        assert_eq!(res_comb.subtotal_discount.amount_minor(), 10_000);
        assert_eq!(res_comb.net_subtotal.amount_minor(), 0);
    }

    #[test]
    fn promotion_engine_enforces_schedule_coupons_eligibility_and_free_shipping() {
        let store_id = Uuid::new_v4();
        let v1 = VariantId::new();
        let v2 = VariantId::new();
        let cat_vip = Uuid::new_v4();
        let group_vip = Uuid::new_v4();
        let now = Utc.with_ymd_and_hms(2026, 6, 15, 12, 0, 0).unwrap();

        // 1. Coupon-gated promotion targeting only category `cat_vip` + customer group `group_vip` + first_order_only
        let mut coupon_promo = sample_promo(
            store_id,
            "VIPFIRST20",
            15,
            PromotionStackingPolicy::Combinable,
            PromotionBenefit::PercentageDiscount {
                bps: 2000,
                max_discount: None,
            },
        );
        coupon_promo.is_automatic = false;
        coupon_promo.condition = PromotionCondition {
            min_order_amount: Some(Money::new(5_000, CurrencyCode::USD).unwrap()),
            min_quantity: Some(2),
            customer_group_id: Some(group_vip),
            eligible_product_ids: None,
            eligible_variant_ids: None,
            eligible_category_ids: Some(vec![cat_vip]),
            first_order_only: true,
        };

        let coupon = CouponCode {
            id: Uuid::new_v4(),
            store_id,
            promotion_id: coupon_promo.id,
            code: normalize_coupon_code("  vip-20  ").unwrap(),
            total_usage_limit: Some(10),
            usage_count: 2,
            per_customer_limit: Some(1),
            starts_at: Some(now - Duration::days(1)),
            ends_at: Some(now + Duration::days(1)),
            active: true,
            version: 1,
        };
        assert_eq!(coupon.code, "VIP-20");

        // 2. Automatic FreeShipping promotion capped at $12.00
        let free_ship_promo = sample_promo(
            store_id,
            "FREESHIP12",
            5,
            PromotionStackingPolicy::Combinable,
            PromotionBenefit::FreeShipping {
                max_discount: Some(Money::new(1_200, CurrencyCode::USD).unwrap()),
            },
        );

        // 3. Expired promotion (should be ignored)
        let mut expired_promo = sample_promo(
            store_id,
            "EXPIRED50",
            100,
            PromotionStackingPolicy::Exclusive,
            PromotionBenefit::PercentageDiscount {
                bps: 5000,
                max_discount: None,
            },
        );
        expired_promo.ends_at = Some(now - Duration::seconds(1));

        let ctx = PromotionEvaluationContext {
            store_id,
            currency: CurrencyCode::USD,
            customer_id: Some(Uuid::new_v4()),
            customer_email: Some("vip@example.com".to_string()),
            customer_group_ids: vec![group_vip],
            is_first_order: true,
            applied_coupon_codes: vec!["vip-20".to_string()],
            cart_total: Money::new(12_000, CurrencyCode::USD).unwrap(),
            shipping_amount: Money::new(1_500, CurrencyCode::USD).unwrap(),
            lines: vec![
                // Eligible line in cat_vip: qty 2 * $40.00 = $80.00 (8000 minor)
                EvaluationLine {
                    variant_id: v1,
                    product_id: None,
                    category_ids: vec![cat_vip],
                    quantity: 2,
                    unit_price: Money::new(4_000, CurrencyCode::USD).unwrap(),
                },
                // Ineligible line not in cat_vip: qty 1 * $40.00 = $40.00 (4000 minor)
                EvaluationLine {
                    variant_id: v2,
                    product_id: None,
                    category_ids: vec![],
                    quantity: 1,
                    unit_price: Money::new(4_000, CurrencyCode::USD).unwrap(),
                },
            ],
            at: now,
        };

        let result = PromotionEngine::evaluate(
            &[
                PromotionCandidate {
                    promotion: expired_promo,
                    coupon: None,
                    customer_redemption_count: 0,
                },
                PromotionCandidate {
                    promotion: coupon_promo.clone(),
                    coupon: Some(coupon.clone()),
                    customer_redemption_count: 0,
                },
                PromotionCandidate {
                    promotion: free_ship_promo,
                    coupon: None,
                    customer_redemption_count: 0,
                },
            ],
            &ctx,
        )
        .unwrap();

        // 20% off $80.00 eligible line = $16.00 (1600 minor), plus $12.00 capped shipping discount = $28.00 total
        assert_eq!(result.applied_discounts.len(), 2);
        assert_eq!(result.subtotal_discount.amount_minor(), 1_600);
        assert_eq!(result.shipping_discount.amount_minor(), 1_200);
        assert_eq!(result.total_discount.amount_minor(), 2_800);
        assert_eq!(result.net_subtotal.amount_minor(), 10_400);
        assert_eq!(result.net_shipping.amount_minor(), 300);

        // If customer already redeemed once (customer_redemption_count == 1 == per_customer_limit), coupon promo is skipped
        let exhausted_for_cust = PromotionEngine::evaluate(
            &[PromotionCandidate {
                promotion: coupon_promo,
                coupon: Some(coupon),
                customer_redemption_count: 1,
            }],
            &ctx,
        )
        .unwrap();
        assert!(exhausted_for_cust.applied_discounts.is_empty());
    }
}
