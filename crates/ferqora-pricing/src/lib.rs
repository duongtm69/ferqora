//! `ferqora-pricing` — Layer 2 (`L2`) price lists, tiered minor-unit prices, customer-group/channel
//! specificity, and deterministic price resolution.
//!
//! Ownership (`docs/02-architecture.md` & `ADR-011`):
//! - Tables: `price_lists`, `prices`, `price_rules`, `exchange_rate_snapshots`, `customer_groups`, `customer_group_memberships`
//! - Allowed internal crate dependencies: `L0`, `ferqora-store`, `ferqora-catalog`

use std::str::FromStr;

use chrono::{DateTime, Utc};
use ferqora_foundation::{
    CurrencyCode, DomainError, Money, PaginationLimit, RequestId, UserId, VariantId,
};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomerGroup {
    pub id: Uuid,
    pub store_id: Uuid,
    pub code: String,
    pub name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceList {
    pub id: Uuid,
    pub store_id: Uuid,
    pub channel_id: Option<Uuid>,
    pub customer_group_id: Option<Uuid>,
    pub code: String,
    pub name: String,
    pub is_default: bool,
    pub priority: i32,
    pub starts_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
    pub active: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriceEntry {
    pub id: Uuid,
    pub store_id: Uuid,
    pub price_list_id: Uuid,
    pub price_list_code: String,
    pub variant_id: VariantId,
    pub currency: CurrencyCode,
    pub amount: Money,
    pub compare_at: Option<Money>,
    pub min_quantity: u32,
    pub priority: i32,
    pub is_default_list: bool,
    pub channel_id: Option<Uuid>,
    pub customer_group_id: Option<Uuid>,
}

impl PriceEntry {
    /// Specificity score (`0..=2`): +1 if bound to a specific sales channel, +1 if bound to a specific customer group.
    #[must_use]
    pub const fn specificity_score(&self) -> u8 {
        (self.channel_id.is_some() as u8) + (self.customer_group_id.is_some() as u8)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PriceRuleAdjustment {
    PercentageBps(u32),
    FixedMinor(Money),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PricingContext {
    pub store_id: Uuid,
    pub variant_id: VariantId,
    pub currency: CurrencyCode,
    pub sales_channel_id: Option<Uuid>,
    pub customer_group_id: Option<Uuid>,
    pub quantity: u32,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedPrice {
    pub unit_price: Money,
    pub compare_at_price: Option<Money>,
    pub line_subtotal: Money,
    pub price_list_id: Uuid,
    pub price_list_code: String,
    pub price_entry_id: Uuid,
    pub priority: i32,
    pub min_quantity: u32,
    pub is_default_list: bool,
    pub specificity_score: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatePriceListInput {
    pub code: String,
    pub name: String,
    pub channel_id: Option<Uuid>,
    pub customer_group_id: Option<Uuid>,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default)]
    pub priority: i32,
    pub starts_at: Option<DateTime<Utc>>,
    pub ends_at: Option<DateTime<Utc>>,
    #[serde(default = "default_active_true")]
    pub active: bool,
}

fn default_active_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertPriceEntryInput {
    pub variant_id: VariantId,
    pub currency: String,
    pub amount_minor: i64,
    pub compare_at_amount_minor: Option<i64>,
    #[serde(default = "default_min_qty_one")]
    pub min_quantity: u32,
}

fn default_min_qty_one() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PricingPreviewInput {
    pub variant_id: VariantId,
    pub currency: String,
    #[serde(default = "default_min_qty_one")]
    pub quantity: u32,
    pub sales_channel_id: Option<Uuid>,
    pub customer_group_id: Option<Uuid>,
    pub at: Option<DateTime<Utc>>,
}

pub struct PricingEngine;

impl PricingEngine {
    pub fn apply_rule(base: Money, rule: PriceRuleAdjustment) -> Result<Money, DomainError> {
        match rule {
            PriceRuleAdjustment::PercentageBps(bps) => {
                if bps > 10_000 {
                    return Err(DomainError::Validation {
                        code: "INVALID_PRICE_RULE_BPS",
                        message: "Percentage reduction cannot exceed 10000 bps (100%)".to_string(),
                    });
                }
                let reduction = base.apply_bps_half_up(bps)?;
                base.checked_sub(reduction)
            }
            PriceRuleAdjustment::FixedMinor(discount) => {
                if discount.currency() != base.currency() {
                    return Err(DomainError::CurrencyMismatch {
                        expected: base.currency(),
                        actual: discount.currency(),
                    });
                }
                if discount.amount_minor() > base.amount_minor() {
                    Ok(Money::zero(base.currency()))
                } else {
                    base.checked_sub(discount)
                }
            }
        }
    }

    /// Pure deterministic candidate resolver.
    ///
    /// Precedence & tie-breaking rules:
    /// 1. `priority DESC` (higher priority price list wins)
    /// 2. `specificity_score DESC` (channel + customer_group bound > single-bound > unbound)
    /// 3. `is_default_list ASC` (override price list `false` beats default fallback list `true` on equal priority)
    /// 4. `min_quantity DESC` (highest eligible quantity break wins)
    /// 5. `amount_minor ASC` (customer-favorable lowest price on exact priority/tier tie)
    /// 6. `id ASC` (deterministic UUID tie-breaker)
    pub fn resolve_from_candidates(
        mut candidates: Vec<PriceEntry>,
        ctx: &PricingContext,
    ) -> Result<ResolvedPrice, DomainError> {
        if ctx.quantity == 0 {
            return Err(DomainError::Validation {
                code: "INVALID_PRICING_QUANTITY",
                message: "Pricing resolution quantity must be >= 1".to_string(),
            });
        }

        candidates.retain(|c| {
            c.store_id == ctx.store_id
                && c.variant_id == ctx.variant_id
                && c.currency == ctx.currency
                && c.min_quantity <= ctx.quantity
                && (ctx.sales_channel_id.is_none()
                    || c.channel_id.is_none()
                    || c.channel_id == ctx.sales_channel_id)
                && (c.customer_group_id.is_none() || c.customer_group_id == ctx.customer_group_id)
        });

        candidates.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| b.specificity_score().cmp(&a.specificity_score()))
                .then_with(|| a.is_default_list.cmp(&b.is_default_list))
                .then_with(|| b.min_quantity.cmp(&a.min_quantity))
                .then_with(|| a.amount.amount_minor().cmp(&b.amount.amount_minor()))
                .then_with(|| a.id.cmp(&b.id))
        });

        let best = candidates
            .into_iter()
            .next()
            .ok_or_else(|| DomainError::NotFound {
                code: "PRICE_NOT_FOUND",
                message: format!(
                    "No active price found for variant {} in currency {}",
                    ctx.variant_id,
                    ctx.currency.as_str()
                ),
            })?;

        let line_subtotal = best.amount.checked_mul_qty(ctx.quantity)?;
        let specificity_score = best.specificity_score();

        Ok(ResolvedPrice {
            unit_price: best.amount,
            compare_at_price: best.compare_at,
            line_subtotal,
            price_list_id: best.price_list_id,
            price_list_code: best.price_list_code,
            price_entry_id: best.id,
            priority: best.priority,
            min_quantity: best.min_quantity,
            is_default_list: best.is_default_list,
            specificity_score,
        })
    }

    pub async fn resolve_detailed(
        pool: &PgPool,
        ctx: &PricingContext,
    ) -> Result<ResolvedPrice, DomainError> {
        let candidates = PgPricingRepository::find_candidates(pool, ctx).await?;
        Self::resolve_from_candidates(candidates, ctx)
    }

    pub async fn resolve_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        ctx: &PricingContext,
    ) -> Result<ResolvedPrice, DomainError> {
        let candidates = PgPricingRepository::find_candidates_in_tx(tx, ctx).await?;
        Self::resolve_from_candidates(candidates, ctx)
    }

    pub async fn resolve(pool: &PgPool, ctx: PricingContext) -> Result<Money, DomainError> {
        let resolved = Self::resolve_detailed(pool, &ctx).await?;
        Ok(resolved.unit_price)
    }
}

type CandidateRowTuple = (
    Uuid,
    Uuid,
    String,
    Uuid,
    i64,
    Option<i64>,
    i32,
    i32,
    bool,
    Option<Uuid>,
    Option<Uuid>,
);

const CANDIDATE_QUERY_SQL: &str = r#"
    SELECT
        p.id,
        p.price_list_id,
        pl.code,
        p.variant_id,
        p.amount_minor,
        p.compare_at_amount_minor,
        p.min_quantity,
        pl.priority,
        pl.is_default,
        pl.channel_id,
        pl.customer_group_id
      FROM prices p
      JOIN price_lists pl ON pl.store_id = p.store_id AND pl.id = p.price_list_id
     WHERE p.store_id = $1
       AND p.variant_id = $2
       AND p.currency = $3
       AND p.min_quantity <= $4
       AND pl.active = true
       AND (pl.starts_at IS NULL OR pl.starts_at <= $5)
       AND (pl.ends_at IS NULL OR pl.ends_at > $5)
       AND ($6::uuid IS NULL OR pl.channel_id IS NULL OR pl.channel_id = $6)
       AND (pl.customer_group_id IS NULL OR pl.customer_group_id = $7)
"#;

pub struct PgPricingRepository;

impl PgPricingRepository {
    fn map_candidate_rows(
        rows: Vec<CandidateRowTuple>,
        ctx: &PricingContext,
    ) -> Result<Vec<PriceEntry>, DomainError> {
        let mut out = Vec::with_capacity(rows.len());
        for (
            id,
            list_id,
            list_code,
            var_id,
            amount_m,
            compare_m,
            min_qty,
            priority,
            is_default_list,
            channel_id,
            customer_group_id,
        ) in rows
        {
            let amount = Money::new(amount_m, ctx.currency)?;
            let compare_at = match compare_m {
                Some(cm) => Some(Money::new(cm, ctx.currency)?),
                None => None,
            };
            out.push(PriceEntry {
                id,
                store_id: ctx.store_id,
                price_list_id: list_id,
                price_list_code: list_code,
                variant_id: VariantId::from_uuid(var_id),
                currency: ctx.currency,
                amount,
                compare_at,
                min_quantity: u32::try_from(min_qty).unwrap_or(1),
                priority,
                is_default_list,
                channel_id,
                customer_group_id,
            });
        }
        Ok(out)
    }

    pub async fn find_candidates(
        pool: &PgPool,
        ctx: &PricingContext,
    ) -> Result<Vec<PriceEntry>, DomainError> {
        let rows: Vec<CandidateRowTuple> = sqlx::query_as(CANDIDATE_QUERY_SQL)
            .bind(ctx.store_id)
            .bind(ctx.variant_id.as_uuid())
            .bind(ctx.currency.as_str())
            .bind(i32::try_from(ctx.quantity).unwrap_or(i32::MAX))
            .bind(ctx.at)
            .bind(ctx.sales_channel_id)
            .bind(ctx.customer_group_id)
            .fetch_all(pool)
            .await?;

        Self::map_candidate_rows(rows, ctx)
    }

    pub async fn find_candidates_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        ctx: &PricingContext,
    ) -> Result<Vec<PriceEntry>, DomainError> {
        let rows: Vec<CandidateRowTuple> = sqlx::query_as(CANDIDATE_QUERY_SQL)
            .bind(ctx.store_id)
            .bind(ctx.variant_id.as_uuid())
            .bind(ctx.currency.as_str())
            .bind(i32::try_from(ctx.quantity).unwrap_or(i32::MAX))
            .bind(ctx.at)
            .bind(ctx.sales_channel_id)
            .bind(ctx.customer_group_id)
            .fetch_all(&mut **tx)
            .await?;

        Self::map_candidate_rows(rows, ctx)
    }

    /// Batch storefront display-price resolution (P4-04): loads all eligible candidates for `variant_ids`
    /// in one query (same eligibility filters as `CANDIDATE_QUERY_SQL`, quantity 1, anonymous customer)
    /// and resolves each variant through the pure `PricingEngine::resolve_from_candidates`, so catalog
    /// display prices are identical to the price the cart will charge for a single unit.
    /// Variants without an eligible price in `currency` are absent from the result.
    pub async fn resolve_display_prices(
        pool: &PgPool,
        store_id: Uuid,
        variant_ids: &[VariantId],
        currency: CurrencyCode,
        sales_channel_id: Option<Uuid>,
        at: DateTime<Utc>,
    ) -> Result<std::collections::HashMap<VariantId, ResolvedPrice>, DomainError> {
        let mut out = std::collections::HashMap::with_capacity(variant_ids.len());
        if variant_ids.is_empty() {
            return Ok(out);
        }
        let uuids: Vec<Uuid> = variant_ids.iter().map(|v| v.as_uuid()).collect();
        let rows: Vec<CandidateRowTuple> = sqlx::query_as(
            r#"
            SELECT
                p.id,
                p.price_list_id,
                pl.code,
                p.variant_id,
                p.amount_minor,
                p.compare_at_amount_minor,
                p.min_quantity,
                pl.priority,
                pl.is_default,
                pl.channel_id,
                pl.customer_group_id
              FROM prices p
              JOIN price_lists pl ON pl.store_id = p.store_id AND pl.id = p.price_list_id
             WHERE p.store_id = $1
               AND p.variant_id = ANY($2)
               AND p.currency = $3
               AND p.min_quantity <= 1
               AND pl.active = true
               AND (pl.starts_at IS NULL OR pl.starts_at <= $4)
               AND (pl.ends_at IS NULL OR pl.ends_at > $4)
               AND ($5::uuid IS NULL OR pl.channel_id IS NULL OR pl.channel_id = $5)
               AND pl.customer_group_id IS NULL
            "#,
        )
        .bind(store_id)
        .bind(&uuids)
        .bind(currency.as_str())
        .bind(at)
        .bind(sales_channel_id)
        .fetch_all(pool)
        .await?;

        let mut by_variant: std::collections::HashMap<Uuid, Vec<CandidateRowTuple>> =
            std::collections::HashMap::new();
        for row in rows {
            by_variant.entry(row.3).or_default().push(row);
        }
        for variant_id in variant_ids {
            let Some(rows) = by_variant.remove(&variant_id.as_uuid()) else {
                continue;
            };
            let ctx = PricingContext {
                store_id,
                variant_id: *variant_id,
                currency,
                sales_channel_id,
                customer_group_id: None,
                quantity: 1,
                at,
            };
            let candidates = Self::map_candidate_rows(rows, &ctx)?;
            if let Ok(resolved) = PricingEngine::resolve_from_candidates(candidates, &ctx) {
                out.insert(*variant_id, resolved);
            }
        }
        Ok(out)
    }

    pub async fn create_customer_group_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        code: &str,
        name: &str,
    ) -> Result<CustomerGroup, DomainError> {
        let code_clean = code.trim().to_ascii_lowercase();
        if code_clean.len() < 2 || code_clean.len() > 64 {
            return Err(DomainError::Validation {
                code: "INVALID_CUSTOMER_GROUP_CODE",
                message:
                    "Customer group code must be 2..64 lowercase alphanumeric/dash/underscore chars"
                        .to_string(),
            });
        }
        let name_clean = name.trim();
        if name_clean.is_empty() {
            return Err(DomainError::Validation {
                code: "INVALID_CUSTOMER_GROUP_NAME",
                message: "Customer group name is required".to_string(),
            });
        }

        let id = Uuid::new_v4();
        let created_at = Utc::now();
        sqlx::query(
            r#"
            INSERT INTO customer_groups (id, store_id, code, name, created_at)
            VALUES ($1, $2, $3, $4, $5)
            "#,
        )
        .bind(id)
        .bind(scope.store_id().as_uuid())
        .bind(&code_clean)
        .bind(name_clean)
        .bind(created_at)
        .execute(&mut **tx)
        .await
        .map_err(|e| {
            if e.to_string().contains("customer_groups_store_id_code_key") {
                DomainError::Conflict {
                    code: "DUPLICATE_CUSTOMER_GROUP_CODE",
                    message: format!("Customer group code '{code_clean}' already exists in store"),
                }
            } else {
                DomainError::from(e)
            }
        })?;

        Ok(CustomerGroup {
            id,
            store_id: scope.store_id().as_uuid(),
            code: code_clean,
            name: name_clean.to_string(),
            created_at,
        })
    }

    pub async fn create_price_list_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &CreatePriceListInput,
    ) -> Result<PriceList, DomainError> {
        let code_clean = input.code.trim().to_ascii_lowercase();
        if code_clean.len() < 2 || code_clean.len() > 64 {
            return Err(DomainError::Validation {
                code: "INVALID_PRICE_LIST_CODE",
                message: "Price list code must be between 2 and 64 characters".to_string(),
            });
        }
        let name_clean = input.name.trim();
        if name_clean.is_empty() {
            return Err(DomainError::Validation {
                code: "INVALID_PRICE_LIST_NAME",
                message: "Price list name cannot be empty".to_string(),
            });
        }
        if let (Some(s), Some(e)) = (input.starts_at, input.ends_at) {
            if e <= s {
                return Err(DomainError::Validation {
                    code: "INVALID_PRICE_LIST_SCHEDULE",
                    message: "ends_at must be strictly greater than starts_at".to_string(),
                });
            }
        }

        let store_uuid = scope.store_id().as_uuid();
        if let Some(cg_id) = input.customer_group_id {
            let exists: Option<(Uuid,)> =
                sqlx::query_as("SELECT id FROM customer_groups WHERE store_id = $1 AND id = $2")
                    .bind(store_uuid)
                    .bind(cg_id)
                    .fetch_optional(&mut **tx)
                    .await?;
            if exists.is_none() {
                return Err(DomainError::NotFound {
                    code: "CUSTOMER_GROUP_NOT_FOUND",
                    message: format!("Customer group {cg_id} not found in store scope"),
                });
            }
        }

        let id = Uuid::new_v4();
        let created_at = Utc::now();

        sqlx::query(
            r#"
            INSERT INTO price_lists (
                id, store_id, channel_id, customer_group_id, code, name,
                is_default, priority, starts_at, ends_at, active, created_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            "#,
        )
        .bind(id)
        .bind(store_uuid)
        .bind(input.channel_id)
        .bind(input.customer_group_id)
        .bind(&code_clean)
        .bind(name_clean)
        .bind(input.is_default)
        .bind(input.priority)
        .bind(input.starts_at)
        .bind(input.ends_at)
        .bind(input.active)
        .bind(created_at)
        .execute(&mut **tx)
        .await
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("price_lists_store_id_code_key") {
                DomainError::Conflict {
                    code: "DUPLICATE_PRICE_LIST_CODE",
                    message: format!("Price list code '{code_clean}' already exists in store"),
                }
            } else {
                DomainError::from(e)
            }
        })?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "pricing.price_list_created".to_string(),
                target_type: "price_list".to_string(),
                target_id: id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "code": code_clean,
                    "priority": input.priority,
                    "is_default": input.is_default,
                    "active": input.active
                }),
            },
        )
        .await?;

        Ok(PriceList {
            id,
            store_id: store_uuid,
            channel_id: input.channel_id,
            customer_group_id: input.customer_group_id,
            code: code_clean,
            name: name_clean.to_string(),
            is_default: input.is_default,
            priority: input.priority,
            starts_at: input.starts_at,
            ends_at: input.ends_at,
            active: input.active,
            created_at,
        })
    }

    pub async fn list_price_lists(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: PaginationLimit,
    ) -> Result<Vec<PriceList>, DomainError> {
        type PriceListRowTuple = (
            Uuid,
            Uuid,
            Option<Uuid>,
            Option<Uuid>,
            String,
            String,
            bool,
            i32,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            bool,
            DateTime<Utc>,
        );
        let rows: Vec<PriceListRowTuple> = sqlx::query_as(
            r#"
            SELECT
                id, store_id, channel_id, customer_group_id, code, name,
                is_default, priority, starts_at, ends_at, active, created_at
              FROM price_lists
             WHERE store_id = $1
             ORDER BY priority DESC, is_default ASC, created_at DESC
             LIMIT $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(limit.get())
        .fetch_all(pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(
                |(
                    id,
                    store_id,
                    channel_id,
                    customer_group_id,
                    code,
                    name,
                    is_default,
                    priority,
                    starts_at,
                    ends_at,
                    active,
                    created_at,
                )| PriceList {
                    id,
                    store_id,
                    channel_id,
                    customer_group_id,
                    code,
                    name,
                    is_default,
                    priority,
                    starts_at,
                    ends_at,
                    active,
                    created_at,
                },
            )
            .collect())
    }

    pub async fn upsert_price_entry_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        price_list_id: Uuid,
        input: &UpsertPriceEntryInput,
    ) -> Result<PriceEntry, DomainError> {
        if input.min_quantity == 0 {
            return Err(DomainError::Validation {
                code: "INVALID_MIN_QUANTITY",
                message: "min_quantity must be >= 1".to_string(),
            });
        }
        if input.amount_minor < 0 {
            return Err(DomainError::Validation {
                code: "NEGATIVE_PRICE_FORBIDDEN",
                message: "Price amount_minor cannot be negative".to_string(),
            });
        }
        let currency = CurrencyCode::from_str(&input.currency)?;
        let amount = Money::new(input.amount_minor, currency)?;
        let compare_at = match input.compare_at_amount_minor {
            Some(cm) => {
                if cm < input.amount_minor {
                    return Err(DomainError::Validation {
                        code: "INVALID_COMPARE_AT_PRICE",
                        message: "compare_at_amount_minor must be >= amount_minor".to_string(),
                    });
                }
                Some(Money::new(cm, currency)?)
            }
            None => None,
        };

        let store_uuid = scope.store_id().as_uuid();
        type ListMetaTuple = (String, i32, bool, Option<Uuid>, Option<Uuid>);
        let list_row: Option<ListMetaTuple> = sqlx::query_as(
            r#"
            SELECT code, priority, is_default, channel_id, customer_group_id
              FROM price_lists
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(store_uuid)
        .bind(price_list_id)
        .fetch_optional(&mut **tx)
        .await?;

        let (list_code, priority, is_default_list, channel_id, customer_group_id) = list_row
            .ok_or_else(|| DomainError::NotFound {
                code: "PRICE_LIST_NOT_FOUND",
                message: format!("Price list {price_list_id} not found in store scope"),
            })?;

        // Verify variant belongs to store
        let var_exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM product_variants WHERE store_id = $1 AND id = $2")
                .bind(store_uuid)
                .bind(input.variant_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await?;
        if var_exists.is_none() {
            return Err(DomainError::NotFound {
                code: "VARIANT_NOT_FOUND",
                message: format!("Variant {} not found in store scope", input.variant_id),
            });
        }

        let min_qty_i32 =
            i32::try_from(input.min_quantity).map_err(|_| DomainError::ArithmeticOverflow)?;
        let (entry_id,): (Uuid,) = sqlx::query_as(
            r#"
            INSERT INTO prices (
                store_id, price_list_id, variant_id, currency,
                amount_minor, compare_at_amount_minor, min_quantity
            ) VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (store_id, price_list_id, variant_id, currency, min_quantity)
            DO UPDATE SET
                amount_minor = EXCLUDED.amount_minor,
                compare_at_amount_minor = EXCLUDED.compare_at_amount_minor,
                updated_at = now()
            RETURNING id
            "#,
        )
        .bind(store_uuid)
        .bind(price_list_id)
        .bind(input.variant_id.as_uuid())
        .bind(currency.as_str())
        .bind(input.amount_minor)
        .bind(input.compare_at_amount_minor)
        .bind(min_qty_i32)
        .fetch_one(&mut **tx)
        .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "pricing.price_upserted".to_string(),
                target_type: "price".to_string(),
                target_id: entry_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "price_list_id": price_list_id,
                    "variant_id": input.variant_id,
                    "currency": currency.as_str(),
                    "amount_minor": input.amount_minor,
                    "min_quantity": input.min_quantity
                }),
            },
        )
        .await?;

        Ok(PriceEntry {
            id: entry_id,
            store_id: store_uuid,
            price_list_id,
            price_list_code: list_code,
            variant_id: input.variant_id,
            currency,
            amount,
            compare_at,
            min_quantity: input.min_quantity,
            priority,
            is_default_list,
            channel_id,
            customer_group_id,
        })
    }

    pub async fn list_prices_for_list(
        pool: &PgPool,
        scope: StoreScopeGuard,
        price_list_id: Uuid,
    ) -> Result<Vec<PriceEntry>, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type ListMetaTuple = (String, i32, bool, Option<Uuid>, Option<Uuid>);
        let list_row: Option<ListMetaTuple> = sqlx::query_as(
            r#"
            SELECT code, priority, is_default, channel_id, customer_group_id
              FROM price_lists
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(store_uuid)
        .bind(price_list_id)
        .fetch_optional(pool)
        .await?;

        let (list_code, priority, is_default_list, channel_id, customer_group_id) = list_row
            .ok_or_else(|| DomainError::NotFound {
                code: "PRICE_LIST_NOT_FOUND",
                message: format!("Price list {price_list_id} not found in store scope"),
            })?;

        type PriceRowTuple = (Uuid, Uuid, String, i64, Option<i64>, i32);
        let rows: Vec<PriceRowTuple> = sqlx::query_as(
            r#"
            SELECT id, variant_id, trim(currency), amount_minor, compare_at_amount_minor, min_quantity
              FROM prices
             WHERE store_id = $1 AND price_list_id = $2
             ORDER BY variant_id ASC, currency ASC, min_quantity ASC
            "#,
        )
        .bind(store_uuid)
        .bind(price_list_id)
        .fetch_all(pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for (id, var_id, curr_str, amt_m, cmp_m, min_q) in rows {
            let currency = CurrencyCode::from_str(&curr_str)?;
            let amount = Money::new(amt_m, currency)?;
            let compare_at = match cmp_m {
                Some(c) => Some(Money::new(c, currency)?),
                None => None,
            };
            out.push(PriceEntry {
                id,
                store_id: store_uuid,
                price_list_id,
                price_list_code: list_code.clone(),
                variant_id: VariantId::from_uuid(var_id),
                currency,
                amount,
                compare_at,
                min_quantity: u32::try_from(min_q).unwrap_or(1),
                priority,
                is_default_list,
                channel_id,
                customer_group_id,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pricing_engine_applies_bps_and_fixed_adjustments_safely() {
        let base = Money::new(10_000, CurrencyCode::USD).unwrap();
        let discounted =
            PricingEngine::apply_rule(base, PriceRuleAdjustment::PercentageBps(1500)).unwrap();
        assert_eq!(discounted.amount_minor(), 8_500);

        let floored = PricingEngine::apply_rule(
            base,
            PriceRuleAdjustment::FixedMinor(Money::new(25_000, CurrencyCode::USD).unwrap()),
        )
        .unwrap();
        assert_eq!(floored.amount_minor(), 0);
    }

    #[test]
    fn pricing_engine_resolves_priority_specificity_and_quantity_tiers_deterministically() {
        let store_id = Uuid::new_v4();
        let variant_id = VariantId::new();
        let b2b_group = Uuid::new_v4();
        let now = Utc::now();

        let default_base = PriceEntry {
            id: Uuid::new_v4(),
            store_id,
            price_list_id: Uuid::new_v4(),
            price_list_code: "default".to_string(),
            variant_id,
            currency: CurrencyCode::USD,
            amount: Money::new(10_000, CurrencyCode::USD).unwrap(),
            compare_at: None,
            min_quantity: 1,
            priority: 0,
            is_default_list: true,
            channel_id: None,
            customer_group_id: None,
        };
        let default_tier_10 = PriceEntry {
            id: Uuid::new_v4(),
            min_quantity: 10,
            amount: Money::new(9_000, CurrencyCode::USD).unwrap(),
            ..default_base.clone()
        };
        let vip_override = PriceEntry {
            id: Uuid::new_v4(),
            price_list_id: Uuid::new_v4(),
            price_list_code: "vip-b2b".to_string(),
            amount: Money::new(7_500, CurrencyCode::USD).unwrap(),
            compare_at: Some(Money::new(10_000, CurrencyCode::USD).unwrap()),
            min_quantity: 1,
            priority: 10,
            is_default_list: false,
            customer_group_id: Some(b2b_group),
            ..default_base.clone()
        };

        // 1. Guest qty=1 gets default $100.00
        let ctx_guest_1 = PricingContext {
            store_id,
            variant_id,
            currency: CurrencyCode::USD,
            sales_channel_id: None,
            customer_group_id: None,
            quantity: 1,
            at: now,
        };
        let res1 = PricingEngine::resolve_from_candidates(
            vec![
                default_base.clone(),
                default_tier_10.clone(),
                vip_override.clone(),
            ],
            &ctx_guest_1,
        )
        .unwrap();
        assert_eq!(res1.unit_price.amount_minor(), 10_000);
        assert_eq!(res1.price_list_code, "default");

        // 2. Guest qty=12 gets quantity tier 10 ($90.00, line_subtotal $1,080.00)
        let ctx_guest_12 = PricingContext {
            quantity: 12,
            ..ctx_guest_1.clone()
        };
        let res2 = PricingEngine::resolve_from_candidates(
            vec![
                default_base.clone(),
                default_tier_10.clone(),
                vip_override.clone(),
            ],
            &ctx_guest_12,
        )
        .unwrap();
        assert_eq!(res2.unit_price.amount_minor(), 9_000);
        assert_eq!(res2.min_quantity, 10);
        assert_eq!(res2.line_subtotal.amount_minor(), 108_000);

        // 3. B2B customer gets higher-priority VIP override ($75.00)
        let ctx_vip = PricingContext {
            customer_group_id: Some(b2b_group),
            quantity: 12,
            ..ctx_guest_1
        };
        let res3 = PricingEngine::resolve_from_candidates(
            vec![default_base, default_tier_10, vip_override],
            &ctx_vip,
        )
        .unwrap();
        assert_eq!(res3.unit_price.amount_minor(), 7_500);
        assert_eq!(res3.price_list_code, "vip-b2b");
        assert_eq!(res3.specificity_score, 1);
    }
}
