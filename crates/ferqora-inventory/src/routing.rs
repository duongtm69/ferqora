//! Wave 2 M2.2: Multi-Location Intelligent Inventory Routing & Split Shipments (`routing.rs`).
//!
//! Enforces deterministic canonical `(variant_id, location_id)` `FOR UPDATE` locking across
//! candidate fulfillment warehouses and exact `i128` pro-rata shipping & tax allocation across splits.

use std::{collections::BTreeMap, str::FromStr};

use chrono::{DateTime, Utc};
use ferqora_foundation::{
    CurrencyCode, DomainError, LocationId, Money, RequestId, StoreId, UserId, VariantId,
};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingStrategy {
    FewestSplits,
    NearestRegion,
    PriorityOrder,
}

impl RoutingStrategy {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FewestSplits => "fewest_splits",
            Self::NearestRegion => "nearest_region",
            Self::PriorityOrder => "priority_order",
        }
    }
}

impl FromStr for RoutingStrategy {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "fewest_splits" => Ok(Self::FewestSplits),
            "nearest_region" => Ok(Self::NearestRegion),
            "priority_order" => Ok(Self::PriorityOrder),
            other => Err(DomainError::Validation {
                code: "INVALID_ROUTING_STRATEGY",
                message: format!("Unsupported routing strategy '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InventoryRoutingPolicyView {
    pub store_id: StoreId,
    pub strategy: RoutingStrategy,
    pub allow_split_shipments: bool,
    pub max_splits_per_order: i32,
    pub prefer_single_location_when_possible: bool,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertRoutingPolicyInput {
    pub strategy: RoutingStrategy,
    pub allow_split_shipments: bool,
    pub max_splits_per_order: i32,
    pub prefer_single_location_when_possible: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RoutingDemandItem {
    pub variant_id: VariantId,
    pub quantity: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SimulateRoutingInput {
    pub reference_key: Option<String>,
    pub destination_country: String,
    pub destination_region: Option<String>,
    pub currency: CurrencyCode,
    pub total_shipping_minor: i64,
    pub total_tax_minor: i64,
    pub items: Vec<RoutingDemandItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FulfillmentSplitAllocation {
    pub location_id: LocationId,
    pub location_code: String,
    pub variant_id: VariantId,
    pub quantity: i32,
    pub allocated_shipping_minor: i64,
    pub allocated_tax_minor: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingPlanView {
    pub reference_key: String,
    pub strategy_used: RoutingStrategy,
    pub distinct_locations: usize,
    pub splits: Vec<FulfillmentSplitAllocation>,
}

#[derive(Debug, Clone)]
struct CandidateStockRow {
    location_id: Uuid,
    location_code: String,
    country_code: String,
    region_code: Option<String>,
    priority: i32,
    available: i32,
}

fn score_location_rank(
    loc: &CandidateStockRow,
    strategy: RoutingStrategy,
    dest_country: &str,
    dest_region: Option<&str>,
) -> (i32, i32, Uuid) {
    match strategy {
        RoutingStrategy::NearestRegion => {
            let reg_match = match (dest_region, loc.region_code.as_deref()) {
                (Some(dr), Some(lr)) if dr.eq_ignore_ascii_case(lr) => 0,
                _ => 1,
            };
            let country_match = i32::from(!loc.country_code.eq_ignore_ascii_case(dest_country));
            (
                country_match * 10 + reg_match,
                loc.priority,
                loc.location_id,
            )
        }
        RoutingStrategy::FewestSplits => (-loc.available, loc.priority, loc.location_id),
        RoutingStrategy::PriorityOrder => (loc.priority, -loc.available, loc.location_id),
    }
}

pub struct PgInventoryRoutingRepository;

impl PgInventoryRoutingRepository {
    pub async fn get_policy(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<InventoryRoutingPolicyView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let row: Option<(String, bool, i32, bool, DateTime<Utc>)> = sqlx::query_as(
            r#"
            SELECT strategy, allow_split_shipments, max_splits_per_order,
                   prefer_single_location_when_possible, updated_at
              FROM inventory_routing_policies
             WHERE store_id = $1
            "#,
        )
        .bind(store_uuid)
        .fetch_optional(pool)
        .await?;

        match row {
            Some((strat, allow, max_sp, prefer_single, updated_at)) => {
                Ok(InventoryRoutingPolicyView {
                    store_id: scope.store_id(),
                    strategy: RoutingStrategy::from_str(&strat)?,
                    allow_split_shipments: allow,
                    max_splits_per_order: max_sp,
                    prefer_single_location_when_possible: prefer_single,
                    updated_at,
                })
            }
            None => Ok(InventoryRoutingPolicyView {
                store_id: scope.store_id(),
                strategy: RoutingStrategy::FewestSplits,
                allow_split_shipments: true,
                max_splits_per_order: 5,
                prefer_single_location_when_possible: true,
                updated_at: Utc::now(),
            }),
        }
    }

    pub async fn upsert_policy(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &UpsertRoutingPolicyInput,
    ) -> Result<InventoryRoutingPolicyView, DomainError> {
        if !(1..=20).contains(&input.max_splits_per_order) {
            return Err(DomainError::Validation {
                code: "INVALID_MAX_SPLITS",
                message: "max_splits_per_order must be between 1 and 20".to_string(),
            });
        }
        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;
        let (updated_at,): (DateTime<Utc>,) = sqlx::query_as(
            r#"
            INSERT INTO inventory_routing_policies (
                id, store_id, strategy, allow_split_shipments, max_splits_per_order,
                prefer_single_location_when_possible, updated_by, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, now())
            ON CONFLICT (store_id) DO UPDATE SET
                strategy = EXCLUDED.strategy,
                allow_split_shipments = EXCLUDED.allow_split_shipments,
                max_splits_per_order = EXCLUDED.max_splits_per_order,
                prefer_single_location_when_possible = EXCLUDED.prefer_single_location_when_possible,
                updated_by = EXCLUDED.updated_by,
                updated_at = now()
            RETURNING updated_at
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_uuid)
        .bind(input.strategy.as_str())
        .bind(input.allow_split_shipments)
        .bind(input.max_splits_per_order)
        .bind(input.prefer_single_location_when_possible)
        .bind(actor_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "inventory.routing_policy.updated".to_string(),
                target_type: "inventory_routing_policy".to_string(),
                target_id: store_uuid.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "strategy": input.strategy,
                    "allow_split_shipments": input.allow_split_shipments,
                    "max_splits_per_order": input.max_splits_per_order,
                }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(InventoryRoutingPolicyView {
            store_id: scope.store_id(),
            strategy: input.strategy,
            allow_split_shipments: input.allow_split_shipments,
            max_splits_per_order: input.max_splits_per_order,
            prefer_single_location_when_possible: input.prefer_single_location_when_possible,
            updated_at,
        })
    }

    pub async fn simulate_routing(
        pool: &PgPool,
        scope: StoreScopeGuard,
        input: &SimulateRoutingInput,
    ) -> Result<RoutingPlanView, DomainError> {
        let mut tx = pool.begin().await?;
        let plan = Self::allocate_and_split_in_tx(&mut tx, scope, None, input, false).await?;
        tx.rollback().await?;
        Ok(plan)
    }

    /// Computes a deterministic split-fulfillment plan across active locations and, when `commit_stock`
    /// is true, locks candidate `inventory_balances` rows in canonical `(variant_id, location_id)` order
    /// via `FOR UPDATE`, reserves stock atomically, and persists `order_fulfillment_splits` with
    /// exact `i128` pro-rata shipping & tax allocation.
    pub async fn allocate_and_split_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        order_id: Option<Uuid>,
        input: &SimulateRoutingInput,
        commit_stock: bool,
    ) -> Result<RoutingPlanView, DomainError> {
        if input.items.is_empty() {
            return Err(DomainError::Validation {
                code: "EMPTY_ROUTING_ITEMS",
                message: "At least one variant item is required for routing".to_string(),
            });
        }
        let store_uuid = scope.store_id().as_uuid();
        let ref_key = input
            .reference_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("sim-{}", Uuid::new_v4().simple()));

        let policy_row: Option<(String, bool, i32, bool)> = sqlx::query_as(
            r#"
            SELECT strategy, allow_split_shipments, max_splits_per_order,
                   prefer_single_location_when_possible
              FROM inventory_routing_policies
             WHERE store_id = $1
            "#,
        )
        .bind(store_uuid)
        .fetch_optional(&mut **tx)
        .await?;

        let (strategy, allow_splits, max_splits, prefer_single) = match policy_row {
            Some((s, a, m, p)) => (RoutingStrategy::from_str(&s)?, a, m, p),
            None => (RoutingStrategy::FewestSplits, true, 5, true),
        };

        // Aggregate & sort demands canonically by variant_id (eliminates lock-order inversion)
        let mut demand_by_variant: BTreeMap<Uuid, i32> = BTreeMap::new();
        for item in &input.items {
            if item.quantity == 0 {
                return Err(DomainError::Validation {
                    code: "INVALID_ROUTING_QUANTITY",
                    message: "Quantity must be >= 1".to_string(),
                });
            }
            let q = i32::try_from(item.quantity).map_err(|_| DomainError::ArithmeticOverflow)?;
            let entry = demand_by_variant
                .entry(item.variant_id.as_uuid())
                .or_insert(0);
            *entry = entry
                .checked_add(q)
                .ok_or(DomainError::ArithmeticOverflow)?;
        }

        let variant_ids: Vec<Uuid> = demand_by_variant.keys().copied().collect();
        type BalRow = (Uuid, Uuid, String, String, Option<String>, i32, i64);
        // Lock balances in strict canonical `(variant_id, location_id)` order when mutating!
        let query_sql = if commit_stock {
            r#"
            SELECT ib.variant_id, ib.location_id, loc.code, loc.country_code, loc.region_code,
                   loc.priority, (ib.on_hand - ib.reserved - ib.allocated) AS available
              FROM inventory_balances ib
              JOIN inventory_locations loc ON loc.store_id = ib.store_id AND loc.id = ib.location_id
             WHERE ib.store_id = $1
               AND ib.variant_id = ANY($2)
               AND loc.active = true
             ORDER BY ib.variant_id ASC, ib.location_id ASC
             FOR UPDATE OF ib
            "#
        } else {
            r#"
            SELECT ib.variant_id, ib.location_id, loc.code, loc.country_code, loc.region_code,
                   loc.priority, (ib.on_hand - ib.reserved - ib.allocated) AS available
              FROM inventory_balances ib
              JOIN inventory_locations loc ON loc.store_id = ib.store_id AND loc.id = ib.location_id
             WHERE ib.store_id = $1
               AND ib.variant_id = ANY($2)
               AND loc.active = true
             ORDER BY ib.variant_id ASC, ib.location_id ASC
            "#
        };
        let rows: Vec<BalRow> = sqlx::query_as(query_sql)
            .bind(store_uuid)
            .bind(&variant_ids)
            .fetch_all(&mut **tx)
            .await?;

        let mut stock_by_variant: BTreeMap<Uuid, Vec<CandidateStockRow>> = BTreeMap::new();
        for (vid, lid, code, country, region, prio, avail_raw) in rows {
            let avail = i32::try_from(avail_raw).unwrap_or(i32::MAX);
            if avail > 0 {
                stock_by_variant
                    .entry(vid)
                    .or_default()
                    .push(CandidateStockRow {
                        location_id: lid,
                        location_code: code,
                        country_code: country,
                        region_code: region,
                        priority: prio,
                        available: avail,
                    });
            }
        }

        // Check if a single warehouse can fulfill ALL ordered variants completely
        let single_loc_winner: Option<Uuid> = if prefer_single {
            let mut candidate_locs: BTreeMap<Uuid, (i32, usize)> = BTreeMap::new();
            for (&vid, &needed) in &demand_by_variant {
                if let Some(list) = stock_by_variant.get(&vid) {
                    for c in list {
                        if c.available >= needed {
                            let entry = candidate_locs
                                .entry(c.location_id)
                                .or_insert((c.priority, 0));
                            entry.1 += 1;
                        }
                    }
                }
            }
            candidate_locs
                .into_iter()
                .filter(|(_, (_, count))| *count == demand_by_variant.len())
                .min_by_key(|(lid, (prio, _))| (*prio, *lid))
                .map(|(lid, _)| lid)
        } else {
            None
        };

        let mut raw_allocs: Vec<(Uuid, String, Uuid, i32)> = Vec::new();
        for (&vid, &needed) in &demand_by_variant {
            let mut candidates = stock_by_variant.remove(&vid).unwrap_or_default();
            if let Some(win_loc) = single_loc_winner {
                if let Some(found) = candidates.into_iter().find(|c| c.location_id == win_loc) {
                    raw_allocs.push((found.location_id, found.location_code, vid, needed));
                    continue;
                }
                return Err(DomainError::Conflict {
                    code: "INSUFFICIENT_STOCK",
                    message: format!("Insufficient stock for variant {vid}"),
                });
            }

            candidates.sort_by_key(|c| {
                score_location_rank(
                    c,
                    strategy,
                    &input.destination_country,
                    input.destination_region.as_deref(),
                )
            });

            if !allow_splits {
                let single = candidates.into_iter().find(|c| c.available >= needed);
                match single {
                    Some(c) => raw_allocs.push((c.location_id, c.location_code, vid, needed)),
                    None => {
                        return Err(DomainError::Conflict {
                            code: "SPLIT_SHIPMENT_DISABLED_INSUFFICIENT_STOCK",
                            message: format!(
                                "No single warehouse holds {needed} units of variant {vid}"
                            ),
                        });
                    }
                }
                continue;
            }

            let mut remaining = needed;
            for c in candidates {
                if remaining <= 0 {
                    break;
                }
                let take = c.available.min(remaining);
                if take > 0 {
                    raw_allocs.push((c.location_id, c.location_code, vid, take));
                    remaining -= take;
                }
            }
            if remaining > 0 {
                return Err(DomainError::Conflict {
                    code: "INSUFFICIENT_STOCK",
                    message: format!("Insufficient total stock across locations for variant {vid}"),
                });
            }
        }

        let distinct_locs: std::collections::BTreeSet<Uuid> =
            raw_allocs.iter().map(|a| a.0).collect();
        if distinct_locs.len() > usize::try_from(max_splits).unwrap_or(5) {
            return Err(DomainError::Conflict {
                code: "EXCEEDED_MAX_FULFILLMENT_SPLITS",
                message: format!(
                    "Order requires {} warehouse splits exceeding max {}",
                    distinct_locs.len(),
                    max_splits
                ),
            });
        }

        let weights: Vec<u64> = raw_allocs
            .iter()
            .map(|a| u64::try_from(a.3).unwrap_or(1))
            .collect();
        let shipping_parts =
            Money::new(input.total_shipping_minor, input.currency)?.allocate_pro_rata(&weights)?;
        let tax_parts =
            Money::new(input.total_tax_minor, input.currency)?.allocate_pro_rata(&weights)?;

        let mut splits = Vec::with_capacity(raw_allocs.len());
        for (idx, (loc_id, loc_code, vid, qty)) in raw_allocs.into_iter().enumerate() {
            let alloc_ship = shipping_parts[idx].amount_minor();
            let alloc_tax = tax_parts[idx].amount_minor();

            if commit_stock {
                let res = sqlx::query(
                    r#"
                    UPDATE inventory_balances
                       SET reserved = reserved + $1,
                           updated_at = now()
                     WHERE store_id = $2
                       AND location_id = $3
                       AND variant_id = $4
                       AND (on_hand - reserved - allocated) >= $1
                    "#,
                )
                .bind(qty)
                .bind(store_uuid)
                .bind(loc_id)
                .bind(vid)
                .execute(&mut **tx)
                .await?;
                if res.rows_affected() == 0 {
                    return Err(DomainError::Conflict {
                        code: "INSUFFICIENT_STOCK",
                        message: format!(
                            "Concurrent stock depletion at location {loc_id} for variant {vid}"
                        ),
                    });
                }

                sqlx::query(
                    r#"
                    INSERT INTO order_fulfillment_splits (
                        id, store_id, order_id, reference_key, location_id, variant_id,
                        quantity, allocated_shipping_minor, allocated_tax_minor, strategy_used
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                    "#,
                )
                .bind(Uuid::new_v4())
                .bind(store_uuid)
                .bind(order_id)
                .bind(&ref_key)
                .bind(loc_id)
                .bind(vid)
                .bind(qty)
                .bind(alloc_ship)
                .bind(alloc_tax)
                .bind(strategy.as_str())
                .execute(&mut **tx)
                .await?;
            }

            splits.push(FulfillmentSplitAllocation {
                location_id: LocationId::from_uuid(loc_id),
                location_code: loc_code,
                variant_id: VariantId::from_uuid(vid),
                quantity: qty,
                allocated_shipping_minor: alloc_ship,
                allocated_tax_minor: alloc_tax,
            });
        }

        Ok(RoutingPlanView {
            reference_key: ref_key,
            strategy_used: strategy,
            distinct_locations: distinct_locs.len(),
            splits,
        })
    }
}
