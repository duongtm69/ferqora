//! PostgreSQL persistence for locations, stock levels, adjustments, reservations,
//! deterministic multi-location allocation, expiration sweeping, and cycle counts.

use std::future::Future;
use std::str::FromStr;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ferqora_foundation::{
    CheckoutId, CycleCountId, DomainError, InventoryBalanceId, LocationId, MovementId, OrderId,
    OutboxEventId, PaymentIntentId, RequestId, ReservationId, ReturnId, StoreId, UserId, VariantId,
};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::domain::{
    AdjustInventoryInput, AllocationCandidate, AllocationEngine, AllocationPlan, AllocationPolicy,
    ApproveCycleCountInput, CommitReservationsOutcome, CreateCycleCountInput,
    CreateStockLocationInput, CycleCount, CycleCountLine, CycleCountStatus,
    ExpiredReservationRelease, InventoryBalanceView, InventoryReconciliationException,
    LocationType, MovementType, ReconciliationShortageItem, ReservationStatus, StockLevel,
    StockLocation, StockMovement, StockReservation, SubmitCycleCountInput,
    SyncInventoryBalanceInput, UpdateStockLocationInput,
};

/// Bounded transaction retry wrapper for PostgreSQL serialization failures (`40001`)
/// and deadlock detection (`40P01`).
pub async fn run_with_serialization_retry<F, Fut, T>(
    max_attempts: u32,
    mut op: F,
) -> Result<T, DomainError>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, DomainError>>,
{
    let attempts = max_attempts.clamp(1, 10);
    let mut attempt = 0_u32;
    loop {
        attempt += 1;
        match op().await {
            Ok(val) => return Ok(val),
            Err(err) => {
                let is_retryable = match &err {
                    DomainError::Database(msg) => {
                        msg.contains("40001")
                            || msg.contains("40P01")
                            || msg.contains("deadlock detected")
                            || msg.contains("could not serialize access")
                    }
                    _ => false,
                };
                if !is_retryable || attempt >= attempts {
                    return Err(err);
                }
                let backoff_ms = 10_u64.saturating_mul(1_u64 << attempt.min(5));
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
            }
        }
    }
}

pub struct PgInventoryRepository;

impl PgInventoryRepository {
    // =========================================================================
    // 1. STOCK LOCATIONS CRUD
    // =========================================================================

    pub async fn create_location_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &CreateStockLocationInput,
    ) -> Result<StockLocation, DomainError> {
        let code = input.code.trim().to_ascii_lowercase();
        if code.len() < 2
            || code.len() > 64
            || !code
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            return Err(DomainError::Validation {
                code: "INVALID_LOCATION_CODE",
                message: "Location code must be 2-64 chars matching ^[a-z0-9_-]+$".to_string(),
            });
        }
        let name = input.name.trim();
        if name.is_empty() || name.len() > 160 {
            return Err(DomainError::Validation {
                code: "INVALID_LOCATION_NAME",
                message: "Location name must be between 1 and 160 characters".to_string(),
            });
        }
        let country = input.country_code.trim().to_ascii_uppercase();
        if country.len() != 2 || !country.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(DomainError::Validation {
                code: "INVALID_COUNTRY_CODE",
                message: "country_code must be a 2-letter uppercase ISO code".to_string(),
            });
        }
        let loc_type = LocationType::from_str(input.location_type.trim())?;
        let store_uuid = scope.store_id().as_uuid();
        let loc_id = LocationId::new();
        let now = Utc::now();

        let res = sqlx::query(
            r#"
            INSERT INTO inventory_locations (
                id, store_id, code, name, location_type, country_code, region_code, postal_code,
                priority, active, capabilities, shipping_zone_ids, allow_split_fulfillment,
                version, created_at, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 1, $14, $14)
            "#,
        )
        .bind(loc_id.as_uuid())
        .bind(store_uuid)
        .bind(&code)
        .bind(name)
        .bind(loc_type.as_str())
        .bind(&country)
        .bind(input.region_code.as_deref().map(str::trim))
        .bind(input.postal_code.as_deref().map(str::trim))
        .bind(input.priority)
        .bind(input.active)
        .bind(&input.capabilities)
        .bind(&input.shipping_zone_ids)
        .bind(input.allow_split_fulfillment)
        .bind(now)
        .execute(&mut **tx)
        .await;

        if let Err(e) = res {
            let msg = e.to_string();
            if msg.contains("inventory_locations_store_id_code_key") {
                return Err(DomainError::Conflict {
                    code: "DUPLICATE_LOCATION_CODE",
                    message: format!("Location code '{code}' already exists in store"),
                });
            }
            return Err(DomainError::Database(msg));
        }

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "inventory.location_created".to_string(),
                target_type: "inventory_location".to_string(),
                target_id: loc_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "code": code,
                    "location_type": loc_type.as_str(),
                    "priority": input.priority
                }),
            },
        )
        .await?;

        Ok(StockLocation {
            id: loc_id,
            store_id: scope.store_id(),
            code,
            name: name.to_string(),
            location_type: loc_type,
            country_code: country,
            region_code: input.region_code.as_deref().map(|s| s.trim().to_string()),
            postal_code: input.postal_code.as_deref().map(|s| s.trim().to_string()),
            priority: input.priority,
            active: input.active,
            capabilities: input.capabilities.clone(),
            shipping_zone_ids: input.shipping_zone_ids.clone(),
            allow_split_fulfillment: input.allow_split_fulfillment,
            version: 1,
            created_at: now,
            updated_at: now,
        })
    }

    pub async fn update_location_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        location_id: LocationId,
        input: &UpdateStockLocationInput,
    ) -> Result<StockLocation, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let existing = Self::get_location_for_update_in_tx(tx, scope, location_id).await?;
        if existing.version != input.expected_version {
            return Err(DomainError::Conflict {
                code: "VERSION_CONFLICT",
                message: format!(
                    "Location version mismatch: expected {}, actual {}",
                    input.expected_version, existing.version
                ),
            });
        }

        let name = match &input.name {
            Some(n) => {
                let t = n.trim();
                if t.is_empty() || t.len() > 160 {
                    return Err(DomainError::Validation {
                        code: "INVALID_LOCATION_NAME",
                        message: "Location name must be between 1 and 160 characters".to_string(),
                    });
                }
                t.to_string()
            }
            None => existing.name.clone(),
        };
        let loc_type = match &input.location_type {
            Some(s) => LocationType::from_str(s.trim())?,
            None => existing.location_type,
        };
        let region_code = match &input.region_code {
            Some(v) => v.as_deref().map(|s| s.trim().to_string()),
            None => existing.region_code.clone(),
        };
        let postal_code = match &input.postal_code {
            Some(v) => v.as_deref().map(|s| s.trim().to_string()),
            None => existing.postal_code.clone(),
        };
        let priority = input.priority.unwrap_or(existing.priority);
        let active = input.active.unwrap_or(existing.active);
        let capabilities = input
            .capabilities
            .clone()
            .unwrap_or_else(|| existing.capabilities.clone());
        let shipping_zone_ids = input
            .shipping_zone_ids
            .clone()
            .unwrap_or_else(|| existing.shipping_zone_ids.clone());
        let allow_split = input
            .allow_split_fulfillment
            .unwrap_or(existing.allow_split_fulfillment);
        let new_version = existing.version + 1;
        let now = Utc::now();

        sqlx::query(
            r#"
            UPDATE inventory_locations
               SET name = $1,
                   location_type = $2,
                   region_code = $3,
                   postal_code = $4,
                   priority = $5,
                   active = $6,
                   capabilities = $7,
                   shipping_zone_ids = $8,
                   allow_split_fulfillment = $9,
                   version = $10,
                   updated_at = $11
             WHERE store_id = $12 AND id = $13
            "#,
        )
        .bind(&name)
        .bind(loc_type.as_str())
        .bind(&region_code)
        .bind(&postal_code)
        .bind(priority)
        .bind(active)
        .bind(&capabilities)
        .bind(&shipping_zone_ids)
        .bind(allow_split)
        .bind(new_version)
        .bind(now)
        .bind(store_uuid)
        .bind(location_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "inventory.location_updated".to_string(),
                target_type: "inventory_location".to_string(),
                target_id: location_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "priority": priority,
                    "active": active,
                    "version": new_version
                }),
            },
        )
        .await?;

        Ok(StockLocation {
            id: location_id,
            store_id: scope.store_id(),
            code: existing.code,
            name,
            location_type: loc_type,
            country_code: existing.country_code,
            region_code,
            postal_code,
            priority,
            active,
            capabilities,
            shipping_zone_ids,
            allow_split_fulfillment: allow_split,
            version: new_version,
            created_at: existing.created_at,
            updated_at: now,
        })
    }

    pub async fn get_location(
        pool: &PgPool,
        scope: StoreScopeGuard,
        location_id: LocationId,
    ) -> Result<StockLocation, DomainError> {
        type LocRow = (
            Uuid,
            String,
            String,
            String,
            String,
            Option<String>,
            Option<String>,
            i32,
            bool,
            Vec<String>,
            Vec<Uuid>,
            bool,
            i64,
            DateTime<Utc>,
            DateTime<Utc>,
        );
        let row: Option<LocRow> = sqlx::query_as(
            r#"
            SELECT id, code, name, location_type, trim(country_code), region_code, postal_code,
                   priority, active, capabilities, shipping_zone_ids, allow_split_fulfillment,
                   version, created_at, updated_at
              FROM inventory_locations
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(location_id.as_uuid())
        .fetch_optional(pool)
        .await?;

        let (
            id,
            code,
            name,
            lt,
            cc,
            rc,
            pc,
            prio,
            active,
            caps,
            zones,
            split,
            ver,
            created_at,
            updated_at,
        ) = row.ok_or_else(|| DomainError::NotFound {
            code: "INVENTORY_LOCATION_NOT_FOUND",
            message: format!("Location {location_id} not found in store scope"),
        })?;

        Ok(StockLocation {
            id: LocationId::from_uuid(id),
            store_id: scope.store_id(),
            code,
            name,
            location_type: LocationType::from_str(&lt)?,
            country_code: cc,
            region_code: rc,
            postal_code: pc,
            priority: prio,
            active,
            capabilities: caps,
            shipping_zone_ids: zones,
            allow_split_fulfillment: split,
            version: ver,
            created_at,
            updated_at,
        })
    }

    async fn get_location_for_update_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        location_id: LocationId,
    ) -> Result<StockLocation, DomainError> {
        type LocRow = (
            Uuid,
            String,
            String,
            String,
            String,
            Option<String>,
            Option<String>,
            i32,
            bool,
            Vec<String>,
            Vec<Uuid>,
            bool,
            i64,
            DateTime<Utc>,
            DateTime<Utc>,
        );
        let row: Option<LocRow> = sqlx::query_as(
            r#"
            SELECT id, code, name, location_type, trim(country_code), region_code, postal_code,
                   priority, active, capabilities, shipping_zone_ids, allow_split_fulfillment,
                   version, created_at, updated_at
              FROM inventory_locations
             WHERE store_id = $1 AND id = $2
             FOR UPDATE
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(location_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (
            id,
            code,
            name,
            lt,
            cc,
            rc,
            pc,
            prio,
            active,
            caps,
            zones,
            split,
            ver,
            created_at,
            updated_at,
        ) = row.ok_or_else(|| DomainError::NotFound {
            code: "INVENTORY_LOCATION_NOT_FOUND",
            message: format!("Location {location_id} not found in store scope"),
        })?;

        Ok(StockLocation {
            id: LocationId::from_uuid(id),
            store_id: scope.store_id(),
            code,
            name,
            location_type: LocationType::from_str(&lt)?,
            country_code: cc,
            region_code: rc,
            postal_code: pc,
            priority: prio,
            active,
            capabilities: caps,
            shipping_zone_ids: zones,
            allow_split_fulfillment: split,
            version: ver,
            created_at,
            updated_at,
        })
    }

    pub async fn list_locations(
        pool: &PgPool,
        scope: StoreScopeGuard,
        active_only: Option<bool>,
    ) -> Result<Vec<StockLocation>, DomainError> {
        Self::list_locations_bounded(pool, scope, active_only, 100).await
    }

    pub async fn list_locations_bounded(
        pool: &PgPool,
        scope: StoreScopeGuard,
        active_only: Option<bool>,
        limit: i64,
    ) -> Result<Vec<StockLocation>, DomainError> {
        type LocRow = (
            Uuid,
            String,
            String,
            String,
            String,
            Option<String>,
            Option<String>,
            i32,
            bool,
            Vec<String>,
            Vec<Uuid>,
            bool,
            i64,
            DateTime<Utc>,
            DateTime<Utc>,
        );
        let rows: Vec<LocRow> = sqlx::query_as(
            r#"
            SELECT id, code, name, location_type, trim(country_code), region_code, postal_code,
                   priority, active, capabilities, shipping_zone_ids, allow_split_fulfillment,
                   version, created_at, updated_at
              FROM inventory_locations
             WHERE store_id = $1
               AND ($2::boolean IS NULL OR active = $2)
             ORDER BY priority ASC, id ASC
             LIMIT $3
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(active_only)
        .bind(limit.clamp(1, 100))
        .fetch_all(pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for (
            id,
            code,
            name,
            lt,
            cc,
            rc,
            pc,
            prio,
            active,
            caps,
            zones,
            split,
            ver,
            created_at,
            updated_at,
        ) in rows
        {
            out.push(StockLocation {
                id: LocationId::from_uuid(id),
                store_id: scope.store_id(),
                code,
                name,
                location_type: LocationType::from_str(&lt)?,
                country_code: cc,
                region_code: rc,
                postal_code: pc,
                priority: prio,
                active,
                capabilities: caps,
                shipping_zone_ids: zones,
                allow_split_fulfillment: split,
                version: ver,
                created_at,
                updated_at,
            });
        }
        Ok(out)
    }

    // =========================================================================
    // 2. STOCK LEVELS, ADJUSTMENTS & MOVEMENTS
    // =========================================================================

    /// Ensures an `inventory_balances` row exists for `(store, variant, location)` (e.g., when
    /// stocking an additional warehouse for an existing catalog variant).
    pub async fn ensure_stock_level_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        variant_id: VariantId,
        location_id: LocationId,
        initial_on_hand: i64,
        allow_backorder: bool,
    ) -> Result<StockLevel, DomainError> {
        if initial_on_hand < 0 {
            return Err(DomainError::Validation {
                code: "NEGATIVE_INVENTORY_FORBIDDEN",
                message: "initial_on_hand must be >= 0".to_string(),
            });
        }
        let store_uuid = scope.store_id().as_uuid();
        let existing: Option<(Uuid, i64, i64, i64, bool, i64)> = sqlx::query_as(
            r#"
            SELECT id, on_hand, reserved, allocated, allow_backorder, version
              FROM inventory_balances
             WHERE store_id = $1 AND variant_id = $2 AND location_id = $3
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(variant_id.as_uuid())
        .bind(location_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        if let Some((id, oh, res, alloc, bo, ver)) = existing {
            return Ok(InventoryBalanceView {
                id: InventoryBalanceId::from_uuid(id),
                variant_id,
                location_id,
                on_hand: oh,
                reserved: res,
                allocated: alloc,
                available_to_sell: oh - res - alloc,
                allow_backorder: bo,
                version: ver,
            });
        }

        let item_row: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM inventory_items WHERE store_id = $1 AND variant_id = $2",
        )
        .bind(store_uuid)
        .bind(variant_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let item_uuid = match item_row {
            Some((id,)) => id,
            None => {
                let sku_row: Option<(String,)> = sqlx::query_as(
                    "SELECT sku FROM product_variants WHERE store_id = $1 AND id = $2",
                )
                .bind(store_uuid)
                .bind(variant_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await?;
                let (sku,) = sku_row.ok_or_else(|| DomainError::NotFound {
                    code: "VARIANT_NOT_FOUND",
                    message: format!("Variant {variant_id} not found in store scope"),
                })?;
                let new_item_id = Uuid::new_v4();
                sqlx::query(
                    "INSERT INTO inventory_items (id, store_id, variant_id, sku_snapshot, tracked) VALUES ($1, $2, $3, $4, true)",
                )
                .bind(new_item_id)
                .bind(store_uuid)
                .bind(variant_id.as_uuid())
                .bind(&sku)
                .execute(&mut **tx)
                .await?;
                new_item_id
            }
        };

        let bal_uuid = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO inventory_balances (
                id, store_id, item_id, variant_id, location_id,
                on_hand, reserved, allocated, allow_backorder, version
            ) VALUES ($1, $2, $3, $4, $5, $6, 0, 0, $7, 1)
            "#,
        )
        .bind(bal_uuid)
        .bind(store_uuid)
        .bind(item_uuid)
        .bind(variant_id.as_uuid())
        .bind(location_id.as_uuid())
        .bind(initial_on_hand)
        .bind(allow_backorder)
        .execute(&mut **tx)
        .await?;

        if initial_on_hand > 0 {
            sqlx::query(
                r#"
                INSERT INTO inventory_movements (
                    store_id, balance_id, variant_id, location_id,
                    movement_type, quantity_delta, reference_type, reference_id, reason_code, reason
                ) VALUES ($1, $2, $3, $4, 'initial_seed', $5, 'location_stock_seed', $2, 'initial_seed', 'Initial warehouse stock seed')
                "#,
            )
            .bind(store_uuid)
            .bind(bal_uuid)
            .bind(variant_id.as_uuid())
            .bind(location_id.as_uuid())
            .bind(initial_on_hand)
            .execute(&mut **tx)
            .await?;
        }

        Ok(InventoryBalanceView {
            id: InventoryBalanceId::from_uuid(bal_uuid),
            variant_id,
            location_id,
            on_hand: initial_on_hand,
            reserved: 0,
            allocated: 0,
            available_to_sell: initial_on_hand,
            allow_backorder,
            version: 1,
        })
    }

    /// Atomically adjusts `on_hand` inventory inside `tx`, enforcing non-negative stock and ATS invariants,
    /// recording an immutable `inventory_movements` row and `audit_events` entry.
    pub async fn adjust_inventory_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &AdjustInventoryInput,
    ) -> Result<InventoryBalanceView, DomainError> {
        Self::adjust_stock_in_tx(tx, scope, actor_id, request_id, input).await
    }

    pub async fn adjust_stock_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &AdjustInventoryInput,
    ) -> Result<StockLevel, DomainError> {
        if input.quantity_delta == 0 {
            return Err(DomainError::Validation {
                code: "ZERO_INVENTORY_DELTA",
                message: "quantity_delta must be non-zero".to_string(),
            });
        }
        let reason = input.reason.trim();
        if reason.len() < 3 || reason.len() > 255 {
            return Err(DomainError::Validation {
                code: "INVALID_ADJUSTMENT_REASON",
                message: "reason must be between 3 and 255 characters".to_string(),
            });
        }

        let store_uuid = scope.store_id().as_uuid();
        let resolved_loc_uuid = if let Some(loc_id) = input.location_id {
            let exists: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM inventory_locations WHERE store_id = $1 AND id = $2",
            )
            .bind(store_uuid)
            .bind(loc_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;
            exists
                .ok_or_else(|| DomainError::NotFound {
                    code: "INVENTORY_LOCATION_NOT_FOUND",
                    message: format!("Location {loc_id} not found in store scope"),
                })?
                .0
        } else {
            let row: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM inventory_locations WHERE store_id = $1 AND active = true ORDER BY priority ASC, created_at ASC LIMIT 1",
            )
            .bind(store_uuid)
            .fetch_optional(&mut **tx)
            .await?;
            row.ok_or_else(|| DomainError::NotFound {
                code: "INVENTORY_LOCATION_NOT_FOUND",
                message: "No active inventory location configured for store".to_string(),
            })?
            .0
        };

        // Check movement-level idempotency if caller supplied an idempotency_key
        if let Some(ref idem_key) = input.idempotency_key {
            let dup: Option<(Uuid,)> = sqlx::query_as(
                "SELECT balance_id FROM inventory_movements WHERE store_id = $1 AND idempotency_key = $2",
            )
            .bind(store_uuid)
            .bind(idem_key)
            .fetch_optional(&mut **tx)
            .await?;
            if let Some((bal_uuid,)) = dup {
                let (id, var_id, loc_id, on_hand, reserved, allocated, allow_backorder, version): (
                    Uuid,
                    Uuid,
                    Uuid,
                    i64,
                    i64,
                    i64,
                    bool,
                    i64,
                ) = sqlx::query_as(
                    "SELECT id, variant_id, location_id, on_hand, reserved, allocated, allow_backorder, version FROM inventory_balances WHERE id = $1 AND store_id = $2",
                )
                .bind(bal_uuid)
                .bind(store_uuid)
                .fetch_one(&mut **tx)
                .await?;
                return Ok(InventoryBalanceView {
                    id: InventoryBalanceId::from_uuid(id),
                    variant_id: VariantId::from_uuid(var_id),
                    location_id: LocationId::from_uuid(loc_id),
                    on_hand,
                    reserved,
                    allocated,
                    available_to_sell: on_hand - reserved - allocated,
                    allow_backorder,
                    version,
                });
            }
        }

        type BalanceLockTuple = (Uuid, i64, i64, i64, bool, i64);
        let row: Option<BalanceLockTuple> = sqlx::query_as(
            r#"
            SELECT id, on_hand, reserved, allocated, allow_backorder, version
              FROM inventory_balances
             WHERE store_id = $1 AND variant_id = $2 AND location_id = $3
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(input.variant_id.as_uuid())
        .bind(resolved_loc_uuid)
        .fetch_optional(&mut **tx)
        .await?;

        let (balance_uuid, on_hand, reserved, allocated, allow_backorder, version) = match row {
            Some(r) => r,
            None if input.quantity_delta > 0 => {
                // Auto-create balance row when seeding positive stock at a new warehouse
                let created = Self::ensure_stock_level_in_tx(
                    tx,
                    scope,
                    input.variant_id,
                    LocationId::from_uuid(resolved_loc_uuid),
                    0,
                    false,
                )
                .await?;
                (
                    created.id.as_uuid(),
                    created.on_hand,
                    created.reserved,
                    created.allocated,
                    created.allow_backorder,
                    created.version,
                )
            }
            None => {
                return Err(DomainError::NotFound {
                    code: "INVENTORY_BALANCE_NOT_FOUND",
                    message: format!(
                        "Inventory balance for variant {} not found in store scope",
                        input.variant_id
                    ),
                });
            }
        };

        let new_on_hand = on_hand
            .checked_add(input.quantity_delta)
            .ok_or(DomainError::ArithmeticOverflow)?;
        let new_ats = new_on_hand - reserved - allocated;
        if new_on_hand < 0 || (!allow_backorder && new_ats < 0) {
            return Err(DomainError::Validation {
                code: "NEGATIVE_INVENTORY_FORBIDDEN",
                message: format!(
                    "Adjustment ({}) would result in invalid on_hand ({new_on_hand}) or available_to_sell ({new_ats})",
                    input.quantity_delta
                ),
            });
        }

        let new_version = version + 1;
        sqlx::query(
            r#"
            UPDATE inventory_balances
               SET on_hand = $1,
                   version = $2,
                   updated_at = now()
             WHERE id = $3 AND store_id = $4
            "#,
        )
        .bind(new_on_hand)
        .bind(new_version)
        .bind(balance_uuid)
        .bind(store_uuid)
        .execute(&mut **tx)
        .await?;

        let movement_id = Uuid::new_v4();
        let reason_code = input
            .reason_code
            .as_deref()
            .unwrap_or("manual_adjustment")
            .trim();
        sqlx::query(
            r#"
            INSERT INTO inventory_movements (
                id, store_id, balance_id, variant_id, location_id,
                movement_type, quantity_delta, reference_type, reference_id,
                actor_id, reason_code, idempotency_key, reason
            ) VALUES ($1, $2, $3, $4, $5, 'manual_adjustment', $6, 'staff_adjustment', $7, $8, $9, $10, $11)
            "#,
        )
        .bind(movement_id)
        .bind(store_uuid)
        .bind(balance_uuid)
        .bind(input.variant_id.as_uuid())
        .bind(resolved_loc_uuid)
        .bind(input.quantity_delta)
        .bind(movement_id)
        .bind(actor_id.as_uuid())
        .bind(reason_code)
        .bind(&input.idempotency_key)
        .bind(reason)
        .execute(&mut **tx)
        .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "inventory.adjusted".to_string(),
                target_type: "inventory_balance".to_string(),
                target_id: balance_uuid.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "variant_id": input.variant_id,
                    "location_id": resolved_loc_uuid,
                    "quantity_delta": input.quantity_delta,
                    "new_on_hand": new_on_hand,
                    "reason_code": reason_code,
                    "reason": reason
                }),
            },
        )
        .await?;

        Ok(InventoryBalanceView {
            id: InventoryBalanceId::from_uuid(balance_uuid),
            variant_id: input.variant_id,
            location_id: LocationId::from_uuid(resolved_loc_uuid),
            on_hand: new_on_hand,
            reserved,
            allocated,
            available_to_sell: new_ats,
            allow_backorder,
            version: new_version,
        })
    }

    /// Synchronizes an absolute `on_hand` stock level for `(sku, location_code)` from an
    /// authorized ERP/WMS integration inside `tx`, recording a delta `manual_adjustment` movement
    /// and `AuditActorType::App` audit event while preserving `reserved` and `allocated` invariants.
    pub async fn sync_stock_level_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        integration_actor_id: &str,
        request_id: RequestId,
        idempotency_key: Option<&str>,
        input: &SyncInventoryBalanceInput,
    ) -> Result<StockLevel, DomainError> {
        if input.on_hand < 0 {
            return Err(DomainError::Validation {
                code: "NEGATIVE_INVENTORY_FORBIDDEN",
                message: "on_hand must be >= 0".to_string(),
            });
        }
        let sku = input.sku.trim();
        let loc_code = input.location_code.trim().to_ascii_lowercase();
        let reason = input.reason.trim();
        if sku.is_empty() {
            return Err(DomainError::Validation {
                code: "INVALID_SKU",
                message: "sku must not be empty".to_string(),
            });
        }
        if loc_code.is_empty() {
            return Err(DomainError::Validation {
                code: "INVALID_LOCATION_CODE",
                message: "location_code must not be empty".to_string(),
            });
        }
        if reason.len() < 3 || reason.len() > 255 {
            return Err(DomainError::Validation {
                code: "INVALID_ADJUSTMENT_REASON",
                message: "reason must be between 3 and 255 characters".to_string(),
            });
        }

        let store_uuid = scope.store_id().as_uuid();
        let var_row: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM product_variants WHERE store_id = $1 AND sku = $2")
                .bind(store_uuid)
                .bind(sku)
                .fetch_optional(&mut **tx)
                .await?;
        let (variant_uuid,) = var_row.ok_or_else(|| DomainError::NotFound {
            code: "VARIANT_NOT_FOUND",
            message: format!("Variant with SKU '{sku}' not found in store scope"),
        })?;
        let variant_id = VariantId::from_uuid(variant_uuid);

        let loc_row: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM inventory_locations WHERE store_id = $1 AND code = $2")
                .bind(store_uuid)
                .bind(&loc_code)
                .fetch_optional(&mut **tx)
                .await?;
        let (location_uuid,) = loc_row.ok_or_else(|| DomainError::NotFound {
            code: "INVENTORY_LOCATION_NOT_FOUND",
            message: format!("Location '{loc_code}' not found in store scope"),
        })?;
        let location_id = LocationId::from_uuid(location_uuid);

        type BalanceLockTuple = (Uuid, i64, i64, i64, bool, i64);
        let row: Option<BalanceLockTuple> = sqlx::query_as(
            r#"
            SELECT id, on_hand, reserved, allocated, allow_backorder, version
              FROM inventory_balances
             WHERE store_id = $1 AND variant_id = $2 AND location_id = $3
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(variant_uuid)
        .bind(location_uuid)
        .fetch_optional(&mut **tx)
        .await?;

        let (balance_uuid, cur_on_hand, reserved, allocated, allow_backorder, version) = match row {
            Some(r) => r,
            None => {
                let created =
                    Self::ensure_stock_level_in_tx(tx, scope, variant_id, location_id, 0, false)
                        .await?;
                (
                    created.id.as_uuid(),
                    created.on_hand,
                    created.reserved,
                    created.allocated,
                    created.allow_backorder,
                    created.version,
                )
            }
        };

        let new_ats = input.on_hand - reserved - allocated;
        if !allow_backorder && new_ats < 0 {
            return Err(DomainError::Validation {
                code: "NEGATIVE_INVENTORY_FORBIDDEN",
                message: format!(
                    "Target on_hand ({}) would result in negative available_to_sell ({new_ats}) with reserved={reserved} and allocated={allocated}",
                    input.on_hand
                ),
            });
        }

        let delta = input
            .on_hand
            .checked_sub(cur_on_hand)
            .ok_or(DomainError::ArithmeticOverflow)?;
        let new_version = if delta != 0 {
            let nv = version + 1;
            sqlx::query(
                r#"
                UPDATE inventory_balances
                   SET on_hand = $1,
                       version = $2,
                       updated_at = now()
                 WHERE id = $3 AND store_id = $4
                "#,
            )
            .bind(input.on_hand)
            .bind(nv)
            .bind(balance_uuid)
            .bind(store_uuid)
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                r#"
                INSERT INTO inventory_movements (
                    store_id, balance_id, variant_id, location_id,
                    movement_type, quantity_delta, reference_type, reference_id,
                    actor_id, reason_code, idempotency_key, reason
                ) VALUES ($1, $2, $3, $4, 'manual_adjustment', $5, 'integration_sync', $2, NULL, 'integration_sync', $6, $7)
                "#,
            )
            .bind(store_uuid)
            .bind(balance_uuid)
            .bind(variant_uuid)
            .bind(location_uuid)
            .bind(delta)
            .bind(idempotency_key)
            .bind(reason)
            .execute(&mut **tx)
            .await?;

            nv
        } else {
            version
        };

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::App,
                actor_id: integration_actor_id.to_string(),
                action: "inventory.synced".to_string(),
                target_type: "inventory_balance".to_string(),
                target_id: balance_uuid.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "sku": sku,
                    "location_code": loc_code,
                    "previous_on_hand": cur_on_hand,
                    "on_hand": input.on_hand,
                    "delta": delta,
                    "reason": reason
                }),
            },
        )
        .await?;

        Ok(InventoryBalanceView {
            id: InventoryBalanceId::from_uuid(balance_uuid),
            variant_id,
            location_id,
            on_hand: input.on_hand,
            reserved,
            allocated,
            available_to_sell: new_ats,
            allow_backorder,
            version: new_version,
        })
    }

    pub async fn list_balances(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<Vec<InventoryBalanceView>, DomainError> {
        Self::list_stock_levels_bounded(pool, scope, None, None, 100).await
    }

    pub async fn list_stock_levels(
        pool: &PgPool,
        scope: StoreScopeGuard,
        variant_id: Option<VariantId>,
        location_id: Option<LocationId>,
    ) -> Result<Vec<StockLevel>, DomainError> {
        Self::list_stock_levels_bounded(pool, scope, variant_id, location_id, 100).await
    }

    pub async fn list_stock_levels_bounded(
        pool: &PgPool,
        scope: StoreScopeGuard,
        variant_id: Option<VariantId>,
        location_id: Option<LocationId>,
        limit: i64,
    ) -> Result<Vec<StockLevel>, DomainError> {
        type BalTuple = (Uuid, Uuid, Uuid, i64, i64, i64, bool, i64);
        let rows: Vec<BalTuple> = sqlx::query_as(
            r#"
            SELECT id, variant_id, location_id, on_hand, reserved, allocated, allow_backorder, version
              FROM inventory_balances
             WHERE store_id = $1
               AND ($2::uuid IS NULL OR variant_id = $2)
               AND ($3::uuid IS NULL OR location_id = $3)
             ORDER BY updated_at DESC, id ASC
             LIMIT $4
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(variant_id.map(VariantId::as_uuid))
        .bind(location_id.map(LocationId::as_uuid))
        .bind(limit.clamp(1, 100))
        .fetch_all(pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(
                |(id, var_id, loc_id, on_hand, reserved, allocated, allow_backorder, version)| {
                    InventoryBalanceView {
                        id: InventoryBalanceId::from_uuid(id),
                        variant_id: VariantId::from_uuid(var_id),
                        location_id: LocationId::from_uuid(loc_id),
                        on_hand,
                        reserved,
                        allocated,
                        available_to_sell: on_hand - reserved - allocated,
                        allow_backorder,
                        version,
                    }
                },
            )
            .collect())
    }

    pub async fn get_stock_level(
        pool: &PgPool,
        scope: StoreScopeGuard,
        variant_id: VariantId,
        location_id: LocationId,
    ) -> Result<StockLevel, DomainError> {
        type BalTuple = (Uuid, i64, i64, i64, bool, i64);
        let row: Option<BalTuple> = sqlx::query_as(
            r#"
            SELECT id, on_hand, reserved, allocated, allow_backorder, version
              FROM inventory_balances
             WHERE store_id = $1 AND variant_id = $2 AND location_id = $3
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(variant_id.as_uuid())
        .bind(location_id.as_uuid())
        .fetch_optional(pool)
        .await?;

        let (id, on_hand, reserved, allocated, allow_backorder, version) =
            row.ok_or_else(|| DomainError::NotFound {
                code: "INVENTORY_BALANCE_NOT_FOUND",
                message: format!(
                    "No inventory balance for variant {variant_id} at location {location_id}"
                ),
            })?;

        Ok(InventoryBalanceView {
            id: InventoryBalanceId::from_uuid(id),
            variant_id,
            location_id,
            on_hand,
            reserved,
            allocated,
            available_to_sell: on_hand - reserved - allocated,
            allow_backorder,
            version,
        })
    }

    pub async fn list_stock_movements(
        pool: &PgPool,
        scope: StoreScopeGuard,
        variant_id: Option<VariantId>,
        location_id: Option<LocationId>,
        movement_type: Option<MovementType>,
        limit: i64,
    ) -> Result<Vec<StockMovement>, DomainError> {
        type MovTuple = (
            Uuid,
            Uuid,
            Uuid,
            Uuid,
            String,
            i64,
            String,
            Uuid,
            Option<String>,
            Option<Uuid>,
            Option<Uuid>,
            Option<Uuid>,
            Option<Uuid>,
            Option<String>,
            Option<String>,
            DateTime<Utc>,
        );
        let rows: Vec<MovTuple> = sqlx::query_as(
            r#"
            SELECT id, balance_id, variant_id, location_id, movement_type, quantity_delta,
                   reference_type, reference_id, reason_code, actor_id, order_id,
                   reservation_id, return_id, idempotency_key, reason, occurred_at
              FROM inventory_movements
             WHERE store_id = $1
               AND ($2::uuid IS NULL OR variant_id = $2)
               AND ($3::uuid IS NULL OR location_id = $3)
               AND ($4::text IS NULL OR movement_type = $4)
             ORDER BY occurred_at DESC, id DESC
             LIMIT $5
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(variant_id.map(VariantId::as_uuid))
        .bind(location_id.map(LocationId::as_uuid))
        .bind(movement_type.map(MovementType::as_str))
        .bind(limit.clamp(1, 200))
        .fetch_all(pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for (
            id,
            bal_id,
            var_id,
            loc_id,
            mt,
            delta,
            ref_type,
            ref_id,
            reason_code,
            actor_id,
            order_id,
            res_id,
            ret_id,
            idem_key,
            reason,
            occurred_at,
        ) in rows
        {
            out.push(StockMovement {
                id: MovementId::from_uuid(id),
                store_id: scope.store_id(),
                balance_id: InventoryBalanceId::from_uuid(bal_id),
                variant_id: VariantId::from_uuid(var_id),
                location_id: LocationId::from_uuid(loc_id),
                movement_type: MovementType::from_str(&mt)?,
                quantity_delta: delta,
                reference_type: ref_type,
                reference_id: ref_id,
                reason_code,
                actor_id: actor_id.map(UserId::from_uuid),
                order_id: order_id.map(OrderId::from_uuid),
                reservation_id: res_id.map(ReservationId::from_uuid),
                return_id: ret_id.map(ReturnId::from_uuid),
                idempotency_key: idem_key,
                reason,
                occurred_at,
            });
        }
        Ok(out)
    }

    pub async fn list_adjustments(
        pool: &PgPool,
        scope: StoreScopeGuard,
        variant_id: Option<VariantId>,
        location_id: Option<LocationId>,
        limit: i64,
    ) -> Result<Vec<StockMovement>, DomainError> {
        Self::list_stock_movements(
            pool,
            scope,
            variant_id,
            location_id,
            Some(MovementType::ManualAdjustment),
            limit,
        )
        .await
    }

    // =========================================================================
    // 3. MULTI-LOCATION ALLOCATION & CONCURRENCY-SAFE RESERVATIONS (P3-06-02/03)
    // =========================================================================

    /// Deterministically allocates & reserves stock across one or more physical locations
    /// inside `tx` using canonical row-level `FOR UPDATE` locks (NEVER `SKIP LOCKED`!),
    /// enforcing idempotency via `idempotency_key` and publishing `inventory.reserved.v1`.
    #[allow(clippy::too_many_arguments)]
    pub async fn allocate_and_reserve_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        checkout_id: CheckoutId,
        order_id: Option<OrderId>,
        requests: &[(VariantId, u32)],
        policy: &AllocationPolicy,
        ttl_minutes: i64,
        idempotency_key: Option<&str>,
    ) -> Result<(Vec<StockReservation>, Vec<AllocationPlan>), DomainError> {
        let store_uuid = scope.store_id().as_uuid();

        // Idempotency replay guard: if the exact idempotency_key already reserved rows, return them
        if let Some(idem) = idempotency_key {
            let existing =
                Self::load_reservations_by_idempotency_key_in_tx(tx, scope, idem).await?;
            if !existing.is_empty() {
                return Ok((existing, Vec::new()));
            }
        }

        // Canonical deterministic ordering by variant_id ASC to prevent deadlocks
        let mut sorted_reqs = requests.to_vec();
        sorted_reqs.sort_by_key(|(v, _)| *v);
        let variant_uuids: Vec<Uuid> = sorted_reqs.iter().map(|(v, _)| v.as_uuid()).collect();

        // Lock ALL candidate inventory_balances for the requested variants in canonical
        // `(variant_id ASC, location_id ASC)` order using `FOR UPDATE` (NOT SKIP LOCKED!).
        type CandRow = (
            Uuid,
            Uuid,
            Uuid,
            bool,
            i32,
            bool,
            bool,
            Vec<String>,
            Vec<Uuid>,
            i64,
            i64,
            i64,
        );
        let locked_rows: Vec<CandRow> = sqlx::query_as(
            r#"
            SELECT ib.id, ib.variant_id, ib.location_id,
                   il.active, il.priority, il.allow_split_fulfillment, ib.allow_backorder,
                   il.capabilities, il.shipping_zone_ids,
                   ib.on_hand, ib.reserved, ib.allocated
              FROM inventory_balances ib
              JOIN inventory_locations il ON il.store_id = ib.store_id AND il.id = ib.location_id
             WHERE ib.store_id = $1
               AND ib.variant_id = ANY($2)
             ORDER BY ib.variant_id ASC, ib.location_id ASC
             FOR UPDATE OF ib
            "#,
        )
        .bind(store_uuid)
        .bind(&variant_uuids)
        .fetch_all(&mut **tx)
        .await?;

        let candidates: Vec<AllocationCandidate> = locked_rows
            .into_iter()
            .map(
                |(
                    bal_id,
                    var_id,
                    loc_id,
                    active,
                    priority,
                    allow_split,
                    allow_bo,
                    caps,
                    zones,
                    on_hand,
                    reserved,
                    allocated,
                )| AllocationCandidate {
                    store_id: scope.store_id(),
                    location_id: LocationId::from_uuid(loc_id),
                    balance_id: InventoryBalanceId::from_uuid(bal_id),
                    variant_id: VariantId::from_uuid(var_id),
                    active,
                    priority,
                    allow_split_fulfillment: allow_split,
                    allow_backorder: allow_bo,
                    capabilities: caps,
                    shipping_zone_ids: zones,
                    on_hand,
                    reserved,
                    allocated,
                },
            )
            .collect();

        let mut plans = Vec::with_capacity(sorted_reqs.len());
        let mut slices_to_reserve = Vec::new();
        for (variant_id, qty) in &sorted_reqs {
            let plan = AllocationEngine::allocate(
                scope.store_id(),
                *variant_id,
                *qty,
                &candidates,
                policy,
            )?;
            slices_to_reserve.extend(plan.slices.clone());
            plans.push(plan);
        }

        // Apply reservations atomically in canonical `(variant_id, location_id)` order
        slices_to_reserve.sort_by(|a, b| {
            a.variant_id
                .cmp(&b.variant_id)
                .then_with(|| a.location_id.cmp(&b.location_id))
        });

        let mut created_reservations = Vec::with_capacity(slices_to_reserve.len());
        for slice in slices_to_reserve {
            let res = Self::reserve_stock_in_tx(
                tx,
                scope,
                checkout_id,
                order_id,
                slice.variant_id,
                slice.location_id,
                slice.quantity,
                ttl_minutes,
                idempotency_key,
            )
            .await?;
            created_reservations.push(res);
        }

        if !created_reservations.is_empty() {
            sqlx::query(
                r#"
                INSERT INTO outbox_events (
                    id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
                ) VALUES ($1, $2, 'inventory.reserved.v1', 'checkout_session', $3, $4, 10)
                "#,
            )
            .bind(OutboxEventId::new().as_uuid())
            .bind(store_uuid)
            .bind(checkout_id.as_uuid())
            .bind(serde_json::json!({
                "checkout_session_id": checkout_id,
                "order_id": order_id,
                "reservation_count": created_reservations.len(),
                "reservation_ids": created_reservations.iter().map(|r| r.id).collect::<Vec<_>>()
            }))
            .execute(&mut **tx)
            .await?;
        }

        Ok((created_reservations, plans))
    }

    /// Reserves a single `(variant_id, location_id, quantity)` atomically under `FOR UPDATE`
    /// with optional `idempotency_key` deduplication.
    #[allow(clippy::too_many_arguments)]
    pub async fn reserve_stock_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        checkout_id: CheckoutId,
        order_id: Option<OrderId>,
        variant_id: VariantId,
        location_id: LocationId,
        qty_u32: u32,
        ttl_minutes: i64,
        idempotency_key: Option<&str>,
    ) -> Result<StockReservation, DomainError> {
        let qty = i32::try_from(qty_u32).map_err(|_| DomainError::ArithmeticOverflow)?;
        if qty <= 0 {
            return Err(DomainError::Validation {
                code: "INVALID_RESERVATION_QUANTITY",
                message: "Reservation quantity must be > 0".to_string(),
            });
        }
        let store_uuid = scope.store_id().as_uuid();

        // Idempotency check for `(store_id, idempotency_key, variant_id, location_id)`
        if let Some(idem) = idempotency_key {
            if let Some(existing) =
                Self::find_reservation_by_idem_in_tx(tx, scope, idem, variant_id, location_id)
                    .await?
            {
                return Ok(existing);
            }
        }

        let row: Option<(Uuid, i64, i64, i64, bool)> = sqlx::query_as(
            r#"
            SELECT id, on_hand, reserved, allocated, allow_backorder
              FROM inventory_balances
             WHERE store_id = $1 AND variant_id = $2 AND location_id = $3
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(variant_id.as_uuid())
        .bind(location_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (balance_uuid, on_hand, reserved, allocated, allow_backorder) =
            row.ok_or_else(|| DomainError::NotFound {
                code: "INVENTORY_BALANCE_NOT_FOUND",
                message: format!("No inventory balance for variant {variant_id} at {location_id}"),
            })?;

        let ats = on_hand - reserved - allocated;
        if !allow_backorder && ats < i64::from(qty) {
            return Err(DomainError::Conflict {
                code: "INSUFFICIENT_STOCK",
                message: format!(
                    "Insufficient stock for variant {variant_id}: requested {qty}, available {ats}"
                ),
            });
        }

        sqlx::query(
            r#"
            UPDATE inventory_balances
               SET reserved = reserved + $1,
                   version = version + 1,
                   updated_at = now()
             WHERE id = $2 AND store_id = $3
            "#,
        )
        .bind(i64::from(qty))
        .bind(balance_uuid)
        .bind(store_uuid)
        .execute(&mut **tx)
        .await?;

        let res_id = ReservationId::new();
        let now = Utc::now();
        let expires_at = now + chrono::Duration::minutes(ttl_minutes.max(1));

        sqlx::query(
            r#"
            INSERT INTO inventory_reservations (
                id, store_id, balance_id, variant_id, location_id,
                checkout_session_id, order_id, quantity, fulfilled_quantity, status,
                expires_at, idempotency_key, created_at, updated_at
            ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, 0, 'held',
                $9, $10, $11, $11
            )
            "#,
        )
        .bind(res_id.as_uuid())
        .bind(store_uuid)
        .bind(balance_uuid)
        .bind(variant_id.as_uuid())
        .bind(location_id.as_uuid())
        .bind(checkout_id.as_uuid())
        .bind(order_id.map(OrderId::as_uuid))
        .bind(qty)
        .bind(expires_at)
        .bind(idempotency_key)
        .bind(now)
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO inventory_movements (
                store_id, balance_id, variant_id, location_id,
                movement_type, quantity_delta, reference_type, reference_id,
                order_id, reservation_id, reason_code, reason
            ) VALUES ($1, $2, $3, $4, 'reserve', $5, 'checkout_session', $6, $7, $8, 'checkout_hold', 'checkout_hold')
            "#,
        )
        .bind(store_uuid)
        .bind(balance_uuid)
        .bind(variant_id.as_uuid())
        .bind(location_id.as_uuid())
        .bind(i64::from(qty))
        .bind(checkout_id.as_uuid())
        .bind(order_id.map(OrderId::as_uuid))
        .bind(res_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        Ok(StockReservation {
            id: res_id,
            store_id: scope.store_id(),
            balance_id: InventoryBalanceId::from_uuid(balance_uuid),
            checkout_session_id: checkout_id,
            order_id,
            location_id,
            variant_id,
            quantity: qty,
            fulfilled_quantity: 0,
            status: ReservationStatus::Held,
            expires_at,
            idempotency_key: idempotency_key.map(str::to_string),
            release_reason: None,
            committed_at: None,
            released_at: None,
            expired_at: None,
            fulfilled_at: None,
            created_at: now,
            updated_at: now,
        })
    }

    /// Backwards-compatible batch reservation helper (canonical `(variant_id, location_id)` lock order).
    pub async fn reserve_batch_deterministic(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        checkout_id: CheckoutId,
        order_id: Option<OrderId>,
        items: &[(VariantId, LocationId, u32)],
        ttl_minutes: i64,
    ) -> Result<Vec<ReservationId>, DomainError> {
        let mut sorted = items.to_vec();
        sorted.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut reservation_ids = Vec::with_capacity(sorted.len());
        for (variant_id, location_id, qty_u32) in sorted {
            let res = Self::reserve_stock_in_tx(
                tx,
                scope,
                checkout_id,
                order_id,
                variant_id,
                location_id,
                qty_u32,
                ttl_minutes,
                None,
            )
            .await?;
            reservation_ids.push(res.id);
        }
        Ok(reservation_ids)
    }

    /// Commits a single reservation by ID (`Held -> Committed`), moving `reserved -> allocated`.
    /// Rejects invalid state transitions (e.g., already expired/released unless explicitly reconciled).
    pub async fn commit_reservation_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        reservation_id: ReservationId,
    ) -> Result<StockReservation, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type CommitResLock = (
            Uuid,
            Uuid,
            Uuid,
            Uuid,
            Option<Uuid>,
            i32,
            String,
            DateTime<Utc>,
        );
        let row: Option<CommitResLock> = sqlx::query_as(
                r#"
                SELECT balance_id, variant_id, location_id, checkout_session_id, order_id, quantity, status, expires_at
                  FROM inventory_reservations
                 WHERE store_id = $1 AND id = $2
                 FOR UPDATE
                "#,
            )
            .bind(store_uuid)
            .bind(reservation_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;

        let (
            balance_uuid,
            variant_uuid,
            location_uuid,
            checkout_uuid,
            order_uuid,
            qty,
            status_str,
            expires_at,
        ) = row.ok_or_else(|| DomainError::NotFound {
            code: "RESERVATION_NOT_FOUND",
            message: format!("Reservation {reservation_id} not found in store scope"),
        })?;

        let cur_status = ReservationStatus::from_str(&status_str)?;
        if cur_status == ReservationStatus::Committed || cur_status == ReservationStatus::Fulfilled
        {
            return Self::load_reservation_by_id_in_tx(tx, scope, reservation_id).await;
        }
        cur_status.validate_transition(ReservationStatus::Committed)?;

        if expires_at <= Utc::now() {
            return Err(DomainError::Conflict {
                code: "RESERVATION_EXPIRED",
                message: format!("Reservation {reservation_id} expired at {expires_at}"),
            });
        }

        // Lock balance row `FOR UPDATE` before mutating
        sqlx::query(
            r#"
            UPDATE inventory_balances
               SET reserved = reserved - $1,
                   allocated = allocated + $1,
                   version = version + 1,
                   updated_at = now()
             WHERE id = $2 AND store_id = $3 AND reserved >= $1
            "#,
        )
        .bind(i64::from(qty))
        .bind(balance_uuid)
        .bind(store_uuid)
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            "UPDATE inventory_reservations SET status = 'committed', committed_at = now(), updated_at = now() WHERE id = $1",
        )
        .bind(reservation_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO inventory_movements (
                store_id, balance_id, variant_id, location_id,
                movement_type, quantity_delta, reference_type, reference_id,
                order_id, reservation_id, reason_code, reason
            ) VALUES ($1, $2, $3, $4, 'allocate', $5, 'reservation_commit', $6, $7, $8, 'payment_committed', 'payment_committed')
            "#,
        )
        .bind(store_uuid)
        .bind(balance_uuid)
        .bind(variant_uuid)
        .bind(location_uuid)
        .bind(i64::from(qty))
        .bind(order_uuid.unwrap_or(checkout_uuid))
        .bind(order_uuid)
        .bind(reservation_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        Self::load_reservation_by_id_in_tx(tx, scope, reservation_id).await
    }

    /// Commits reservations for `order_id` on payment confirmation.
    ///
    /// Critical P3-06-02 behavior:
    /// - Moves `held` reservations from `reserved` -> `allocated` (available unchanged!).
    /// - If a reservation already expired/released (late payment success), locks the balance
    ///   row `FOR UPDATE` and checks whether stock is still available:
    ///   - If available -> re-allocates cleanly into `allocated` and marks `committed`.
    ///   - If NOT available -> NEVER creates negative inventory! Instead, records a durable
    ///     `inventory_reconciliation_exceptions` row + emits `inventory.reconciliation_required.v1`
    ///     and returns `CommitReservationsOutcome::ShortageReconciliationRequired` so the payment
    ///     evidence is preserved and compensation/manual resolution is triggered!
    pub async fn commit_reservations_for_order_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        order_id: OrderId,
        payment_intent_id: Option<PaymentIntentId>,
    ) -> Result<CommitReservationsOutcome, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let rows: Vec<(Uuid, Uuid, Uuid, Uuid, i32, String)> = sqlx::query_as(
            r#"
            SELECT id, balance_id, variant_id, location_id, quantity, status
              FROM inventory_reservations
             WHERE store_id = $1 AND order_id = $2
             ORDER BY variant_id ASC, location_id ASC, id ASC
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .fetch_all(&mut **tx)
        .await?;

        let mut committed_count = 0_usize;
        let mut shortages = Vec::new();

        for (res_uuid, balance_uuid, variant_uuid, location_uuid, qty, status) in rows {
            if status == "committed" || status == "fulfilled" {
                continue;
            }
            if status == "held" {
                // Lock balance row explicitly before moving reserved -> allocated
                let updated = sqlx::query(
                    r#"
                    UPDATE inventory_balances
                       SET reserved = reserved - $1,
                           allocated = allocated + $1,
                           version = version + 1,
                           updated_at = now()
                     WHERE id = $2 AND store_id = $3 AND reserved >= $1
                    "#,
                )
                .bind(i64::from(qty))
                .bind(balance_uuid)
                .bind(store_uuid)
                .execute(&mut **tx)
                .await?;
                if updated.rows_affected() == 0 {
                    return Err(DomainError::Conflict {
                        code: "INVENTORY_ACCOUNTING_MISMATCH",
                        message: "Reserved balance insufficient to commit held reservation"
                            .to_string(),
                    });
                }
            } else if status == "expired" || status == "released" {
                // Late payment arrived after reservation TTL expiry: lock balance row and verify ATS
                let (on_hand, reserved, allocated, allow_backorder): (i64, i64, i64, bool) =
                    sqlx::query_as(
                        "SELECT on_hand, reserved, allocated, allow_backorder FROM inventory_balances WHERE id = $1 AND store_id = $2 FOR UPDATE",
                    )
                    .bind(balance_uuid)
                    .bind(store_uuid)
                    .fetch_one(&mut **tx)
                    .await?;
                let ats = on_hand - reserved - allocated;
                if !allow_backorder && ats < i64::from(qty) {
                    // Record durable reconciliation exception — DO NOT create negative stock!
                    let exc_id = Uuid::new_v4();
                    sqlx::query(
                        r#"
                        INSERT INTO inventory_reconciliation_exceptions (
                            id, store_id, order_id, payment_intent_id, reservation_id,
                            variant_id, location_id, requested_quantity, available_quantity,
                            exception_type, resolution_status, details
                        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'late_payment_stock_shortage', 'open', $10)
                        "#,
                    )
                    .bind(exc_id)
                    .bind(store_uuid)
                    .bind(order_id.as_uuid())
                    .bind(payment_intent_id.map(PaymentIntentId::as_uuid))
                    .bind(res_uuid)
                    .bind(variant_uuid)
                    .bind(location_uuid)
                    .bind(qty)
                    .bind(ats)
                    .bind(serde_json::json!({
                        "prior_reservation_status": status,
                        "on_hand": on_hand,
                        "reserved": reserved,
                        "allocated": allocated,
                        "available": ats,
                        "requested": qty
                    }))
                    .execute(&mut **tx)
                    .await?;

                    shortages.push(ReconciliationShortageItem {
                        exception_id: exc_id,
                        reservation_id: ReservationId::from_uuid(res_uuid),
                        variant_id: VariantId::from_uuid(variant_uuid),
                        location_id: LocationId::from_uuid(location_uuid),
                        requested_quantity: qty,
                        available_quantity: ats,
                    });
                    continue;
                }

                sqlx::query(
                    r#"
                    UPDATE inventory_balances
                       SET allocated = allocated + $1,
                           version = version + 1,
                           updated_at = now()
                     WHERE id = $2 AND store_id = $3
                    "#,
                )
                .bind(i64::from(qty))
                .bind(balance_uuid)
                .bind(store_uuid)
                .execute(&mut **tx)
                .await?;
            }

            sqlx::query(
                "UPDATE inventory_reservations SET status = 'committed', committed_at = now(), updated_at = now() WHERE id = $1",
            )
            .bind(res_uuid)
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                r#"
                INSERT INTO inventory_movements (
                    store_id, balance_id, variant_id, location_id,
                    movement_type, quantity_delta, reference_type, reference_id,
                    order_id, reservation_id, reason_code, reason
                ) VALUES ($1, $2, $3, $4, 'allocate', $5, 'order_payment_confirmed', $6, $6, $7, 'payment_committed', 'payment_committed')
                "#,
            )
            .bind(store_uuid)
            .bind(balance_uuid)
            .bind(variant_uuid)
            .bind(location_uuid)
            .bind(i64::from(qty))
            .bind(order_id.as_uuid())
            .bind(res_uuid)
            .execute(&mut **tx)
            .await?;

            committed_count += 1;
        }

        if !shortages.is_empty() {
            sqlx::query(
                r#"
                INSERT INTO outbox_events (
                    id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
                ) VALUES ($1, $2, 'inventory.reconciliation_required.v1', 'order', $3, $4, 10)
                "#,
            )
            .bind(OutboxEventId::new().as_uuid())
            .bind(store_uuid)
            .bind(order_id.as_uuid())
            .bind(serde_json::json!({
                "order_id": order_id,
                "payment_intent_id": payment_intent_id,
                "committed_count": committed_count,
                "shortages": shortages
            }))
            .execute(&mut **tx)
            .await?;

            return Ok(CommitReservationsOutcome::ShortageReconciliationRequired {
                committed_count,
                shortages,
            });
        }

        if committed_count > 0 {
            sqlx::query(
                r#"
                INSERT INTO outbox_events (
                    id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
                ) VALUES ($1, $2, 'inventory.committed.v1', 'order', $3, $4, 10)
                "#,
            )
            .bind(OutboxEventId::new().as_uuid())
            .bind(store_uuid)
            .bind(order_id.as_uuid())
            .bind(serde_json::json!({
                "order_id": order_id,
                "committed_reservations": committed_count
            }))
            .execute(&mut **tx)
            .await?;
        }

        Ok(CommitReservationsOutcome::Committed {
            count: committed_count,
        })
    }

    /// Releases a single reservation (`Held -> Released` or `Committed -> Released`).
    pub async fn release_reservation_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        reservation_id: ReservationId,
        reason: &str,
    ) -> Result<StockReservation, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type RelResLock = (Uuid, Uuid, Uuid, Option<Uuid>, i32, i32, String);
        let row: Option<RelResLock> = sqlx::query_as(
            r#"
            SELECT balance_id, variant_id, location_id, order_id, quantity, fulfilled_quantity, status
              FROM inventory_reservations
             WHERE store_id = $1 AND id = $2
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(reservation_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (balance_uuid, variant_uuid, location_uuid, order_uuid, qty, fulfilled_qty, status_str) =
            row.ok_or_else(|| DomainError::NotFound {
                code: "RESERVATION_NOT_FOUND",
                message: format!("Reservation {reservation_id} not found in store scope"),
            })?;

        let cur = ReservationStatus::from_str(&status_str)?;
        if cur == ReservationStatus::Released {
            return Self::load_reservation_by_id_in_tx(tx, scope, reservation_id).await;
        }
        cur.validate_transition(ReservationStatus::Released)?;

        let remaining = qty - fulfilled_qty;
        if remaining > 0 {
            if cur == ReservationStatus::Held {
                sqlx::query(
                    "UPDATE inventory_balances SET reserved = reserved - $1, version = version + 1, updated_at = now() WHERE id = $2 AND store_id = $3",
                )
                .bind(i64::from(remaining))
                .bind(balance_uuid)
                .bind(store_uuid)
                .execute(&mut **tx)
                .await?;
            } else if cur == ReservationStatus::Committed {
                sqlx::query(
                    "UPDATE inventory_balances SET allocated = allocated - $1, version = version + 1, updated_at = now() WHERE id = $2 AND store_id = $3",
                )
                .bind(i64::from(remaining))
                .bind(balance_uuid)
                .bind(store_uuid)
                .execute(&mut **tx)
                .await?;
            }

            sqlx::query(
                r#"
                INSERT INTO inventory_movements (
                    store_id, balance_id, variant_id, location_id,
                    movement_type, quantity_delta, reference_type, reference_id,
                    order_id, reservation_id, reason_code, reason
                ) VALUES ($1, $2, $3, $4, 'release_reserve', $5, 'reservation_release', $6, $7, $8, 'released', $9)
                "#,
            )
            .bind(store_uuid)
            .bind(balance_uuid)
            .bind(variant_uuid)
            .bind(location_uuid)
            .bind(-i64::from(remaining))
            .bind(reservation_id.as_uuid())
            .bind(order_uuid)
            .bind(reservation_id.as_uuid())
            .bind(reason)
            .execute(&mut **tx)
            .await?;
        }

        sqlx::query(
            "UPDATE inventory_reservations SET status = 'released', release_reason = $1, released_at = now(), updated_at = now() WHERE id = $2",
        )
        .bind(reason)
        .bind(reservation_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        Self::load_reservation_by_id_in_tx(tx, scope, reservation_id).await
    }

    /// Releases `held` or `committed` reservations for `order_id` upon payment failure or order cancellation.
    pub async fn release_reservations_for_order_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        order_id: OrderId,
        reason: &str,
    ) -> Result<usize, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let rows: Vec<(Uuid, Uuid, Uuid, Uuid, i32, i32, String)> = sqlx::query_as(
            r#"
            SELECT id, balance_id, variant_id, location_id, quantity, fulfilled_quantity, status
              FROM inventory_reservations
             WHERE store_id = $1 AND order_id = $2
             ORDER BY variant_id ASC, location_id ASC, id ASC
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .fetch_all(&mut **tx)
        .await?;

        let mut released_count = 0;
        for (res_uuid, balance_uuid, variant_uuid, location_uuid, qty, fulfilled_qty, status) in
            rows
        {
            let remaining = qty - fulfilled_qty;
            if status == "held" && remaining > 0 {
                sqlx::query(
                    r#"
                    UPDATE inventory_balances
                       SET reserved = reserved - $1,
                           version = version + 1,
                           updated_at = now()
                     WHERE id = $2 AND store_id = $3
                    "#,
                )
                .bind(i64::from(remaining))
                .bind(balance_uuid)
                .bind(store_uuid)
                .execute(&mut **tx)
                .await?;
            } else if status == "committed" && remaining > 0 {
                sqlx::query(
                    r#"
                    UPDATE inventory_balances
                       SET allocated = allocated - $1,
                           version = version + 1,
                           updated_at = now()
                     WHERE id = $2 AND store_id = $3
                    "#,
                )
                .bind(i64::from(remaining))
                .bind(balance_uuid)
                .bind(store_uuid)
                .execute(&mut **tx)
                .await?;
            } else {
                continue;
            }

            sqlx::query(
                "UPDATE inventory_reservations SET status = 'released', release_reason = $1, released_at = now(), updated_at = now() WHERE id = $2",
            )
            .bind(reason)
            .bind(res_uuid)
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                r#"
                INSERT INTO inventory_movements (
                    store_id, balance_id, variant_id, location_id,
                    movement_type, quantity_delta, reference_type, reference_id,
                    order_id, reservation_id, reason_code, reason
                ) VALUES ($1, $2, $3, $4, 'release_reserve', $5, 'order_release', $6, $6, $7, 'order_release', $8)
                "#,
            )
            .bind(store_uuid)
            .bind(balance_uuid)
            .bind(variant_uuid)
            .bind(location_uuid)
            .bind(-i64::from(remaining))
            .bind(order_id.as_uuid())
            .bind(res_uuid)
            .bind(reason)
            .execute(&mut **tx)
            .await?;

            released_count += 1;
        }

        if released_count > 0 {
            sqlx::query(
                r#"
                INSERT INTO outbox_events (
                    id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
                ) VALUES ($1, $2, 'inventory.released.v1', 'order', $3, $4, 10)
                "#,
            )
            .bind(OutboxEventId::new().as_uuid())
            .bind(store_uuid)
            .bind(order_id.as_uuid())
            .bind(serde_json::json!({
                "order_id": order_id,
                "released_reservations": released_count,
                "reason": reason
            }))
            .execute(&mut **tx)
            .await?;
        }

        Ok(released_count)
    }

    /// Expires up to `batch_size` expired `held` reservations inside an existing transaction
    /// using `FOR UPDATE SKIP LOCKED` on queue-like expired reservation rows, then locking
    /// corresponding balances in canonical order.
    pub async fn expire_reservations_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        batch_size: u32,
    ) -> Result<Vec<ExpiredReservationRelease>, DomainError> {
        let expired_rows: Vec<(Uuid, Uuid, Uuid, Uuid, Uuid, i32)> = sqlx::query_as(
            r#"
            SELECT id, store_id, balance_id, variant_id, location_id, quantity
              FROM inventory_reservations
             WHERE status = 'held'
               AND expires_at <= now()
             ORDER BY variant_id ASC, location_id ASC, id ASC
             LIMIT $1
             FOR UPDATE SKIP LOCKED
            "#,
        )
        .bind(i64::from(batch_size))
        .fetch_all(&mut **tx)
        .await?;

        let mut released = Vec::with_capacity(expired_rows.len());
        for (res_uuid, store_uuid, balance_uuid, variant_uuid, location_uuid, qty) in expired_rows {
            // Re-verify reservation is still held and expired while locking balance row
            let updated = sqlx::query(
                r#"
                UPDATE inventory_balances
                   SET reserved = reserved - $1,
                       version = version + 1,
                       updated_at = now()
                 WHERE id = $2 AND store_id = $3 AND reserved >= $1
                "#,
            )
            .bind(i64::from(qty))
            .bind(balance_uuid)
            .bind(store_uuid)
            .execute(&mut **tx)
            .await?;

            if updated.rows_affected() == 0 {
                continue;
            }

            sqlx::query(
                r#"
                UPDATE inventory_reservations
                   SET status = 'expired',
                       release_reason = 'ttl_expired',
                       expired_at = now(),
                       updated_at = now()
                 WHERE id = $1 AND status = 'held'
                "#,
            )
            .bind(res_uuid)
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                r#"
                INSERT INTO inventory_movements (
                    store_id, balance_id, variant_id, location_id,
                    movement_type, quantity_delta, reference_type, reference_id,
                    reservation_id, reason_code, idempotency_key, reason
                ) VALUES ($1, $2, $3, $4, 'release_reserve', $5, 'reservation_expiry', $6, $6, 'ttl_expired', $7, 'ttl_expired')
                ON CONFLICT (store_id, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING
                "#,
            )
            .bind(store_uuid)
            .bind(balance_uuid)
            .bind(variant_uuid)
            .bind(location_uuid)
            .bind(-i64::from(qty))
            .bind(res_uuid)
            .bind(format!("res_expire:{res_uuid}"))
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                r#"
                INSERT INTO outbox_events (
                    id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
                ) VALUES ($1, $2, 'inventory.reservation_expired.v1', 'inventory_reservation', $3, $4, 10)
                "#,
            )
            .bind(OutboxEventId::new().as_uuid())
            .bind(store_uuid)
            .bind(res_uuid)
            .bind(serde_json::json!({
                "reservation_id": res_uuid,
                "variant_id": variant_uuid,
                "location_id": location_uuid,
                "quantity_released": qty,
                "reason": "ttl_expired"
            }))
            .execute(&mut **tx)
            .await?;

            released.push(ExpiredReservationRelease {
                reservation_id: ReservationId::from_uuid(res_uuid),
                store_id: StoreId::from_uuid(store_uuid),
                variant_id: VariantId::from_uuid(variant_uuid),
                location_id: LocationId::from_uuid(location_uuid),
                quantity_released: qty,
            });
        }

        Ok(released)
    }

    /// Durable worker sweeper entrypoint: claims and releases up to `batch_size` expired `held`
    /// reservations atomically with `FOR UPDATE SKIP LOCKED`.
    pub async fn sweep_expired_reservations(
        pool: &PgPool,
        batch_size: u32,
    ) -> Result<Vec<ExpiredReservationRelease>, DomainError> {
        let mut tx = pool.begin().await?;
        let released = Self::expire_reservations_in_tx(&mut tx, batch_size).await?;
        tx.commit().await?;
        Ok(released)
    }

    pub async fn list_reconciliation_exceptions(
        pool: &PgPool,
        scope: StoreScopeGuard,
        order_id: Option<OrderId>,
    ) -> Result<Vec<InventoryReconciliationException>, DomainError> {
        Self::list_reconciliation_exceptions_bounded(pool, scope, order_id, 100).await
    }

    pub async fn list_reconciliation_exceptions_bounded(
        pool: &PgPool,
        scope: StoreScopeGuard,
        order_id: Option<OrderId>,
        limit: i64,
    ) -> Result<Vec<InventoryReconciliationException>, DomainError> {
        type ExcRow = (
            Uuid,
            Option<Uuid>,
            Option<Uuid>,
            Option<Uuid>,
            Uuid,
            Uuid,
            i32,
            i64,
            String,
            String,
            serde_json::Value,
            DateTime<Utc>,
        );
        let rows: Vec<ExcRow> = sqlx::query_as(
            r#"
            SELECT id, order_id, payment_intent_id, reservation_id, variant_id, location_id,
                   requested_quantity, available_quantity, exception_type, resolution_status,
                   details, created_at
              FROM inventory_reconciliation_exceptions
             WHERE store_id = $1
               AND ($2::uuid IS NULL OR order_id = $2)
             ORDER BY created_at DESC, id DESC
             LIMIT $3
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(order_id.map(OrderId::as_uuid))
        .bind(limit.clamp(1, 100))
        .fetch_all(pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(
                |(
                    id,
                    oid,
                    pi_id,
                    res_id,
                    var_id,
                    loc_id,
                    req_qty,
                    avail_qty,
                    exc_type,
                    res_status,
                    details,
                    created_at,
                )| InventoryReconciliationException {
                    id,
                    store_id: scope.store_id(),
                    order_id: oid.map(OrderId::from_uuid),
                    payment_intent_id: pi_id.map(PaymentIntentId::from_uuid),
                    reservation_id: res_id.map(ReservationId::from_uuid),
                    variant_id: VariantId::from_uuid(var_id),
                    location_id: LocationId::from_uuid(loc_id),
                    requested_quantity: req_qty,
                    available_quantity: avail_qty,
                    exception_type: exc_type,
                    resolution_status: res_status,
                    details,
                    created_at,
                },
            )
            .collect())
    }

    // =========================================================================
    // 4. CYCLE COUNTS & STOCK RECONCILIATION (P3-06-06)
    // =========================================================================

    pub async fn create_cycle_count_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        idempotency_key: Option<&str>,
        input: &CreateCycleCountInput,
    ) -> Result<CycleCount, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        if let Some(idem) = idempotency_key {
            let existing: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM cycle_counts WHERE store_id = $1 AND idempotency_key = $2",
            )
            .bind(store_uuid)
            .bind(idem)
            .fetch_optional(&mut **tx)
            .await?;
            if let Some((cid,)) = existing {
                return Self::load_cycle_count_in_tx(tx, scope, CycleCountId::from_uuid(cid)).await;
            }
        }

        if input.discrepancy_threshold < 0 {
            return Err(DomainError::Validation {
                code: "INVALID_DISCREPANCY_THRESHOLD",
                message: "discrepancy_threshold must be >= 0".to_string(),
            });
        }
        let reason_code = input.reason_code.trim();
        if reason_code.is_empty() || reason_code.len() > 64 {
            return Err(DomainError::Validation {
                code: "INVALID_REASON_CODE",
                message: "reason_code must be 1-64 characters".to_string(),
            });
        }

        // Verify location belongs to store
        let loc_exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM inventory_locations WHERE store_id = $1 AND id = $2")
                .bind(store_uuid)
                .bind(input.location_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await?;
        if loc_exists.is_none() {
            return Err(DomainError::NotFound {
                code: "INVENTORY_LOCATION_NOT_FOUND",
                message: format!("Location {} not found in store scope", input.location_id),
            });
        }

        // Snapshot expected balances (all variants at location if variant_ids is empty)
        let balances: Vec<(Uuid, Uuid, i64, i64, i64)> = if input.variant_ids.is_empty() {
            sqlx::query_as(
                r#"
                SELECT id, variant_id, on_hand, reserved, allocated
                  FROM inventory_balances
                 WHERE store_id = $1 AND location_id = $2
                 ORDER BY variant_id ASC
                "#,
            )
            .bind(store_uuid)
            .bind(input.location_id.as_uuid())
            .fetch_all(&mut **tx)
            .await?
        } else {
            let v_uuids: Vec<Uuid> = input.variant_ids.iter().map(|v| v.as_uuid()).collect();
            sqlx::query_as(
                r#"
                SELECT id, variant_id, on_hand, reserved, allocated
                  FROM inventory_balances
                 WHERE store_id = $1 AND location_id = $2 AND variant_id = ANY($3)
                 ORDER BY variant_id ASC
                "#,
            )
            .bind(store_uuid)
            .bind(input.location_id.as_uuid())
            .bind(&v_uuids)
            .fetch_all(&mut **tx)
            .await?
        };

        if balances.is_empty() {
            return Err(DomainError::Validation {
                code: "EMPTY_CYCLE_COUNT",
                message: "No inventory balances found at location for cycle count".to_string(),
            });
        }

        let count_id = CycleCountId::new();
        let now = Utc::now();
        sqlx::query(
            r#"
            INSERT INTO cycle_counts (
                id, store_id, location_id, status, reason_code, discrepancy_threshold,
                requires_escalation, notes, idempotency_key, started_by, started_at, version, created_at, updated_at
            ) VALUES ($1, $2, $3, 'open', $4, $5, false, $6, $7, $8, $9, 1, $9, $9)
            "#,
        )
        .bind(count_id.as_uuid())
        .bind(store_uuid)
        .bind(input.location_id.as_uuid())
        .bind(reason_code)
        .bind(input.discrepancy_threshold)
        .bind(&input.notes)
        .bind(idempotency_key)
        .bind(actor_id.as_uuid())
        .bind(now)
        .execute(&mut **tx)
        .await?;

        for (bal_id, var_id, on_hand, reserved, allocated) in balances {
            sqlx::query(
                r#"
                INSERT INTO cycle_count_lines (
                    store_id, cycle_count_id, balance_id, variant_id,
                    expected_on_hand, reserved_snapshot, allocated_snapshot
                ) VALUES ($1, $2, $3, $4, $5, $6, $7)
                "#,
            )
            .bind(store_uuid)
            .bind(count_id.as_uuid())
            .bind(bal_id)
            .bind(var_id)
            .bind(on_hand)
            .bind(reserved)
            .bind(allocated)
            .execute(&mut **tx)
            .await?;
        }

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "inventory.cycle_count_started".to_string(),
                target_type: "cycle_count".to_string(),
                target_id: count_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "location_id": input.location_id,
                    "reason_code": reason_code,
                    "discrepancy_threshold": input.discrepancy_threshold
                }),
            },
        )
        .await?;

        Self::load_cycle_count_in_tx(tx, scope, count_id).await
    }

    pub async fn submit_cycle_count_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        count_id: CycleCountId,
        input: &SubmitCycleCountInput,
    ) -> Result<CycleCount, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let row: Option<(String, i64, i64)> = sqlx::query_as(
            "SELECT status, discrepancy_threshold, version FROM cycle_counts WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(count_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (status_str, threshold, version) = row.ok_or_else(|| DomainError::NotFound {
            code: "CYCLE_COUNT_NOT_FOUND",
            message: format!("Cycle count {count_id} not found in store scope"),
        })?;
        if version != input.expected_version {
            return Err(DomainError::Conflict {
                code: "VERSION_CONFLICT",
                message: format!(
                    "Cycle count version mismatch: expected {}, actual {version}",
                    input.expected_version
                ),
            });
        }
        let cur = CycleCountStatus::from_str(&status_str)?;
        cur.validate_transition(CycleCountStatus::Submitted)?;

        if input.lines.is_empty() {
            return Err(DomainError::Validation {
                code: "EMPTY_CYCLE_COUNT_LINES",
                message: "At least one counted line is required to submit cycle count".to_string(),
            });
        }

        let mut requires_escalation = false;
        for line in &input.lines {
            if line.counted_on_hand < 0 {
                return Err(DomainError::Validation {
                    code: "NEGATIVE_COUNTED_QUANTITY",
                    message: "counted_on_hand must be >= 0".to_string(),
                });
            }
            let updated: Option<(i64,)> = sqlx::query_as(
                r#"
                UPDATE cycle_count_lines
                   SET counted_on_hand = $1,
                       updated_at = now()
                 WHERE store_id = $2 AND cycle_count_id = $3 AND variant_id = $4
                RETURNING expected_on_hand
                "#,
            )
            .bind(line.counted_on_hand)
            .bind(store_uuid)
            .bind(count_id.as_uuid())
            .bind(line.variant_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;

            let (expected_oh,) = updated.ok_or_else(|| DomainError::NotFound {
                code: "CYCLE_COUNT_LINE_NOT_FOUND",
                message: format!(
                    "Variant {} is not part of cycle count {count_id}",
                    line.variant_id
                ),
            })?;
            let abs_variance = (line.counted_on_hand - expected_oh).abs();
            if threshold > 0 && abs_variance > threshold {
                requires_escalation = true;
            }
        }

        // Verify all lines in the cycle count now have counted_on_hand populated
        let (uncounted,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM cycle_count_lines WHERE store_id = $1 AND cycle_count_id = $2 AND counted_on_hand IS NULL",
        )
        .bind(store_uuid)
        .bind(count_id.as_uuid())
        .fetch_one(&mut **tx)
        .await?;
        if uncounted > 0 {
            return Err(DomainError::Validation {
                code: "INCOMPLETE_CYCLE_COUNT",
                message: format!("{uncounted} cycle count lines are still uncounted"),
            });
        }

        sqlx::query(
            r#"
            UPDATE cycle_counts
               SET status = 'submitted',
                   requires_escalation = $1,
                   submitted_by = $2,
                   submitted_at = now(),
                   version = version + 1,
                   updated_at = now()
             WHERE store_id = $3 AND id = $4
            "#,
        )
        .bind(requires_escalation)
        .bind(actor_id.as_uuid())
        .bind(store_uuid)
        .bind(count_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "inventory.cycle_count_submitted".to_string(),
                target_type: "cycle_count".to_string(),
                target_id: count_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "requires_escalation": requires_escalation
                }),
            },
        )
        .await?;

        Self::load_cycle_count_in_tx(tx, scope, count_id).await
    }

    /// Approves a submitted cycle count, generating idempotent `cycle_count_adjustment` movements
    /// for non-zero variances WITHOUT altering `reserved` or `allocated`, and closes reconciliation.
    pub async fn approve_cycle_count_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        count_id: CycleCountId,
        input: &ApproveCycleCountInput,
    ) -> Result<CycleCount, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let row: Option<(Uuid, String, String, i64)> = sqlx::query_as(
            "SELECT location_id, status, reason_code, version FROM cycle_counts WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(count_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (location_uuid, status_str, reason_code, version) =
            row.ok_or_else(|| DomainError::NotFound {
                code: "CYCLE_COUNT_NOT_FOUND",
                message: format!("Cycle count {count_id} not found in store scope"),
            })?;

        let cur = CycleCountStatus::from_str(&status_str)?;
        if cur == CycleCountStatus::Closed || cur == CycleCountStatus::Approved {
            return Err(DomainError::Conflict {
                code: "CYCLE_COUNT_ALREADY_APPROVED",
                message: format!("Cycle count {count_id} has already been approved and adjusted"),
            });
        }
        cur.validate_transition(CycleCountStatus::Approved)?;

        if version != input.expected_version {
            return Err(DomainError::Conflict {
                code: "VERSION_CONFLICT",
                message: format!(
                    "Cycle count version mismatch: expected {}, actual {version}",
                    input.expected_version
                ),
            });
        }

        // Load lines in canonical variant_id order to avoid deadlocks when locking balances
        type CcLineLock = (Uuid, Uuid, Uuid, i64, Option<i64>, Option<i64>, bool);
        let lines: Vec<CcLineLock> = sqlx::query_as(
            r#"
            SELECT id, balance_id, variant_id, expected_on_hand, counted_on_hand, variance, adjustment_applied
              FROM cycle_count_lines
             WHERE store_id = $1 AND cycle_count_id = $2
             ORDER BY variant_id ASC
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(count_id.as_uuid())
        .fetch_all(&mut **tx)
        .await?;

        let mut applied_adjustments = 0_usize;
        for (
            line_id,
            balance_uuid,
            variant_uuid,
            _expected_oh,
            counted_opt,
            variance_opt,
            already_applied,
        ) in lines
        {
            if already_applied {
                continue;
            }
            let Some(counted_oh) = counted_opt else {
                return Err(DomainError::Validation {
                    code: "INCOMPLETE_CYCLE_COUNT",
                    message: "Cannot approve cycle count with uncounted lines".to_string(),
                });
            };
            let variance = variance_opt.unwrap_or(0);
            if variance == 0 {
                sqlx::query(
                    "UPDATE cycle_count_lines SET adjustment_applied = true, updated_at = now() WHERE id = $1",
                )
                .bind(line_id)
                .execute(&mut **tx)
                .await?;
                continue;
            }

            // Lock live inventory_balances row `FOR UPDATE` — preserve live reserved & allocated!
            let (live_on_hand, live_reserved, live_allocated, allow_backorder): (
                i64,
                i64,
                i64,
                bool,
            ) = sqlx::query_as(
                "SELECT on_hand, reserved, allocated, allow_backorder FROM inventory_balances WHERE id = $1 AND store_id = $2 FOR UPDATE",
            )
            .bind(balance_uuid)
            .bind(store_uuid)
            .fetch_one(&mut **tx)
            .await?;

            // Apply variance delta against live on_hand (preserving concurrent movements since snapshot)
            let new_on_hand = live_on_hand
                .checked_add(variance)
                .ok_or(DomainError::ArithmeticOverflow)?;
            let new_ats = new_on_hand - live_reserved - live_allocated;
            if new_on_hand < 0 || (!allow_backorder && new_ats < 0) {
                return Err(DomainError::Conflict {
                    code: "CYCLE_COUNT_VIOLATES_COMMITTED_STOCK",
                    message: format!(
                        "Applying variance {variance} (counted {counted_oh}) to live on_hand {live_on_hand} would violate reserved ({live_reserved}) + allocated ({live_allocated}) accounting"
                    ),
                });
            }

            sqlx::query(
                "UPDATE inventory_balances SET on_hand = $1, version = version + 1, updated_at = now() WHERE id = $2 AND store_id = $3",
            )
            .bind(new_on_hand)
            .bind(balance_uuid)
            .bind(store_uuid)
            .execute(&mut **tx)
            .await?;

            let movement_id = Uuid::new_v4();
            let idem_key = format!("cycle_count:{count_id}:{line_id}");
            sqlx::query(
                r#"
                INSERT INTO inventory_movements (
                    id, store_id, balance_id, variant_id, location_id,
                    movement_type, quantity_delta, reference_type, reference_id,
                    actor_id, reason_code, idempotency_key, reason
                ) VALUES ($1, $2, $3, $4, $5, 'cycle_count_adjustment', $6, 'cycle_count', $7, $8, $9, $10, $11)
                "#,
            )
            .bind(movement_id)
            .bind(store_uuid)
            .bind(balance_uuid)
            .bind(variant_uuid)
            .bind(location_uuid)
            .bind(variance)
            .bind(count_id.as_uuid())
            .bind(actor_id.as_uuid())
            .bind(&reason_code)
            .bind(&idem_key)
            .bind(
                input
                    .notes
                    .as_deref()
                    .unwrap_or("Approved physical cycle count reconciliation"),
            )
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                r#"
                UPDATE cycle_count_lines
                   SET adjustment_applied = true,
                       adjustment_movement_id = $1,
                       updated_at = now()
                 WHERE id = $2
                "#,
            )
            .bind(movement_id)
            .bind(line_id)
            .execute(&mut **tx)
            .await?;

            applied_adjustments += 1;
        }

        // Transition approved -> closed atomically once all adjustments are applied
        sqlx::query(
            r#"
            UPDATE cycle_counts
               SET status = 'closed',
                   approved_by = $1,
                   approved_at = now(),
                   closed_at = now(),
                   notes = COALESCE($2, notes),
                   version = version + 1,
                   updated_at = now()
             WHERE store_id = $3 AND id = $4
            "#,
        )
        .bind(actor_id.as_uuid())
        .bind(&input.notes)
        .bind(store_uuid)
        .bind(count_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO outbox_events (
                id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
            ) VALUES ($1, $2, 'inventory.cycle_count_closed.v1', 'cycle_count', $3, $4, 10)
            "#,
        )
        .bind(OutboxEventId::new().as_uuid())
        .bind(store_uuid)
        .bind(count_id.as_uuid())
        .bind(serde_json::json!({
            "cycle_count_id": count_id,
            "location_id": location_uuid,
            "applied_adjustments": applied_adjustments
        }))
        .execute(&mut **tx)
        .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "inventory.cycle_count_approved".to_string(),
                target_type: "cycle_count".to_string(),
                target_id: count_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "location_id": location_uuid,
                    "applied_adjustments": applied_adjustments
                }),
            },
        )
        .await?;

        Self::load_cycle_count_in_tx(tx, scope, count_id).await
    }

    pub async fn get_cycle_count(
        pool: &PgPool,
        scope: StoreScopeGuard,
        count_id: CycleCountId,
    ) -> Result<CycleCount, DomainError> {
        let mut tx = pool.begin().await?;
        let res = Self::load_cycle_count_in_tx(&mut tx, scope, count_id).await?;
        tx.commit().await?;
        Ok(res)
    }

    pub async fn list_cycle_counts(
        pool: &PgPool,
        scope: StoreScopeGuard,
        location_id: Option<LocationId>,
        status: Option<&str>,
    ) -> Result<Vec<CycleCount>, DomainError> {
        Self::list_cycle_counts_bounded(pool, scope, location_id, status, 100).await
    }

    pub async fn list_cycle_counts_bounded(
        pool: &PgPool,
        scope: StoreScopeGuard,
        location_id: Option<LocationId>,
        status: Option<&str>,
        limit: i64,
    ) -> Result<Vec<CycleCount>, DomainError> {
        let ids: Vec<(Uuid,)> = sqlx::query_as(
            r#"
            SELECT id FROM cycle_counts
             WHERE store_id = $1
               AND ($2::uuid IS NULL OR location_id = $2)
               AND ($3::text IS NULL OR status = $3)
             ORDER BY created_at DESC, id DESC
             LIMIT $4
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(location_id.map(LocationId::as_uuid))
        .bind(status)
        .bind(limit.clamp(1, 100))
        .fetch_all(pool)
        .await?;

        let mut out = Vec::with_capacity(ids.len());
        for (cid,) in ids {
            out.push(Self::get_cycle_count(pool, scope, CycleCountId::from_uuid(cid)).await?);
        }
        Ok(out)
    }

    pub(crate) async fn load_cycle_count_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        count_id: CycleCountId,
    ) -> Result<CycleCount, DomainError> {
        type CcRow = (
            Uuid,
            Uuid,
            String,
            String,
            i64,
            bool,
            Option<String>,
            Option<Uuid>,
            Option<Uuid>,
            Option<Uuid>,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            i64,
        );
        let row: Option<CcRow> = sqlx::query_as(
            r#"
            SELECT id, location_id, status, reason_code, discrepancy_threshold, requires_escalation,
                   notes, started_by, submitted_by, approved_by, started_at, submitted_at,
                   approved_at, closed_at, version
              FROM cycle_counts
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(count_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (
            id,
            loc_id,
            status_str,
            reason_code,
            threshold,
            escalation,
            notes,
            started_by,
            submitted_by,
            approved_by,
            started_at,
            submitted_at,
            approved_at,
            closed_at,
            version,
        ) = row.ok_or_else(|| DomainError::NotFound {
            code: "CYCLE_COUNT_NOT_FOUND",
            message: format!("Cycle count {count_id} not found in store scope"),
        })?;

        type LineRow = (
            Uuid,
            Uuid,
            Uuid,
            i64,
            i64,
            i64,
            Option<i64>,
            Option<i64>,
            bool,
            Option<Uuid>,
        );
        let line_rows: Vec<LineRow> = sqlx::query_as(
            r#"
            SELECT id, balance_id, variant_id, expected_on_hand, reserved_snapshot, allocated_snapshot,
                   counted_on_hand, variance, adjustment_applied, adjustment_movement_id
              FROM cycle_count_lines
             WHERE store_id = $1 AND cycle_count_id = $2
             ORDER BY variant_id ASC
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(count_id.as_uuid())
        .fetch_all(&mut **tx)
        .await?;

        let lines = line_rows
            .into_iter()
            .map(
                |(lid, bal_id, var_id, exp, res_s, alloc_s, counted, var, applied, mov_id)| {
                    CycleCountLine {
                        id: lid,
                        cycle_count_id: count_id,
                        balance_id: InventoryBalanceId::from_uuid(bal_id),
                        variant_id: VariantId::from_uuid(var_id),
                        expected_on_hand: exp,
                        reserved_snapshot: res_s,
                        allocated_snapshot: alloc_s,
                        counted_on_hand: counted,
                        variance: var,
                        adjustment_applied: applied,
                        adjustment_movement_id: mov_id.map(MovementId::from_uuid),
                    }
                },
            )
            .collect();

        Ok(CycleCount {
            id: CycleCountId::from_uuid(id),
            store_id: scope.store_id(),
            location_id: LocationId::from_uuid(loc_id),
            status: CycleCountStatus::from_str(&status_str)?,
            reason_code,
            discrepancy_threshold: threshold,
            requires_escalation: escalation,
            notes,
            started_by: started_by.map(UserId::from_uuid),
            submitted_by: submitted_by.map(UserId::from_uuid),
            approved_by: approved_by.map(UserId::from_uuid),
            started_at,
            submitted_at,
            approved_at,
            closed_at,
            version,
            lines,
        })
    }

    // =========================================================================
    // INTERNAL RESERVATION LOADERS
    // =========================================================================

    async fn load_reservation_by_id_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        reservation_id: ReservationId,
    ) -> Result<StockReservation, DomainError> {
        let row: Option<DbReservationRow> = sqlx::query_as(
            r#"
            SELECT id, balance_id, checkout_session_id, order_id, location_id, variant_id,
                   quantity, fulfilled_quantity, status, expires_at, idempotency_key, release_reason,
                   committed_at, released_at, expired_at, fulfilled_at, created_at, updated_at
              FROM inventory_reservations
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(reservation_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let r = row.ok_or_else(|| DomainError::NotFound {
            code: "RESERVATION_NOT_FOUND",
            message: format!("Reservation {reservation_id} not found in store scope"),
        })?;
        r.into_domain(scope.store_id())
    }

    async fn find_reservation_by_idem_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        idem_key: &str,
        variant_id: VariantId,
        location_id: LocationId,
    ) -> Result<Option<StockReservation>, DomainError> {
        let row: Option<DbReservationRow> = sqlx::query_as(
            r#"
            SELECT id, balance_id, checkout_session_id, order_id, location_id, variant_id,
                   quantity, fulfilled_quantity, status, expires_at, idempotency_key, release_reason,
                   committed_at, released_at, expired_at, fulfilled_at, created_at, updated_at
              FROM inventory_reservations
             WHERE store_id = $1 AND idempotency_key = $2 AND variant_id = $3 AND location_id = $4
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(idem_key)
        .bind(variant_id.as_uuid())
        .bind(location_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        row.map(|r| r.into_domain(scope.store_id())).transpose()
    }

    async fn load_reservations_by_idempotency_key_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        idem_key: &str,
    ) -> Result<Vec<StockReservation>, DomainError> {
        let rows: Vec<DbReservationRow> = sqlx::query_as(
            r#"
            SELECT id, balance_id, checkout_session_id, order_id, location_id, variant_id,
                   quantity, fulfilled_quantity, status, expires_at, idempotency_key, release_reason,
                   committed_at, released_at, expired_at, fulfilled_at, created_at, updated_at
              FROM inventory_reservations
             WHERE store_id = $1 AND idempotency_key = $2
             ORDER BY variant_id ASC, location_id ASC
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(idem_key)
        .fetch_all(&mut **tx)
        .await?;

        rows.into_iter()
            .map(|r| r.into_domain(scope.store_id()))
            .collect()
    }
}

struct DbReservationRow {
    id: Uuid,
    balance_id: Uuid,
    checkout_session_id: Uuid,
    order_id: Option<Uuid>,
    location_id: Uuid,
    variant_id: Uuid,
    quantity: i32,
    fulfilled_quantity: i32,
    status: String,
    expires_at: DateTime<Utc>,
    idempotency_key: Option<String>,
    release_reason: Option<String>,
    committed_at: Option<DateTime<Utc>>,
    released_at: Option<DateTime<Utc>>,
    expired_at: Option<DateTime<Utc>>,
    fulfilled_at: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

impl<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> for DbReservationRow {
    fn from_row(row: &'r sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        use sqlx::Row;
        Ok(Self {
            id: row.try_get("id")?,
            balance_id: row.try_get("balance_id")?,
            checkout_session_id: row.try_get("checkout_session_id")?,
            order_id: row.try_get("order_id")?,
            location_id: row.try_get("location_id")?,
            variant_id: row.try_get("variant_id")?,
            quantity: row.try_get("quantity")?,
            fulfilled_quantity: row.try_get("fulfilled_quantity")?,
            status: row.try_get("status")?,
            expires_at: row.try_get("expires_at")?,
            idempotency_key: row.try_get("idempotency_key")?,
            release_reason: row.try_get("release_reason")?,
            committed_at: row.try_get("committed_at")?,
            released_at: row.try_get("released_at")?,
            expired_at: row.try_get("expired_at")?,
            fulfilled_at: row.try_get("fulfilled_at")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

impl DbReservationRow {
    fn into_domain(self, store_id: StoreId) -> Result<StockReservation, DomainError> {
        Ok(StockReservation {
            id: ReservationId::from_uuid(self.id),
            store_id,
            balance_id: InventoryBalanceId::from_uuid(self.balance_id),
            checkout_session_id: CheckoutId::from_uuid(self.checkout_session_id),
            order_id: self.order_id.map(OrderId::from_uuid),
            location_id: LocationId::from_uuid(self.location_id),
            variant_id: VariantId::from_uuid(self.variant_id),
            quantity: self.quantity,
            fulfilled_quantity: self.fulfilled_quantity,
            status: ReservationStatus::from_str(&self.status)?,
            expires_at: self.expires_at,
            idempotency_key: self.idempotency_key,
            release_reason: self.release_reason,
            committed_at: self.committed_at,
            released_at: self.released_at,
            expired_at: self.expired_at,
            fulfilled_at: self.fulfilled_at,
            created_at: self.created_at,
            updated_at: self.updated_at,
        })
    }
}
