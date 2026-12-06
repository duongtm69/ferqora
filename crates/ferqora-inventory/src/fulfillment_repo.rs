//! PostgreSQL persistence for Fulfillment Orders, Shipments (with idempotent stock
//! deduction), and Returns (with mandatory receipt + inspection before restocking).

use std::str::FromStr;

use chrono::{DateTime, Utc};
use ferqora_foundation::{
    DomainError, FulfillmentId, LocationId, MovementId, OrderId, OrderLineId, OutboxEventId,
    RefundId, RequestId, ReturnId, ShipmentId, UserId, VariantId,
};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::domain::{
    CreateFulfillmentOrderInput, CreateReturnRequestInput, CreateShipmentInput, FulfillmentLine,
    FulfillmentOrder, FulfillmentStatus, InspectReturnLineInput, ItemCondition, ReturnDisposition,
    ReturnLine, ReturnRequest, ReturnResolutionType, ReturnStatus, Shipment, ShipmentLine,
    ShipmentStatus, UpdateFulfillmentStatusInput, UpdateReturnStatusInput, UpdateShipmentInput,
};
use crate::repo::PgInventoryRepository;

impl PgInventoryRepository {
    // =========================================================================
    // 1. FULFILLMENT ORDERS & SHIPMENTS (P3-06-04)
    // =========================================================================

    /// Creates a fulfillment order for confirmed order lines at a specific location.
    /// Does NOT prematurely mark the order as `fulfilled` until quantities are actually shipped!
    pub async fn create_fulfillment_order_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        idempotency_key: Option<&str>,
        input: &CreateFulfillmentOrderInput,
    ) -> Result<FulfillmentOrder, DomainError> {
        let actor_label = actor_id.to_string();
        Self::create_fulfillment_order_internal_in_tx(
            tx,
            scope,
            Some(actor_id),
            AuditActorType::Staff,
            &actor_label,
            request_id,
            idempotency_key,
            input,
        )
        .await
    }

    /// Integration/3PL variant of `create_fulfillment_order_in_tx` that records `created_by = NULL`
    /// (preventing FK violation against `users`) and writes an `AuditActorType::App` audit event.
    pub async fn create_fulfillment_order_for_integration_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        integration_actor_label: &str,
        request_id: RequestId,
        idempotency_key: Option<&str>,
        input: &CreateFulfillmentOrderInput,
    ) -> Result<FulfillmentOrder, DomainError> {
        Self::create_fulfillment_order_internal_in_tx(
            tx,
            scope,
            None,
            AuditActorType::App,
            integration_actor_label,
            request_id,
            idempotency_key,
            input,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_fulfillment_order_internal_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_user_id: Option<UserId>,
        actor_type: AuditActorType,
        actor_label: &str,
        request_id: RequestId,
        idempotency_key: Option<&str>,
        input: &CreateFulfillmentOrderInput,
    ) -> Result<FulfillmentOrder, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        if let Some(idem) = idempotency_key {
            let existing: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM fulfillments WHERE store_id = $1 AND idempotency_key = $2",
            )
            .bind(store_uuid)
            .bind(idem)
            .fetch_optional(&mut **tx)
            .await?;
            if let Some((fid,)) = existing {
                return Self::load_fulfillment_order_in_tx(
                    tx,
                    scope,
                    FulfillmentId::from_uuid(fid),
                )
                .await;
            }
        }

        if input.lines.is_empty() {
            return Err(DomainError::Validation {
                code: "EMPTY_FULFILLMENT_LINES",
                message: "Fulfillment must include at least one order line".to_string(),
            });
        }

        // Lock parent order row FOR UPDATE
        let ord_row: Option<(String, String)> = sqlx::query_as(
            "SELECT order_status, fulfillment_status FROM orders WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(input.order_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (ord_status, _prev_ful_status) = ord_row.ok_or_else(|| DomainError::NotFound {
            code: "ORDER_NOT_FOUND",
            message: format!("Order {} not found in store scope", input.order_id),
        })?;

        if ord_status != "confirmed" && ord_status != "completed" {
            return Err(DomainError::Conflict {
                code: "ORDER_NOT_CONFIRMED_FOR_FULFILLMENT",
                message: format!(
                    "Cannot create fulfillment for order in '{ord_status}' status; order must be 'confirmed'"
                ),
            });
        }

        // Verify location exists in store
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

        let fulfillment_id = FulfillmentId::new();
        let now = Utc::now();
        sqlx::query(
            r#"
            INSERT INTO fulfillments (
                id, store_id, order_id, location_id, status, version,
                idempotency_key, notes, created_by, updated_by, created_at, updated_at
            ) VALUES ($1, $2, $3, $4, 'allocated', 1, $5, $6, $7, $7, $8, $8)
            "#,
        )
        .bind(fulfillment_id.as_uuid())
        .bind(store_uuid)
        .bind(input.order_id.as_uuid())
        .bind(input.location_id.as_uuid())
        .bind(idempotency_key)
        .bind(&input.notes)
        .bind(actor_user_id.map(UserId::as_uuid))
        .bind(now)
        .execute(&mut **tx)
        .await?;

        for line in &input.lines {
            let qty = i32::try_from(line.quantity).map_err(|_| DomainError::ArithmeticOverflow)?;
            if qty <= 0 {
                return Err(DomainError::Validation {
                    code: "INVALID_FULFILLMENT_QUANTITY",
                    message: "Fulfillment line quantity must be > 0".to_string(),
                });
            }

            let ol_row: Option<(Option<Uuid>, i32, bool)> = sqlx::query_as(
                "SELECT variant_id, quantity, requires_shipping FROM order_lines WHERE store_id = $1 AND order_id = $2 AND id = $3",
            )
            .bind(store_uuid)
            .bind(input.order_id.as_uuid())
            .bind(line.order_line_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;

            let (variant_uuid, ordered_qty, requires_shipping) =
                ol_row.ok_or_else(|| DomainError::NotFound {
                    code: "ORDER_LINE_NOT_FOUND",
                    message: format!(
                        "Order line {} not found on order {}",
                        line.order_line_id, input.order_id
                    ),
                })?;

            if !requires_shipping {
                return Err(DomainError::Conflict {
                    code: "DIGITAL_LINE_NOT_SHIPPABLE",
                    message: format!(
                        "Order line {} is a digital/non-shippable item and cannot be included in a physical fulfillment",
                        line.order_line_id
                    ),
                });
            }

            // Link to committed reservation at this location if one exists
            let res_opt: Option<(Uuid,)> = if let Some(vu) = variant_uuid {
                sqlx::query_as(
                    r#"
                    SELECT id FROM inventory_reservations
                     WHERE store_id = $1 AND order_id = $2 AND variant_id = $3 AND location_id = $4
                       AND status IN ('committed', 'fulfilled')
                     LIMIT 1
                    "#,
                )
                .bind(store_uuid)
                .bind(input.order_id.as_uuid())
                .bind(vu)
                .bind(input.location_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await?
            } else {
                None
            };

            let ins = sqlx::query(
                r#"
                INSERT INTO fulfillment_lines (
                    store_id, fulfillment_id, order_line_id, variant_id,
                    quantity, ordered_quantity, allocated_quantity, fulfilled_quantity, cancelled_quantity,
                    reservation_id
                ) VALUES ($1, $2, $3, $4, $5, $6, $5, 0, 0, $7)
                "#,
            )
            .bind(store_uuid)
            .bind(fulfillment_id.as_uuid())
            .bind(line.order_line_id.as_uuid())
            .bind(variant_uuid)
            .bind(qty)
            .bind(ordered_qty)
            .bind(res_opt.map(|r| r.0))
            .execute(&mut **tx)
            .await;

            if let Err(e) = ins {
                let msg = e.to_string();
                if msg.contains("FULFILLMENT_QUANTITY_EXCEEDED") {
                    return Err(DomainError::Conflict {
                        code: "FULFILLMENT_QUANTITY_EXCEEDED",
                        message: "Fulfillment quantity exceeds ordered line quantity".to_string(),
                    });
                }
                return Err(DomainError::Database(msg));
            }
        }

        sqlx::query(
            r#"
            INSERT INTO outbox_events (
                id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
            ) VALUES ($1, $2, 'fulfillment.created.v1', 'fulfillment', $3, $4, 10)
            "#,
        )
        .bind(OutboxEventId::new().as_uuid())
        .bind(store_uuid)
        .bind(fulfillment_id.as_uuid())
        .bind(serde_json::json!({
            "fulfillment_id": fulfillment_id,
            "order_id": input.order_id,
            "location_id": input.location_id,
            "status": "allocated"
        }))
        .execute(&mut **tx)
        .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type,
                actor_id: actor_label.to_string(),
                action: "fulfillment.created".to_string(),
                target_type: "fulfillment".to_string(),
                target_id: fulfillment_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "order_id": input.order_id,
                    "location_id": input.location_id
                }),
            },
        )
        .await?;

        Self::load_fulfillment_order_in_tx(tx, scope, fulfillment_id).await
    }

    pub async fn update_fulfillment_status_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        fulfillment_id: FulfillmentId,
        input: &UpdateFulfillmentStatusInput,
    ) -> Result<FulfillmentOrder, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let row: Option<(Uuid, String, i64)> = sqlx::query_as(
            "SELECT order_id, status, version FROM fulfillments WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(fulfillment_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (order_uuid, cur_status_str, version) = row.ok_or_else(|| DomainError::NotFound {
            code: "FULFILLMENT_NOT_FOUND",
            message: format!("Fulfillment {fulfillment_id} not found in store scope"),
        })?;

        if version != input.expected_version {
            return Err(DomainError::Conflict {
                code: "VERSION_CONFLICT",
                message: format!(
                    "Fulfillment version mismatch: expected {}, actual {version}",
                    input.expected_version
                ),
            });
        }

        let cur_status = FulfillmentStatus::from_str(&cur_status_str)?;
        let target_status = FulfillmentStatus::from_str(input.status.trim())?;
        cur_status.validate_transition(target_status)?;

        if target_status == FulfillmentStatus::Cancelled {
            // Cannot cancel if any quantity has already been shipped!
            let (shipped_sum,): (i64,) = sqlx::query_as(
                "SELECT COALESCE(SUM(fulfilled_quantity), 0)::bigint FROM fulfillment_lines WHERE store_id = $1 AND fulfillment_id = $2",
            )
            .bind(store_uuid)
            .bind(fulfillment_id.as_uuid())
            .fetch_one(&mut **tx)
            .await?;
            if shipped_sum > 0 {
                return Err(DomainError::Conflict {
                    code: "CANNOT_CANCEL_SHIPPED_FULFILLMENT",
                    message: "Cannot cancel a fulfillment that already has shipped units"
                        .to_string(),
                });
            }

            sqlx::query(
                "UPDATE fulfillment_lines SET cancelled_quantity = quantity WHERE store_id = $1 AND fulfillment_id = $2",
            )
            .bind(store_uuid)
            .bind(fulfillment_id.as_uuid())
            .execute(&mut **tx)
            .await?;
        }

        sqlx::query(
            r#"
            UPDATE fulfillments
               SET status = $1,
                   notes = COALESCE($2, notes),
                   delivered_at = CASE WHEN $1 = 'delivered' THEN COALESCE(delivered_at, now()) ELSE delivered_at END,
                   cancelled_at = CASE WHEN $1 = 'cancelled' THEN COALESCE(cancelled_at, now()) ELSE cancelled_at END,
                   updated_by = $3,
                   version = version + 1,
                   updated_at = now()
             WHERE store_id = $4 AND id = $5
            "#,
        )
        .bind(target_status.as_str())
        .bind(&input.notes)
        .bind(actor_id.as_uuid())
        .bind(store_uuid)
        .bind(fulfillment_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        Self::sync_order_fulfillment_status_in_tx(
            tx,
            scope,
            OrderId::from_uuid(order_uuid),
            Some(actor_id),
            &format!("Fulfillment {fulfillment_id} -> {}", target_status.as_str()),
        )
        .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "fulfillment.status_updated".to_string(),
                target_type: "fulfillment".to_string(),
                target_id: fulfillment_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "from": cur_status.as_str(),
                    "to": target_status.as_str()
                }),
            },
        )
        .await?;

        Self::load_fulfillment_order_in_tx(tx, scope, fulfillment_id).await
    }

    /// Records a shipment against a fulfillment order, validates line quantities against remaining
    /// unshipped allocated quantities, atomically & idempotently deducts `on_hand` and `allocated`
    /// inventory (writing `fulfill_deduct` movements), updates fulfillment status (`partially_fulfilled`
    /// or `shipped`), and synchronizes order-level `fulfillment_status`.
    pub async fn create_shipment_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        fulfillment_id: FulfillmentId,
        idempotency_key: Option<&str>,
        input: &CreateShipmentInput,
    ) -> Result<Shipment, DomainError> {
        let actor_label = actor_id.to_string();
        Self::create_shipment_internal_in_tx(
            tx,
            scope,
            Some(actor_id),
            AuditActorType::Staff,
            &actor_label,
            request_id,
            fulfillment_id,
            idempotency_key,
            input,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_shipment_for_integration_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        integration_actor_label: &str,
        request_id: RequestId,
        fulfillment_id: FulfillmentId,
        idempotency_key: Option<&str>,
        input: &CreateShipmentInput,
    ) -> Result<Shipment, DomainError> {
        Self::create_shipment_internal_in_tx(
            tx,
            scope,
            None,
            AuditActorType::App,
            integration_actor_label,
            request_id,
            fulfillment_id,
            idempotency_key,
            input,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_shipment_internal_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_user_id: Option<UserId>,
        actor_type: AuditActorType,
        actor_label: &str,
        request_id: RequestId,
        fulfillment_id: FulfillmentId,
        idempotency_key: Option<&str>,
        input: &CreateShipmentInput,
    ) -> Result<Shipment, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        if let Some(idem) = idempotency_key {
            let existing: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM shipments WHERE store_id = $1 AND idempotency_key = $2",
            )
            .bind(store_uuid)
            .bind(idem)
            .fetch_optional(&mut **tx)
            .await?;
            if let Some((sid,)) = existing {
                return Self::load_shipment_in_tx(tx, scope, ShipmentId::from_uuid(sid)).await;
            }
        }

        let carrier = input.carrier.trim();
        let tracking = input.tracking_number.trim();
        if carrier.is_empty() || tracking.is_empty() {
            return Err(DomainError::Validation {
                code: "INVALID_SHIPMENT_TRACKING",
                message: "carrier and tracking_number must be non-empty".to_string(),
            });
        }

        // Lock fulfillment header FOR UPDATE
        let ful_row: Option<(Uuid, Uuid, String)> = sqlx::query_as(
            "SELECT order_id, location_id, status FROM fulfillments WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(fulfillment_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (order_uuid, location_uuid, ful_status_str) =
            ful_row.ok_or_else(|| DomainError::NotFound {
                code: "FULFILLMENT_NOT_FOUND",
                message: format!("Fulfillment {fulfillment_id} not found in store scope"),
            })?;

        let ful_status = FulfillmentStatus::from_str(&ful_status_str)?;
        if matches!(
            ful_status,
            FulfillmentStatus::Cancelled | FulfillmentStatus::Delivered
        ) {
            return Err(DomainError::Conflict {
                code: "FULFILLMENT_NOT_SHIPPABLE",
                message: format!("Cannot ship fulfillment in '{ful_status_str}' status"),
            });
        }

        // Lock fulfillment_lines FOR UPDATE
        type FlRow = (Uuid, Uuid, Option<Uuid>, i32, i32, i32, Option<Uuid>);
        let fl_rows: Vec<FlRow> = sqlx::query_as(
            r#"
            SELECT id, order_line_id, variant_id, quantity, fulfilled_quantity, cancelled_quantity, reservation_id
              FROM fulfillment_lines
             WHERE store_id = $1 AND fulfillment_id = $2
             ORDER BY variant_id ASC NULLS LAST, id ASC
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(fulfillment_id.as_uuid())
        .fetch_all(&mut **tx)
        .await?;

        // Build target lines to ship: if input.lines is empty, ship all remaining unfulfilled quantities
        let ship_requests: Vec<(Uuid, i32)> = if input.lines.is_empty() {
            fl_rows
                .iter()
                .filter_map(|(fl_id, _, _, qty, fulfilled, cancelled, _)| {
                    let rem = qty - fulfilled - cancelled;
                    if rem > 0 {
                        Some((*fl_id, rem))
                    } else {
                        None
                    }
                })
                .collect()
        } else {
            let mut v = Vec::with_capacity(input.lines.len());
            for req in &input.lines {
                let q = i32::try_from(req.quantity).map_err(|_| DomainError::ArithmeticOverflow)?;
                if q <= 0 {
                    return Err(DomainError::Validation {
                        code: "INVALID_SHIPMENT_QUANTITY",
                        message: "Shipment line quantity must be > 0".to_string(),
                    });
                }
                v.push((req.fulfillment_line_id, q));
            }
            v
        };

        if ship_requests.is_empty() {
            return Err(DomainError::Conflict {
                code: "NOTHING_LEFT_TO_SHIP",
                message: "All lines in this fulfillment have already been shipped".to_string(),
            });
        }

        // Validate every requested shipment line quantity against remaining allocated quantity
        type ResolvedShipLine = (Uuid, Uuid, Option<Uuid>, i32, Option<Uuid>);
        let mut resolved_lines: Vec<ResolvedShipLine> = Vec::with_capacity(ship_requests.len());
        for (req_fl_id, ship_qty) in ship_requests {
            let fl = fl_rows
                .iter()
                .find(|(id, ..)| *id == req_fl_id)
                .ok_or_else(|| DomainError::NotFound {
                    code: "FULFILLMENT_LINE_NOT_FOUND",
                    message: format!(
                        "Fulfillment line {req_fl_id} not found on fulfillment {fulfillment_id}"
                    ),
                })?;
            let remaining = fl.3 - fl.4 - fl.5;
            if ship_qty > remaining {
                return Err(DomainError::Conflict {
                    code: "SHIPMENT_QUANTITY_EXCEEDS_ALLOCATED",
                    message: format!(
                        "Cannot ship {ship_qty} units for fulfillment line {req_fl_id}; only {remaining} remaining"
                    ),
                });
            }
            resolved_lines.push((req_fl_id, fl.1, fl.2, ship_qty, fl.6));
        }

        // Sort deterministically by variant_id before locking inventory_balances!
        resolved_lines.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));

        let shipment_id = ShipmentId::new();
        let now = Utc::now();
        sqlx::query(
            r#"
            INSERT INTO shipments (
                id, store_id, fulfillment_id, carrier, tracking_number, tracking_url,
                status, shipped_at, dispatched_at, stock_deducted, idempotency_key, version, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, 'in_transit', $7, $7, true, $8, 1, $7)
            "#,
        )
        .bind(shipment_id.as_uuid())
        .bind(store_uuid)
        .bind(fulfillment_id.as_uuid())
        .bind(carrier)
        .bind(tracking)
        .bind(&input.tracking_url)
        .bind(now)
        .bind(idempotency_key)
        .execute(&mut **tx)
        .await?;

        for (fl_id, order_line_uuid, variant_opt, ship_qty, res_opt) in &resolved_lines {
            sqlx::query(
                r#"
                INSERT INTO shipment_lines (
                    store_id, shipment_id, fulfillment_line_id, order_line_id, variant_id, quantity
                ) VALUES ($1, $2, $3, $4, $5, $6)
                "#,
            )
            .bind(store_uuid)
            .bind(shipment_id.as_uuid())
            .bind(fl_id)
            .bind(order_line_uuid)
            .bind(variant_opt)
            .bind(ship_qty)
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                "UPDATE fulfillment_lines SET fulfilled_quantity = fulfilled_quantity + $1 WHERE id = $2 AND store_id = $3",
            )
            .bind(ship_qty)
            .bind(fl_id)
            .bind(store_uuid)
            .execute(&mut **tx)
            .await?;

            // Deduct `on_hand` and `allocated` atomically & idempotently!
            if let Some(variant_uuid) = variant_opt {
                let mov_idem = format!("ship_deduct:{shipment_id}:{fl_id}");
                let already_deducted: Option<(Uuid,)> = sqlx::query_as(
                    "SELECT id FROM inventory_movements WHERE store_id = $1 AND idempotency_key = $2",
                )
                .bind(store_uuid)
                .bind(&mov_idem)
                .fetch_optional(&mut **tx)
                .await?;

                if already_deducted.is_none() {
                    let bal_row: Option<(Uuid, i64, i64, i64, bool)> = sqlx::query_as(
                        r#"
                        SELECT id, on_hand, reserved, allocated, allow_backorder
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

                    if let Some((bal_uuid, on_hand, reserved, allocated, allow_backorder)) = bal_row
                    {
                        let qty_i64 = i64::from(*ship_qty);
                        let new_on_hand = on_hand - qty_i64;
                        // Deduct allocated up to what is allocated at this location (supports split re-location)
                        let alloc_deduct = allocated.min(qty_i64);
                        let new_allocated = allocated - alloc_deduct;
                        let new_ats = new_on_hand - reserved - new_allocated;

                        if new_on_hand < 0 || (!allow_backorder && new_ats < 0) {
                            return Err(DomainError::Conflict {
                                code: "INSUFFICIENT_ON_HAND_FOR_SHIPMENT",
                                message: format!(
                                    "Cannot deduct {qty_i64} units at location {location_uuid}: on_hand={on_hand}, allocated={allocated}, reserved={reserved}"
                                ),
                            });
                        }

                        sqlx::query(
                            r#"
                            UPDATE inventory_balances
                               SET on_hand = $1,
                                   allocated = $2,
                                   version = version + 1,
                                   updated_at = now()
                             WHERE id = $3 AND store_id = $4
                            "#,
                        )
                        .bind(new_on_hand)
                        .bind(new_allocated)
                        .bind(bal_uuid)
                        .bind(store_uuid)
                        .execute(&mut **tx)
                        .await?;

                        sqlx::query(
                            r#"
                            INSERT INTO inventory_movements (
                                store_id, balance_id, variant_id, location_id,
                                movement_type, quantity_delta, reference_type, reference_id,
                                actor_id, order_id, reservation_id, reason_code, idempotency_key, reason
                            ) VALUES ($1, $2, $3, $4, 'fulfill_deduct', $5, 'shipment', $6, $7, $8, $9, 'shipment_confirmed', $10, $11)
                            "#,
                        )
                        .bind(store_uuid)
                        .bind(bal_uuid)
                        .bind(variant_uuid)
                        .bind(location_uuid)
                        .bind(-qty_i64)
                        .bind(shipment_id.as_uuid())
                        .bind(actor_user_id.map(UserId::as_uuid))
                        .bind(order_uuid)
                        .bind(res_opt)
                        .bind(&mov_idem)
                        .bind(format!("Shipment {tracking} via {carrier}"))
                        .execute(&mut **tx)
                        .await?;

                        // Advance linked reservation's fulfilled_quantity -> 'fulfilled' when complete
                        if let Some(res_uuid) = res_opt {
                            sqlx::query(
                                r#"
                                UPDATE inventory_reservations
                                   SET fulfilled_quantity = LEAST(quantity, fulfilled_quantity + $1),
                                       status = CASE WHEN fulfilled_quantity + $1 >= quantity THEN 'fulfilled' ELSE status END,
                                       fulfilled_at = CASE WHEN fulfilled_quantity + $1 >= quantity THEN COALESCE(fulfilled_at, now()) ELSE fulfilled_at END,
                                       updated_at = now()
                                 WHERE id = $2 AND store_id = $3 AND status IN ('committed', 'fulfilled')
                                "#,
                            )
                            .bind(ship_qty)
                            .bind(res_uuid)
                            .bind(store_uuid)
                            .execute(&mut **tx)
                            .await?;
                        }
                    }
                }
            }
        }

        // Recompute fulfillment status (`partially_fulfilled` vs `shipped`)
        let (f_total_qty, f_fulfilled_qty): (i64, i64) = sqlx::query_as(
            r#"
            SELECT COALESCE(SUM(quantity - cancelled_quantity), 0)::bigint,
                   COALESCE(SUM(fulfilled_quantity), 0)::bigint
              FROM fulfillment_lines
             WHERE store_id = $1 AND fulfillment_id = $2
            "#,
        )
        .bind(store_uuid)
        .bind(fulfillment_id.as_uuid())
        .fetch_one(&mut **tx)
        .await?;

        let new_ful_status = if f_fulfilled_qty >= f_total_qty && f_total_qty > 0 {
            "shipped"
        } else {
            "partially_fulfilled"
        };

        sqlx::query(
            r#"
            UPDATE fulfillments
               SET status = $1,
                   shipped_at = COALESCE(shipped_at, now()),
                   updated_by = $2,
                   version = version + 1,
                   updated_at = now()
             WHERE store_id = $3 AND id = $4
            "#,
        )
        .bind(new_ful_status)
        .bind(actor_user_id.map(UserId::as_uuid))
        .bind(store_uuid)
        .bind(fulfillment_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        Self::sync_order_fulfillment_status_in_tx(
            tx,
            scope,
            OrderId::from_uuid(order_uuid),
            actor_user_id,
            &format!("Shipment {tracking} dispatched"),
        )
        .await?;

        sqlx::query(
            r#"
            INSERT INTO outbox_events (
                id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
            ) VALUES ($1, $2, 'shipment.dispatched.v1', 'shipment', $3, $4, 10)
            "#,
        )
        .bind(OutboxEventId::new().as_uuid())
        .bind(store_uuid)
        .bind(shipment_id.as_uuid())
        .bind(serde_json::json!({
            "shipment_id": shipment_id,
            "fulfillment_id": fulfillment_id,
            "order_id": order_uuid,
            "carrier": carrier,
            "tracking_number": tracking
        }))
        .execute(&mut **tx)
        .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type,
                actor_id: actor_label.to_string(),
                action: "shipment.created".to_string(),
                target_type: "shipment".to_string(),
                target_id: shipment_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "fulfillment_id": fulfillment_id,
                    "carrier": carrier,
                    "tracking_number": tracking
                }),
            },
        )
        .await?;

        Self::load_shipment_in_tx(tx, scope, shipment_id).await
    }

    /// Updates shipment status (e.g. `in_transit -> delivered`), updating parent fulfillment to
    /// `delivered` when all shipments for that fulfillment are delivered and all units are shipped.
    pub async fn update_shipment_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        shipment_id: ShipmentId,
        input: &UpdateShipmentInput,
    ) -> Result<Shipment, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let row: Option<(Uuid, String, i64)> = sqlx::query_as(
            "SELECT fulfillment_id, status, version FROM shipments WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(shipment_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (ful_uuid, cur_status_str, version) = row.ok_or_else(|| DomainError::NotFound {
            code: "SHIPMENT_NOT_FOUND",
            message: format!("Shipment {shipment_id} not found in store scope"),
        })?;

        if version != input.expected_version {
            return Err(DomainError::Conflict {
                code: "VERSION_CONFLICT",
                message: format!(
                    "Shipment version mismatch: expected {}, actual {version}",
                    input.expected_version
                ),
            });
        }

        let cur = ShipmentStatus::from_str(&cur_status_str)?;
        let target = ShipmentStatus::from_str(input.status.trim())?;
        cur.validate_transition(target)?;

        sqlx::query(
            r#"
            UPDATE shipments
               SET status = $1,
                   tracking_url = COALESCE($2, tracking_url),
                   delivered_at = CASE WHEN $1 = 'delivered' THEN COALESCE(delivered_at, now()) ELSE delivered_at END,
                   version = version + 1,
                   updated_at = now()
             WHERE store_id = $3 AND id = $4
            "#,
        )
        .bind(target.as_str())
        .bind(&input.tracking_url)
        .bind(store_uuid)
        .bind(shipment_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        if target == ShipmentStatus::Delivered {
            // Check if all shipments of this fulfillment are delivered and all lines are fulfilled
            let (undelivered_shipments,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM shipments WHERE store_id = $1 AND fulfillment_id = $2 AND status NOT IN ('delivered', 'cancelled')",
            )
            .bind(store_uuid)
            .bind(ful_uuid)
            .fetch_one(&mut **tx)
            .await?;

            let (remaining_unshipped,): (i64,) = sqlx::query_as(
                "SELECT COALESCE(SUM(quantity - fulfilled_quantity - cancelled_quantity), 0)::bigint FROM fulfillment_lines WHERE store_id = $1 AND fulfillment_id = $2",
            )
            .bind(store_uuid)
            .bind(ful_uuid)
            .fetch_one(&mut **tx)
            .await?;

            if undelivered_shipments == 0 && remaining_unshipped == 0 {
                let (order_uuid,): (Uuid,) = sqlx::query_as(
                    r#"
                    UPDATE fulfillments
                       SET status = 'delivered',
                           delivered_at = COALESCE(delivered_at, now()),
                           updated_by = $1,
                           version = version + 1,
                           updated_at = now()
                     WHERE store_id = $2 AND id = $3
                    RETURNING order_id
                    "#,
                )
                .bind(actor_id.as_uuid())
                .bind(store_uuid)
                .bind(ful_uuid)
                .fetch_one(&mut **tx)
                .await?;

                Self::sync_order_fulfillment_status_in_tx(
                    tx,
                    scope,
                    OrderId::from_uuid(order_uuid),
                    Some(actor_id),
                    "Shipment delivered",
                )
                .await?;
            }
        }

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "shipment.status_updated".to_string(),
                target_type: "shipment".to_string(),
                target_id: shipment_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "from": cur.as_str(),
                    "to": target.as_str()
                }),
            },
        )
        .await?;

        Self::load_shipment_in_tx(tx, scope, shipment_id).await
    }

    /// Recomputes `orders.fulfillment_status` from aggregate shipped/fulfilled quantities
    /// across all non-cancelled fulfillment orders and lines.
    /// NEVER marks an order `fulfilled` while any ordered quantity remains unshipped!
    pub async fn sync_order_fulfillment_status_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        order_id: OrderId,
        actor_id: Option<UserId>,
        note: &str,
    ) -> Result<String, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let (prev_ful_status,): (String,) = sqlx::query_as(
            "SELECT fulfillment_status FROM orders WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .fetch_one(&mut **tx)
        .await?;

        let (total_ordered, total_shipped): (i64, i64) = sqlx::query_as(
            r#"
            SELECT
                COALESCE((SELECT SUM(quantity) FROM order_lines WHERE store_id = $1 AND order_id = $2 AND requires_shipping = true), 0)::bigint,
                COALESCE((
                    SELECT SUM(
                        CASE
                            WHEN fl.fulfilled_quantity > 0 THEN fl.fulfilled_quantity
                            WHEN f.status IN ('shipped', 'delivered') THEN fl.quantity
                            ELSE 0
                        END
                    )
                      FROM fulfillment_lines fl
                      JOIN fulfillments f ON f.id = fl.fulfillment_id
                     WHERE f.store_id = $1 AND f.order_id = $2 AND f.status <> 'cancelled'
                ), 0)::bigint
            "#,
        )
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .fetch_one(&mut **tx)
        .await?;

        let new_ful_status = if total_shipped <= 0 {
            "unfulfilled"
        } else if total_shipped >= total_ordered && total_ordered > 0 {
            "fulfilled"
        } else {
            "partially_fulfilled"
        };

        if new_ful_status != prev_ful_status {
            sqlx::query(
                r#"
                UPDATE orders
                   SET fulfillment_status = $1,
                       order_status = CASE WHEN $1 = 'fulfilled' AND order_status = 'confirmed' THEN 'completed' ELSE order_status END,
                       version = version + 1,
                       updated_at = now()
                 WHERE store_id = $2 AND id = $3
                "#,
            )
            .bind(new_ful_status)
            .bind(store_uuid)
            .bind(order_id.as_uuid())
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                r#"
                INSERT INTO order_status_events (
                    store_id, order_id, dimension, from_status, to_status, actor_type, actor_id, note
                ) VALUES ($1, $2, 'fulfillment', $3, $4, 'staff', $5, $6)
                "#,
            )
            .bind(store_uuid)
            .bind(order_id.as_uuid())
            .bind(&prev_ful_status)
            .bind(new_ful_status)
            .bind(actor_id.map(UserId::as_uuid))
            .bind(note)
            .execute(&mut **tx)
            .await?;
        }

        Ok(new_ful_status.to_string())
    }

    pub async fn get_fulfillment_order(
        pool: &PgPool,
        scope: StoreScopeGuard,
        fulfillment_id: FulfillmentId,
    ) -> Result<FulfillmentOrder, DomainError> {
        let mut tx = pool.begin().await?;
        let res = Self::load_fulfillment_order_in_tx(&mut tx, scope, fulfillment_id).await?;
        tx.commit().await?;
        Ok(res)
    }

    pub async fn list_fulfillment_orders(
        pool: &PgPool,
        scope: StoreScopeGuard,
        order_id: Option<OrderId>,
        status: Option<&str>,
    ) -> Result<Vec<FulfillmentOrder>, DomainError> {
        Self::list_fulfillment_orders_bounded(pool, scope, order_id, status, 100).await
    }

    pub async fn list_fulfillment_orders_bounded(
        pool: &PgPool,
        scope: StoreScopeGuard,
        order_id: Option<OrderId>,
        status: Option<&str>,
        limit: i64,
    ) -> Result<Vec<FulfillmentOrder>, DomainError> {
        let ids: Vec<(Uuid,)> = sqlx::query_as(
            r#"
            SELECT id FROM fulfillments
             WHERE store_id = $1
               AND ($2::uuid IS NULL OR order_id = $2)
               AND ($3::text IS NULL OR status = $3)
             ORDER BY created_at DESC, id DESC
             LIMIT $4
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(order_id.map(OrderId::as_uuid))
        .bind(status)
        .bind(limit.clamp(1, 100))
        .fetch_all(pool)
        .await?;

        let mut out = Vec::with_capacity(ids.len());
        for (fid,) in ids {
            out.push(
                Self::get_fulfillment_order(pool, scope, FulfillmentId::from_uuid(fid)).await?,
            );
        }
        Ok(out)
    }

    // =========================================================================
    // 2. RETURNS, INSPECTION & IDEMPOTENT RESTOCKING (P3-06-05)
    // =========================================================================

    /// Creates a return request (`Requested`), computing exact pro-rata refundable amounts
    /// from the immutable `order_lines` financial snapshot. Does NOT restock inventory!
    pub async fn create_return_request_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        idempotency_key: Option<&str>,
        input: &CreateReturnRequestInput,
    ) -> Result<ReturnRequest, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        if let Some(idem) = idempotency_key {
            let existing: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM returns WHERE store_id = $1 AND idempotency_key = $2",
            )
            .bind(store_uuid)
            .bind(idem)
            .fetch_optional(&mut **tx)
            .await?;
            if let Some((rid,)) = existing {
                return Self::load_return_request_in_tx(tx, scope, ReturnId::from_uuid(rid)).await;
            }
        }

        let reason = input.reason.trim();
        if reason.len() < 3 || reason.len() > 500 {
            return Err(DomainError::Validation {
                code: "INVALID_RETURN_REASON",
                message: "Return reason must be between 3 and 500 characters".to_string(),
            });
        }
        if input.lines.is_empty() {
            return Err(DomainError::Validation {
                code: "EMPTY_RETURN_LINES",
                message: "Return request must include at least one order line".to_string(),
            });
        }
        let resolution_type = ReturnResolutionType::from_str(input.resolution_type.trim())?;

        // Lock order row & read immutable currency
        let ord_row: Option<(String,)> = sqlx::query_as(
            "SELECT trim(currency) FROM orders WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(input.order_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;
        let (currency,) = ord_row.ok_or_else(|| DomainError::NotFound {
            code: "ORDER_NOT_FOUND",
            message: format!("Order {} not found in store scope", input.order_id),
        })?;

        let return_id = ReturnId::new();
        let rma_number = format!(
            "RMA-{}",
            return_id.as_uuid().simple().to_string()[..8].to_uppercase()
        );
        let now = Utc::now();

        sqlx::query(
            r#"
            INSERT INTO returns (
                id, store_id, order_id, rma_number, status, resolution_type,
                reason, currency, idempotency_key, requested_by, version, created_at, updated_at
            ) VALUES ($1, $2, $3, $4, 'requested', $5, $6, $7, $8, $9, 1, $10, $10)
            "#,
        )
        .bind(return_id.as_uuid())
        .bind(store_uuid)
        .bind(input.order_id.as_uuid())
        .bind(&rma_number)
        .bind(resolution_type.as_str())
        .bind(reason)
        .bind(&currency)
        .bind(idempotency_key)
        .bind(actor_id.as_uuid())
        .bind(now)
        .execute(&mut **tx)
        .await?;

        let mut total_refundable_minor: i64 = 0;

        for line in &input.lines {
            let qty = i32::try_from(line.quantity).map_err(|_| DomainError::ArithmeticOverflow)?;
            if qty <= 0 {
                return Err(DomainError::Validation {
                    code: "INVALID_RETURN_QUANTITY",
                    message: "Return line quantity must be > 0".to_string(),
                });
            }

            // Read immutable financial snapshot from `order_lines`
            let ol_row: Option<(Option<Uuid>, i32, i64)> = sqlx::query_as(
                "SELECT variant_id, quantity, total_amount_minor FROM order_lines WHERE store_id = $1 AND order_id = $2 AND id = $3",
            )
            .bind(store_uuid)
            .bind(input.order_id.as_uuid())
            .bind(line.order_line_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;

            let (variant_uuid, ordered_qty, line_total_minor) =
                ol_row.ok_or_else(|| DomainError::NotFound {
                    code: "ORDER_LINE_NOT_FOUND",
                    message: format!("Order line {} not found", line.order_line_id),
                })?;

            // Exact integer pro-rata refundable amount from immutable order line snapshot
            // (includes original per-line discounts and taxes!).
            let refundable_minor = if qty == ordered_qty {
                line_total_minor
            } else {
                let numer =
                    i128::from(line_total_minor) * i128::from(qty) + (i128::from(ordered_qty) / 2);
                i64::try_from(numer / i128::from(ordered_qty))
                    .map_err(|_| DomainError::ArithmeticOverflow)?
            };
            total_refundable_minor = total_refundable_minor
                .checked_add(refundable_minor)
                .ok_or(DomainError::ArithmeticOverflow)?;

            // Resolve default return location from the fulfillment that shipped this line if not specified
            let resolved_loc = match line.location_id {
                Some(loc) => Some(loc.as_uuid()),
                None => {
                    let row: Option<(Uuid,)> = sqlx::query_as(
                        r#"
                        SELECT f.location_id
                          FROM fulfillment_lines fl
                          JOIN fulfillments f ON f.id = fl.fulfillment_id
                         WHERE fl.store_id = $1 AND fl.order_line_id = $2 AND f.status IN ('shipped', 'delivered', 'partially_fulfilled')
                         ORDER BY f.created_at DESC
                         LIMIT 1
                        "#,
                    )
                    .bind(store_uuid)
                    .bind(line.order_line_id.as_uuid())
                    .fetch_optional(&mut **tx)
                    .await?;
                    row.map(|r| r.0)
                }
            };

            let ins = sqlx::query(
                r#"
                INSERT INTO return_lines (
                    store_id, return_id, order_line_id, variant_id, location_id,
                    quantity, restock_disposition, restocked, refundable_amount_minor
                ) VALUES ($1, $2, $3, $4, $5, $6, 'pending', false, $7)
                "#,
            )
            .bind(store_uuid)
            .bind(return_id.as_uuid())
            .bind(line.order_line_id.as_uuid())
            .bind(variant_uuid)
            .bind(resolved_loc)
            .bind(qty)
            .bind(refundable_minor)
            .execute(&mut **tx)
            .await;

            if let Err(e) = ins {
                let msg = e.to_string();
                if msg.contains("RETURN_QUANTITY_EXCEEDED") {
                    return Err(DomainError::Conflict {
                        code: "RETURN_QUANTITY_EXCEEDED",
                        message: "Return quantity exceeds shipped order line quantity".to_string(),
                    });
                }
                return Err(DomainError::Database(msg));
            }
        }

        sqlx::query("UPDATE returns SET refund_amount_minor = $1 WHERE store_id = $2 AND id = $3")
            .bind(total_refundable_minor)
            .bind(store_uuid)
            .bind(return_id.as_uuid())
            .execute(&mut **tx)
            .await?;

        sqlx::query(
            "UPDATE orders SET return_status = 'return_requested', version = version + 1, updated_at = now() WHERE store_id = $1 AND id = $2 AND return_status = 'none'",
        )
        .bind(store_uuid)
        .bind(input.order_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "return.requested".to_string(),
                target_type: "return".to_string(),
                target_id: return_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "order_id": input.order_id,
                    "rma_number": rma_number,
                    "refundable_amount_minor": total_refundable_minor
                }),
            },
        )
        .await?;

        Self::load_return_request_in_tx(tx, scope, return_id).await
    }

    /// Transitions a return request through its explicit lifecycle (`Requested -> Approved ->
    /// Received -> Inspected -> Resolved | Rejected | Cancelled`).
    /// Never restocks inventory simply by transitioning to `approved` or `received`!
    pub async fn update_return_status_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        return_id: ReturnId,
        input: &UpdateReturnStatusInput,
    ) -> Result<ReturnRequest, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let row: Option<(Uuid, String, i64)> = sqlx::query_as(
            "SELECT order_id, status, version FROM returns WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(return_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (order_uuid, cur_status_str, version) = row.ok_or_else(|| DomainError::NotFound {
            code: "RETURN_NOT_FOUND",
            message: format!("Return {return_id} not found in store scope"),
        })?;

        if version != input.expected_version {
            return Err(DomainError::Conflict {
                code: "VERSION_CONFLICT",
                message: format!(
                    "Return version mismatch: expected {}, actual {version}",
                    input.expected_version
                ),
            });
        }

        let cur = ReturnStatus::from_str(&cur_status_str)?;
        let target = ReturnStatus::from_str(input.status.trim())?;
        cur.validate_transition(target)?;

        if target == ReturnStatus::Inspected || target == ReturnStatus::Resolved {
            // Ensure all return lines have an explicit disposition before marking inspected/resolved
            let (pending_lines,): (i64,) = sqlx::query_as(
                "SELECT COUNT(*) FROM return_lines WHERE store_id = $1 AND return_id = $2 AND restock_disposition = 'pending'",
            )
            .bind(store_uuid)
            .bind(return_id.as_uuid())
            .fetch_one(&mut **tx)
            .await?;
            if pending_lines > 0 {
                return Err(DomainError::Conflict {
                    code: "RETURN_LINES_NOT_INSPECTED",
                    message: format!(
                        "Cannot transition return to '{}': {pending_lines} lines still have pending disposition",
                        target.as_str()
                    ),
                });
            }
        }

        sqlx::query(
            r#"
            UPDATE returns
               SET status = $1,
                   approved_by = CASE WHEN $1 = 'approved' THEN $2 ELSE approved_by END,
                   approved_at = CASE WHEN $1 = 'approved' THEN COALESCE(approved_at, now()) ELSE approved_at END,
                   received_at = CASE WHEN $1 = 'received' THEN COALESCE(received_at, now()) ELSE received_at END,
                   inspected_at = CASE WHEN $1 = 'inspected' THEN COALESCE(inspected_at, now()) ELSE inspected_at END,
                   resolved_at = CASE WHEN $1 = 'resolved' THEN COALESCE(resolved_at, now()) ELSE resolved_at END,
                   version = version + 1,
                   updated_at = now()
             WHERE store_id = $3 AND id = $4
            "#,
        )
        .bind(target.as_str())
        .bind(actor_id.as_uuid())
        .bind(store_uuid)
        .bind(return_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        // Synchronize orders.return_status (`none`, `requested`, `partially_returned`, `returned`)
        if target == ReturnStatus::Resolved {
            let (total_ordered, total_returned): (i64, i64) = sqlx::query_as(
                r#"
                SELECT
                    COALESCE((SELECT SUM(quantity) FROM order_lines WHERE store_id = $1 AND order_id = $2), 0)::bigint,
                    COALESCE((
                        SELECT SUM(rl.quantity)
                          FROM return_lines rl
                          JOIN returns r ON r.id = rl.return_id
                         WHERE r.store_id = $1 AND r.order_id = $2 AND r.status IN ('resolved', 'completed')
                    ), 0)::bigint
                "#,
            )
            .bind(store_uuid)
            .bind(order_uuid)
            .fetch_one(&mut **tx)
            .await?;

            let ord_ret_status = if total_returned >= total_ordered && total_ordered > 0 {
                "returned"
            } else {
                "partially_returned"
            };
            sqlx::query(
                "UPDATE orders SET return_status = $1, version = version + 1, updated_at = now() WHERE store_id = $2 AND id = $3",
            )
            .bind(ord_ret_status)
            .bind(store_uuid)
            .bind(order_uuid)
            .execute(&mut **tx)
            .await?;
        }

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "return.status_updated".to_string(),
                target_type: "return".to_string(),
                target_id: return_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "from": cur.as_str(),
                    "to": target.as_str()
                }),
            },
        )
        .await?;

        Self::load_return_request_in_tx(tx, scope, return_id).await
    }

    /// Inspects a physically received return line, recording item condition & disposition
    /// (`restock`, `quarantine`, `damaged`, `scrap`, `other`).
    /// Rejects inspection if the return has not yet been physically `received`!
    pub async fn inspect_return_line_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        return_id: ReturnId,
        input: &InspectReturnLineInput,
    ) -> Result<ReturnRequest, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let row: Option<(String,)> =
            sqlx::query_as("SELECT status FROM returns WHERE store_id = $1 AND id = $2 FOR UPDATE")
                .bind(store_uuid)
                .bind(return_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await?;

        let (ret_status_str,) = row.ok_or_else(|| DomainError::NotFound {
            code: "RETURN_NOT_FOUND",
            message: format!("Return {return_id} not found in store scope"),
        })?;
        let ret_status = ReturnStatus::from_str(&ret_status_str)?;
        if !matches!(ret_status, ReturnStatus::Received | ReturnStatus::Inspected) {
            return Err(DomainError::Conflict {
                code: "RETURN_NOT_RECEIVED_FOR_INSPECTION",
                message: format!(
                    "Cannot inspect return line while return is in '{ret_status_str}' status; return must be 'received' first"
                ),
            });
        }

        let condition = ItemCondition::from_str(input.item_condition.trim())?;
        let disposition = ReturnDisposition::from_str(input.disposition.trim())?;
        if disposition == ReturnDisposition::Pending {
            return Err(DomainError::Validation {
                code: "INVALID_RETURN_DISPOSITION",
                message: "Inspection disposition cannot be 'pending'".to_string(),
            });
        }

        let updated = sqlx::query(
            r#"
            UPDATE return_lines
               SET item_condition = $1,
                   restock_disposition = $2,
                   location_id = COALESCE($3, location_id),
                   inspected_by = $4,
                   inspected_at = now(),
                   inspection_note = $5
             WHERE store_id = $6 AND return_id = $7 AND id = $8
            "#,
        )
        .bind(condition.as_str())
        .bind(disposition.as_str())
        .bind(input.location_id.map(LocationId::as_uuid))
        .bind(actor_id.as_uuid())
        .bind(&input.inspection_note)
        .bind(store_uuid)
        .bind(return_id.as_uuid())
        .bind(input.return_line_id)
        .execute(&mut **tx)
        .await?;

        if updated.rows_affected() == 0 {
            return Err(DomainError::NotFound {
                code: "RETURN_LINE_NOT_FOUND",
                message: format!(
                    "Return line {} not found on return {return_id}",
                    input.return_line_id
                ),
            });
        }

        if input.execute_restock && disposition.increases_sellable_stock() {
            Self::restock_return_line_in_tx(
                tx,
                scope,
                actor_id,
                request_id,
                return_id,
                input.return_line_id,
            )
            .await?;
        } else if !disposition.increases_sellable_stock() {
            // Track non-sellable dispositions (quarantine / damaged / scrap) in audit trail
            // WITHOUT increasing on_hand or sellable available_to_sell!
            PgAuditRepository::record_in_tx(
                tx,
                &NewAuditEvent {
                    store_id: Some(scope.store_id()),
                    actor_type: AuditActorType::Staff,
                    actor_id: actor_id.to_string(),
                    action: "return.line_non_sellable_disposition".to_string(),
                    target_type: "return_line".to_string(),
                    target_id: input.return_line_id.to_string(),
                    request_id,
                    ip_hash: None,
                    metadata: serde_json::json!({
                        "return_id": return_id,
                        "condition": condition.as_str(),
                        "disposition": disposition.as_str(),
                        "sellable_stock_increased": false
                    }),
                },
            )
            .await?;
        }

        // Auto-advance return status to `inspected` once all return lines have been inspected
        let (pending_lines,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM return_lines WHERE store_id = $1 AND return_id = $2 AND restock_disposition = 'pending'",
        )
        .bind(store_uuid)
        .bind(return_id.as_uuid())
        .fetch_one(&mut **tx)
        .await?;

        if pending_lines == 0 && ret_status == ReturnStatus::Received {
            sqlx::query(
                "UPDATE returns SET status = 'inspected', inspected_at = COALESCE(inspected_at, now()), version = version + 1, updated_at = now() WHERE store_id = $1 AND id = $2",
            )
            .bind(store_uuid)
            .bind(return_id.as_uuid())
            .execute(&mut **tx)
            .await?;
        }

        Self::load_return_request_in_tx(tx, scope, return_id).await
    }

    /// Idempotently restocks an inspected return line whose disposition is `'restock'`.
    /// - Rejects if not yet physically received/inspected.
    /// - Rejects if disposition is NOT `'restock'` (e.g., damaged/quarantine/scrap CANNOT become sellable!).
    /// - Idempotent: calling twice on the same `return_line_id` will NEVER increment `on_hand` twice!
    pub async fn restock_return_line_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        return_id: ReturnId,
        return_line_id: Uuid,
    ) -> Result<Option<MovementId>, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let ret_row: Option<(Uuid, String)> = sqlx::query_as(
            "SELECT order_id, status FROM returns WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(return_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;
        let (order_uuid, ret_status_str) = ret_row.ok_or_else(|| DomainError::NotFound {
            code: "RETURN_NOT_FOUND",
            message: format!("Return {return_id} not found in store scope"),
        })?;
        let ret_status = ReturnStatus::from_str(&ret_status_str)?;
        if !matches!(
            ret_status,
            ReturnStatus::Received | ReturnStatus::Inspected | ReturnStatus::Resolved
        ) {
            return Err(DomainError::Conflict {
                code: "RETURN_NOT_RECEIVED_FOR_RESTOCK",
                message: format!(
                    "Cannot restock return line while return is in '{ret_status_str}' status"
                ),
            });
        }

        type RlLock = (Option<Uuid>, Option<Uuid>, i32, String, bool, Option<Uuid>);
        let rl_row: Option<RlLock> = sqlx::query_as(
            r#"
            SELECT variant_id, location_id, quantity, restock_disposition, restocked, restock_movement_id
              FROM return_lines
             WHERE store_id = $1 AND return_id = $2 AND id = $3
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(return_id.as_uuid())
        .bind(return_line_id)
        .fetch_optional(&mut **tx)
        .await?;

        let (variant_opt, loc_opt, qty, disp_str, already_restocked, existing_mov_id) = rl_row
            .ok_or_else(|| DomainError::NotFound {
                code: "RETURN_LINE_NOT_FOUND",
                message: format!("Return line {return_line_id} not found on return {return_id}"),
            })?;

        if already_restocked {
            return Ok(existing_mov_id.map(MovementId::from_uuid));
        }

        let disp = ReturnDisposition::from_str(&disp_str)?;
        if !disp.increases_sellable_stock() {
            return Err(DomainError::Conflict {
                code: "RETURN_LINE_NOT_RESTOCKABLE",
                message: format!(
                    "Return line disposition is '{disp_str}'; only 'restock' lines can increase sellable inventory"
                ),
            });
        }

        let Some(variant_uuid) = variant_opt else {
            return Ok(None);
        };
        let loc_uuid = match loc_opt {
            Some(l) => l,
            None => {
                let row: Option<(Uuid,)> = sqlx::query_as(
                    "SELECT id FROM inventory_locations WHERE store_id = $1 AND active = true ORDER BY priority ASC, id ASC LIMIT 1",
                )
                .bind(store_uuid)
                .fetch_optional(&mut **tx)
                .await?;
                row.ok_or_else(|| DomainError::NotFound {
                    code: "INVENTORY_LOCATION_NOT_FOUND",
                    message: "No active location configured for restock".to_string(),
                })?
                .0
            }
        };

        let bal_row: Option<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM inventory_balances WHERE store_id = $1 AND variant_id = $2 AND location_id = $3 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(variant_uuid)
        .bind(loc_uuid)
        .fetch_optional(&mut **tx)
        .await?;

        let bal_uuid = match bal_row {
            Some((id,)) => id,
            None => {
                let created = Self::ensure_stock_level_in_tx(
                    tx,
                    scope,
                    VariantId::from_uuid(variant_uuid),
                    LocationId::from_uuid(loc_uuid),
                    0,
                    false,
                )
                .await?;
                created.id.as_uuid()
            }
        };

        let mov_idem = format!("return_restock:{return_line_id}");
        let movement_id = Uuid::new_v4();

        // Increment on_hand atomically
        sqlx::query(
            r#"
            UPDATE inventory_balances
               SET on_hand = on_hand + $1,
                   version = version + 1,
                   updated_at = now()
             WHERE id = $2 AND store_id = $3
            "#,
        )
        .bind(i64::from(qty))
        .bind(bal_uuid)
        .bind(store_uuid)
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO inventory_movements (
                id, store_id, balance_id, variant_id, location_id,
                movement_type, quantity_delta, reference_type, reference_id,
                actor_id, order_id, return_id, reason_code, idempotency_key, reason
            ) VALUES ($1, $2, $3, $4, $5, 'return_restock', $6, 'return_line', $7, $8, $9, $10, 'return_inspected_restock', $11, 'Inspected return restocked')
            "#,
        )
        .bind(movement_id)
        .bind(store_uuid)
        .bind(bal_uuid)
        .bind(variant_uuid)
        .bind(loc_uuid)
        .bind(i64::from(qty))
        .bind(return_line_id)
        .bind(actor_id.as_uuid())
        .bind(order_uuid)
        .bind(return_id.as_uuid())
        .bind(&mov_idem)
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            r#"
            UPDATE return_lines
               SET restocked = true,
                   restocked_at = now(),
                   restock_movement_id = $1
             WHERE store_id = $2 AND id = $3
            "#,
        )
        .bind(movement_id)
        .bind(store_uuid)
        .bind(return_line_id)
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO outbox_events (
                id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
            ) VALUES ($1, $2, 'inventory.return_restocked.v1', 'return', $3, $4, 10)
            "#,
        )
        .bind(OutboxEventId::new().as_uuid())
        .bind(store_uuid)
        .bind(return_id.as_uuid())
        .bind(serde_json::json!({
            "return_id": return_id,
            "return_line_id": return_line_id,
            "variant_id": variant_uuid,
            "location_id": loc_uuid,
            "quantity": qty,
            "movement_id": movement_id
        }))
        .execute(&mut **tx)
        .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "return.line_restocked".to_string(),
                target_type: "return_line".to_string(),
                target_id: return_line_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "return_id": return_id,
                    "variant_id": variant_uuid,
                    "location_id": loc_uuid,
                    "quantity": qty,
                    "movement_id": movement_id
                }),
            },
        )
        .await?;

        Ok(Some(MovementId::from_uuid(movement_id)))
    }

    pub async fn get_return_request(
        pool: &PgPool,
        scope: StoreScopeGuard,
        return_id: ReturnId,
    ) -> Result<ReturnRequest, DomainError> {
        let mut tx = pool.begin().await?;
        let res = Self::load_return_request_in_tx(&mut tx, scope, return_id).await?;
        tx.commit().await?;
        Ok(res)
    }

    pub async fn list_return_requests(
        pool: &PgPool,
        scope: StoreScopeGuard,
        order_id: Option<OrderId>,
        status: Option<&str>,
    ) -> Result<Vec<ReturnRequest>, DomainError> {
        Self::list_return_requests_bounded(pool, scope, order_id, status, 100).await
    }

    pub async fn list_return_requests_bounded(
        pool: &PgPool,
        scope: StoreScopeGuard,
        order_id: Option<OrderId>,
        status: Option<&str>,
        limit: i64,
    ) -> Result<Vec<ReturnRequest>, DomainError> {
        let ids: Vec<(Uuid,)> = sqlx::query_as(
            r#"
            SELECT id FROM returns
             WHERE store_id = $1
               AND ($2::uuid IS NULL OR order_id = $2)
               AND ($3::text IS NULL OR status = $3)
             ORDER BY created_at DESC, id DESC
             LIMIT $4
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(order_id.map(OrderId::as_uuid))
        .bind(status)
        .bind(limit.clamp(1, 100))
        .fetch_all(pool)
        .await?;

        let mut out = Vec::with_capacity(ids.len());
        for (rid,) in ids {
            out.push(Self::get_return_request(pool, scope, ReturnId::from_uuid(rid)).await?);
        }
        Ok(out)
    }

    // =========================================================================
    // INTERNAL LOADERS
    // =========================================================================

    pub(crate) async fn load_fulfillment_order_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        fulfillment_id: FulfillmentId,
    ) -> Result<FulfillmentOrder, DomainError> {
        type FRow = (
            Uuid,
            Uuid,
            Uuid,
            String,
            i64,
            Option<String>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            DateTime<Utc>,
            DateTime<Utc>,
        );
        let row: Option<FRow> = sqlx::query_as(
            r#"
            SELECT id, order_id, location_id, status, version, notes,
                   shipped_at, delivered_at, cancelled_at, created_at, updated_at
              FROM fulfillments
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(fulfillment_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (
            id,
            order_id,
            loc_id,
            status_str,
            version,
            notes,
            shipped_at,
            delivered_at,
            cancelled_at,
            created_at,
            updated_at,
        ) = row.ok_or_else(|| DomainError::NotFound {
            code: "FULFILLMENT_NOT_FOUND",
            message: format!("Fulfillment {fulfillment_id} not found in store scope"),
        })?;

        type FlRow = (Uuid, Uuid, Option<Uuid>, i32, i32, i32, i32);
        let line_rows: Vec<FlRow> = sqlx::query_as(
            r#"
            SELECT id, order_line_id, variant_id, ordered_quantity,
                   CASE WHEN allocated_quantity > 0 THEN allocated_quantity ELSE quantity END,
                   fulfilled_quantity, cancelled_quantity
              FROM fulfillment_lines
             WHERE store_id = $1 AND fulfillment_id = $2
             ORDER BY created_at ASC, id ASC
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(fulfillment_id.as_uuid())
        .fetch_all(&mut **tx)
        .await?;

        let lines = line_rows
            .into_iter()
            .map(
                |(lid, ol_id, var_id, ord_q, alloc_q, ful_q, canc_q)| FulfillmentLine {
                    id: lid,
                    fulfillment_id,
                    order_line_id: OrderLineId::from_uuid(ol_id),
                    variant_id: var_id.map(VariantId::from_uuid),
                    ordered_quantity: ord_q,
                    allocated_quantity: alloc_q,
                    fulfilled_quantity: ful_q,
                    cancelled_quantity: canc_q,
                },
            )
            .collect();

        let ship_ids: Vec<(Uuid,)> = sqlx::query_as(
            "SELECT id FROM shipments WHERE store_id = $1 AND fulfillment_id = $2 ORDER BY dispatched_at ASC, id ASC",
        )
        .bind(scope.store_id().as_uuid())
        .bind(fulfillment_id.as_uuid())
        .fetch_all(&mut **tx)
        .await?;

        let mut shipments = Vec::with_capacity(ship_ids.len());
        for (sid,) in ship_ids {
            shipments.push(Self::load_shipment_in_tx(tx, scope, ShipmentId::from_uuid(sid)).await?);
        }

        Ok(FulfillmentOrder {
            id: FulfillmentId::from_uuid(id),
            store_id: scope.store_id(),
            order_id: OrderId::from_uuid(order_id),
            location_id: LocationId::from_uuid(loc_id),
            status: FulfillmentStatus::from_str(&status_str)?,
            version,
            notes,
            shipped_at,
            delivered_at,
            cancelled_at,
            created_at,
            updated_at,
            lines,
            shipments,
        })
    }

    pub(crate) async fn load_shipment_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        shipment_id: ShipmentId,
    ) -> Result<Shipment, DomainError> {
        type SRow = (
            Uuid,
            Uuid,
            String,
            String,
            Option<String>,
            String,
            bool,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            i64,
        );
        let row: Option<SRow> = sqlx::query_as(
            r#"
            SELECT id, fulfillment_id, carrier, tracking_number, tracking_url,
                   status, stock_deducted, shipped_at, delivered_at, version
              FROM shipments
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(shipment_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (
            id,
            ful_id,
            carrier,
            tracking_number,
            tracking_url,
            status_str,
            stock_deducted,
            shipped_at,
            delivered_at,
            version,
        ) = row.ok_or_else(|| DomainError::NotFound {
            code: "SHIPMENT_NOT_FOUND",
            message: format!("Shipment {shipment_id} not found in store scope"),
        })?;

        let line_rows: Vec<(Uuid, Uuid, Uuid, Option<Uuid>, i32)> = sqlx::query_as(
            r#"
            SELECT id, fulfillment_line_id, order_line_id, variant_id, quantity
              FROM shipment_lines
             WHERE store_id = $1 AND shipment_id = $2
             ORDER BY created_at ASC, id ASC
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(shipment_id.as_uuid())
        .fetch_all(&mut **tx)
        .await?;

        let lines = line_rows
            .into_iter()
            .map(|(lid, fl_id, ol_id, var_id, qty)| ShipmentLine {
                id: lid,
                shipment_id,
                fulfillment_line_id: fl_id,
                order_line_id: OrderLineId::from_uuid(ol_id),
                variant_id: var_id.map(VariantId::from_uuid),
                quantity: qty,
            })
            .collect();

        Ok(Shipment {
            id: ShipmentId::from_uuid(id),
            store_id: scope.store_id(),
            fulfillment_id: FulfillmentId::from_uuid(ful_id),
            carrier,
            tracking_number,
            tracking_url,
            status: ShipmentStatus::from_str(&status_str)?,
            stock_deducted,
            shipped_at,
            delivered_at,
            version,
            lines,
        })
    }

    pub(crate) async fn load_return_request_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        return_id: ReturnId,
    ) -> Result<ReturnRequest, DomainError> {
        struct DbReturnRow {
            id: Uuid,
            order_id: Uuid,
            rma_number: String,
            status: String,
            resolution_type: String,
            reason: String,
            refund_id: Option<Uuid>,
            refund_amount_minor: Option<i64>,
            currency: Option<String>,
            requested_by: Option<Uuid>,
            approved_by: Option<Uuid>,
            approved_at: Option<DateTime<Utc>>,
            received_at: Option<DateTime<Utc>>,
            inspected_at: Option<DateTime<Utc>>,
            resolved_at: Option<DateTime<Utc>>,
            version: i64,
            created_at: DateTime<Utc>,
            updated_at: DateTime<Utc>,
        }

        impl<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> for DbReturnRow {
            fn from_row(row: &'r sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
                use sqlx::Row;
                Ok(Self {
                    id: row.try_get("id")?,
                    order_id: row.try_get("order_id")?,
                    rma_number: row.try_get("rma_number")?,
                    status: row.try_get("status")?,
                    resolution_type: row.try_get("resolution_type")?,
                    reason: row.try_get("reason")?,
                    refund_id: row.try_get("refund_id")?,
                    refund_amount_minor: row.try_get("refund_amount_minor")?,
                    currency: row.try_get("currency")?,
                    requested_by: row.try_get("requested_by")?,
                    approved_by: row.try_get("approved_by")?,
                    approved_at: row.try_get("approved_at")?,
                    received_at: row.try_get("received_at")?,
                    inspected_at: row.try_get("inspected_at")?,
                    resolved_at: row.try_get("resolved_at")?,
                    version: row.try_get("version")?,
                    created_at: row.try_get("created_at")?,
                    updated_at: row.try_get("updated_at")?,
                })
            }
        }

        let row: Option<DbReturnRow> = sqlx::query_as(
            r#"
            SELECT id, order_id, rma_number, status, resolution_type, reason,
                   refund_id, refund_amount_minor, trim(currency) AS currency,
                   requested_by, approved_by, approved_at, received_at, inspected_at, resolved_at,
                   version, created_at, updated_at
              FROM returns
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(return_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let r = row.ok_or_else(|| DomainError::NotFound {
            code: "RETURN_NOT_FOUND",
            message: format!("Return {return_id} not found in store scope"),
        })?;

        type RlRow = (
            Uuid,
            Uuid,
            Option<Uuid>,
            Option<Uuid>,
            i32,
            Option<String>,
            String,
            Option<Uuid>,
            Option<DateTime<Utc>>,
            Option<String>,
            bool,
            Option<DateTime<Utc>>,
            Option<Uuid>,
            i64,
        );
        let line_rows: Vec<RlRow> = sqlx::query_as(
            r#"
            SELECT id, order_line_id, variant_id, location_id, quantity,
                   item_condition, restock_disposition, inspected_by, inspected_at,
                   inspection_note, restocked, restocked_at, restock_movement_id,
                   refundable_amount_minor
              FROM return_lines
             WHERE store_id = $1 AND return_id = $2
             ORDER BY created_at ASC, id ASC
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(return_id.as_uuid())
        .fetch_all(&mut **tx)
        .await?;

        let mut lines = Vec::with_capacity(line_rows.len());
        for (
            lid,
            ol_id,
            var_id,
            loc_id,
            qty,
            cond_opt,
            disp_str,
            insp_by,
            insp_at,
            insp_note,
            restocked,
            restocked_at,
            restock_mov,
            ref_minor,
        ) in line_rows
        {
            let item_condition = cond_opt
                .as_deref()
                .map(ItemCondition::from_str)
                .transpose()?;
            lines.push(ReturnLine {
                id: lid,
                return_id,
                order_line_id: OrderLineId::from_uuid(ol_id),
                variant_id: var_id.map(VariantId::from_uuid),
                location_id: loc_id.map(LocationId::from_uuid),
                quantity: qty,
                item_condition,
                disposition: ReturnDisposition::from_str(&disp_str)?,
                inspected_by: insp_by.map(UserId::from_uuid),
                inspected_at: insp_at,
                inspection_note: insp_note,
                restocked,
                restocked_at,
                restock_movement_id: restock_mov.map(MovementId::from_uuid),
                refundable_amount_minor: ref_minor,
            });
        }

        Ok(ReturnRequest {
            id: ReturnId::from_uuid(r.id),
            store_id: scope.store_id(),
            order_id: OrderId::from_uuid(r.order_id),
            rma_number: r.rma_number,
            status: ReturnStatus::from_str(&r.status)?,
            resolution_type: ReturnResolutionType::from_str(&r.resolution_type)?,
            reason: r.reason,
            refund_id: r.refund_id.map(RefundId::from_uuid),
            refund_amount_minor: r.refund_amount_minor,
            currency: r.currency,
            requested_by: r.requested_by.map(UserId::from_uuid),
            approved_by: r.approved_by.map(UserId::from_uuid),
            approved_at: r.approved_at,
            received_at: r.received_at,
            inspected_at: r.inspected_at,
            resolved_at: r.resolved_at,
            version: r.version,
            created_at: r.created_at,
            updated_at: r.updated_at,
            lines,
        })
    }
}
