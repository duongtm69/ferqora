//! `ferqora-orders` — Layer 3 (`L3`) orders, immutable placement snapshots, orthogonal state dimensions,
//! guarded order cancellation, and fulfillments.
//!
//! Ownership (`docs/02-architecture.md` & `docs/09-state-machines.md`):
//! - Tables: `orders`, `order_lines`, `order_tax_lines`, `order_shipping_lines`, `order_discounts`, `order_addresses`, `order_status_events`, `order_adjustments`, `fulfillments`, `fulfillment_lines`, `shipments`, `returns`, `return_lines`
//! - Allowed internal crate dependencies: `L0`, `L1`, `ferqora-inventory`, `ferqora-payment`, `ferqora-shipping`, `ferqora-tax`, `ferqora-promotion`, `ferqora-customer`, `ferqora-extension`

pub mod pos;
pub mod quotes;
pub use pos::*;
pub use quotes::*;

use std::{collections::HashMap, str::FromStr};

use chrono::{DateTime, Utc};
use ferqora_foundation::{
    CurrencyCode, CursorPage, DomainError, FulfillmentId, LocationId, Money,
    OrderFulfillmentStatus, OrderId, OrderLineId, OrderState, OutboxEventId, PaginationLimit,
    PaymentIntentId, RequestId, ReturnId, StoreId, UserId, VariantId,
};
use ferqora_inventory::{
    CreateFulfillmentOrderInput, CreateFulfillmentOrderLineInput, CreateShipmentInput,
    PgInventoryRepository,
};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_payment::{PgPaymentRepository, RefundView};
use ferqora_promotion::PgPromotionRepository;
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrderLineSnapshotView {
    pub id: OrderLineId,
    pub variant_id: Option<VariantId>,
    pub sku_snapshot: String,
    pub name_snapshot: String,
    pub quantity: u32,
    pub unit_amount: Money,
    pub subtotal_amount: Money,
    pub discount_amount: Money,
    pub tax_amount: Money,
    pub total_amount: Money,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrderSnapshotView {
    pub id: OrderId,
    pub store_id: StoreId,
    pub order_number: String,
    pub customer_email: String,
    pub order_status: String,
    pub payment_status: String,
    pub fulfillment_status: String,
    pub return_status: String,
    pub subtotal: Money,
    pub discount_total: Money,
    pub shipping_total: Money,
    pub tax_total: Money,
    pub total: Money,
    pub lines: Vec<OrderLineSnapshotView>,
    pub placed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateFulfillmentLineInput {
    pub order_line_id: OrderLineId,
    pub quantity: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateFulfillmentInput {
    pub location_id: LocationId,
    pub carrier: Option<String>,
    pub tracking_number: Option<String>,
    pub tracking_url: Option<String>,
    pub lines: Vec<CreateFulfillmentLineInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FulfillmentView {
    pub id: FulfillmentId,
    pub order_id: OrderId,
    pub location_id: LocationId,
    pub status: String,
    pub carrier: Option<String>,
    pub tracking_number: Option<String>,
    pub created_at: DateTime<Utc>,
}

fn parse_order_state(s: &str) -> Result<OrderState, DomainError> {
    match s {
        "draft" => Ok(OrderState::Draft),
        "placed" => Ok(OrderState::Placed),
        "confirmed" => Ok(OrderState::Confirmed),
        "completed" => Ok(OrderState::Completed),
        "cancelled" => Ok(OrderState::Cancelled),
        other => Err(DomainError::Validation {
            code: "INVALID_ORDER_STATE",
            message: format!("Unknown order_status '{other}'"),
        }),
    }
}

fn parse_fulfillment_status(s: &str) -> Result<OrderFulfillmentStatus, DomainError> {
    match s {
        "unfulfilled" => Ok(OrderFulfillmentStatus::Unfulfilled),
        "partially_fulfilled" => Ok(OrderFulfillmentStatus::PartiallyFulfilled),
        "fulfilled" => Ok(OrderFulfillmentStatus::Fulfilled),
        "cancelled" => Ok(OrderFulfillmentStatus::Cancelled),
        other => Err(DomainError::Validation {
            code: "INVALID_FULFILLMENT_STATUS",
            message: format!("Unknown fulfillment_status '{other}'"),
        }),
    }
}

pub struct PgOrderRepository;

impl PgOrderRepository {
    pub async fn get_order_by_id(
        pool: &PgPool,
        scope: StoreScopeGuard,
        order_id: OrderId,
    ) -> Result<OrderSnapshotView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type OrderRowTuple = (
            Uuid,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            i64,
            i64,
            i64,
            i64,
            i64,
            DateTime<Utc>,
        );
        let row: Option<OrderRowTuple> = sqlx::query_as(
            r#"
            SELECT id, order_number, customer_email, order_status, payment_status,
                   fulfillment_status, return_status, trim(currency),
                   subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor, placed_at
              FROM orders
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .fetch_optional(pool)
        .await?;

        let (
            _,
            order_number,
            customer_email,
            order_status,
            payment_status,
            fulfillment_status,
            return_status,
            curr_str,
            sub_m,
            disc_m,
            ship_m,
            tax_m,
            tot_m,
            placed_at,
        ) = row.ok_or_else(|| DomainError::NotFound {
            code: "ORDER_NOT_FOUND",
            message: format!("Order {order_id} not found in store scope"),
        })?;

        let currency = CurrencyCode::from_str(&curr_str)?;
        let lines =
            Self::load_lines_for_order(pool, store_uuid, order_id.as_uuid(), currency).await?;

        Ok(OrderSnapshotView {
            id: order_id,
            store_id: scope.store_id(),
            order_number,
            customer_email,
            order_status,
            payment_status,
            fulfillment_status,
            return_status,
            subtotal: Money::new(sub_m, currency)?,
            discount_total: Money::new(disc_m, currency)?,
            shipping_total: Money::new(ship_m, currency)?,
            tax_total: Money::new(tax_m, currency)?,
            total: Money::new(tot_m, currency)?,
            lines,
            placed_at,
        })
    }

    /// Retrieves a single order snapshot for a guest customer using the store-scoped
    /// `order_number` and the raw 256-bit single-order lookup token (compared via SHA-256 digest).
    pub async fn lookup_guest_order(
        pool: &PgPool,
        scope: StoreScopeGuard,
        order_number: &str,
        raw_token: &str,
    ) -> Result<OrderSnapshotView, DomainError> {
        let ord_num = order_number.trim();
        let token = raw_token.trim();
        if ord_num.is_empty() || ord_num.len() > 64 {
            return Err(DomainError::Validation {
                code: "INVALID_ORDER_NUMBER",
                message: "order_number must be between 1 and 64 characters".to_string(),
            });
        }
        if token.len() < 32 || token.len() > 256 {
            return Err(DomainError::Validation {
                code: "INVALID_LOOKUP_TOKEN",
                message: "Guest lookup token must be at least 32 characters".to_string(),
            });
        }
        let token_sha256 = hex::encode(Sha256::digest(token.as_bytes()));
        let row: Option<(Uuid,)> = sqlx::query_as(
            r#"
            SELECT id
              FROM orders
             WHERE store_id = $1
               AND order_number = $2
               AND guest_lookup_token_sha256 = $3
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(ord_num)
        .bind(&token_sha256)
        .fetch_optional(pool)
        .await?;

        let (order_uuid,) = row.ok_or_else(|| DomainError::NotFound {
            code: "ORDER_NOT_FOUND",
            message: "Order not found for supplied order_number and lookup token".to_string(),
        })?;

        Self::get_order_by_id(pool, scope, OrderId::from_uuid(order_uuid)).await
    }

    pub async fn list_orders(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: PaginationLimit,
    ) -> Result<CursorPage<OrderSnapshotView>, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type OrderRowTuple = (
            Uuid,
            String,
            String,
            String,
            String,
            String,
            String,
            String,
            i64,
            i64,
            i64,
            i64,
            i64,
            DateTime<Utc>,
        );
        let rows: Vec<OrderRowTuple> = sqlx::query_as(
            r#"
            SELECT id, order_number, customer_email, order_status, payment_status,
                   fulfillment_status, return_status, trim(currency),
                   subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor, placed_at
              FROM orders
             WHERE store_id = $1
             ORDER BY placed_at DESC, id DESC
             LIMIT $2
            "#,
        )
        .bind(store_uuid)
        .bind(limit.get())
        .fetch_all(pool)
        .await?;

        if rows.is_empty() {
            return Ok(CursorPage {
                items: Vec::new(),
                next_cursor: None,
            });
        }

        let order_uuids: Vec<Uuid> = rows.iter().map(|r| r.0).collect();
        let mut currency_by_order: HashMap<Uuid, CurrencyCode> = HashMap::with_capacity(rows.len());
        for r in &rows {
            currency_by_order.insert(r.0, CurrencyCode::from_str(&r.7)?);
        }

        type BatchOrderLineTuple = (
            Uuid,
            Uuid,
            Option<Uuid>,
            String,
            String,
            i32,
            i64,
            i64,
            i64,
            i64,
            i64,
        );
        let line_rows: Vec<BatchOrderLineTuple> = sqlx::query_as(
            r#"
            SELECT order_id, id, variant_id, sku_snapshot, name_snapshot, quantity,
                   unit_amount_minor, subtotal_amount_minor, discount_amount_minor,
                   tax_amount_minor, total_amount_minor
              FROM order_lines
             WHERE store_id = $1 AND order_id = ANY($2)
             ORDER BY order_id ASC, created_at ASC, id ASC
            "#,
        )
        .bind(store_uuid)
        .bind(&order_uuids)
        .fetch_all(pool)
        .await?;

        let mut lines_by_order: HashMap<Uuid, Vec<OrderLineSnapshotView>> =
            HashMap::with_capacity(rows.len());
        for (ord_id, id, var_id, sku, name, qty_i32, unit_m, sub_m, disc_m, tax_m, tot_m) in
            line_rows
        {
            let currency = currency_by_order
                .get(&ord_id)
                .copied()
                .unwrap_or(CurrencyCode::USD);
            lines_by_order
                .entry(ord_id)
                .or_default()
                .push(OrderLineSnapshotView {
                    id: OrderLineId::from_uuid(id),
                    variant_id: var_id.map(VariantId::from_uuid),
                    sku_snapshot: sku,
                    name_snapshot: name,
                    quantity: u32::try_from(qty_i32).unwrap_or(1),
                    unit_amount: Money::new(unit_m, currency)?,
                    subtotal_amount: Money::new(sub_m, currency)?,
                    discount_amount: Money::new(disc_m, currency)?,
                    tax_amount: Money::new(tax_m, currency)?,
                    total_amount: Money::new(tot_m, currency)?,
                });
        }

        let mut items = Vec::with_capacity(rows.len());
        for (
            oid,
            order_number,
            customer_email,
            order_status,
            payment_status,
            fulfillment_status,
            return_status,
            curr_str,
            sub_m,
            disc_m,
            ship_m,
            tax_m,
            tot_m,
            placed_at,
        ) in rows
        {
            let currency = CurrencyCode::from_str(&curr_str)?;
            let lines = lines_by_order.remove(&oid).unwrap_or_default();
            items.push(OrderSnapshotView {
                id: OrderId::from_uuid(oid),
                store_id: scope.store_id(),
                order_number,
                customer_email,
                order_status,
                payment_status,
                fulfillment_status,
                return_status,
                subtotal: Money::new(sub_m, currency)?,
                discount_total: Money::new(disc_m, currency)?,
                shipping_total: Money::new(ship_m, currency)?,
                tax_total: Money::new(tax_m, currency)?,
                total: Money::new(tot_m, currency)?,
                lines,
                placed_at,
            });
        }

        Ok(CursorPage {
            items,
            next_cursor: None,
        })
    }

    /// Cancels an unshipped order inside `tx`, enforcing `OrderState::transition_to(Cancelled, fulfillment_status)`,
    /// releasing inventory reservations, voiding unpaid payment intents, and recording audit + outbox events.
    pub async fn cancel_order_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        order_id: OrderId,
        reason: &str,
    ) -> Result<(), DomainError> {
        let reason_trimmed = reason.trim();
        if reason_trimmed.len() < 3 || reason_trimmed.len() > 500 {
            return Err(DomainError::Validation {
                code: "INVALID_CANCELLATION_REASON",
                message: "Cancellation reason must be between 3 and 500 characters".to_string(),
            });
        }

        let store_uuid = scope.store_id().as_uuid();
        let row: Option<(String, String, String)> = sqlx::query_as(
            r#"
            SELECT order_status, payment_status, fulfillment_status
              FROM orders
             WHERE store_id = $1 AND id = $2
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (ord_status_str, pay_status_str, ful_status_str) =
            row.ok_or_else(|| DomainError::NotFound {
                code: "ORDER_NOT_FOUND",
                message: format!("Order {order_id} not found in store scope"),
            })?;

        if ord_status_str == "cancelled" {
            return Ok(());
        }

        let cur_ord_state = parse_order_state(&ord_status_str)?;
        let cur_ful_state = parse_fulfillment_status(&ful_status_str)?;
        let _ = cur_ord_state.transition_to(OrderState::Cancelled, cur_ful_state)?;

        // Release any held or committed reservations
        PgInventoryRepository::release_reservations_for_order_in_tx(
            tx,
            scope,
            order_id,
            "order_cancelled",
        )
        .await?;

        // Release any reserved or committed coupon redemptions for this unshipped order
        PgPromotionRepository::release_redemptions_for_order_in_tx(
            tx,
            scope,
            order_id,
            "order_cancelled",
            true,
        )
        .await?;

        // Cancel any non-captured payment intents
        sqlx::query(
            r#"
            UPDATE payment_intents
               SET status = 'cancelled',
                   version = version + 1,
                   updated_at = now()
             WHERE store_id = $1 AND order_id = $2
               AND status IN ('created', 'requires_action', 'processing', 'authorized')
            "#,
        )
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        let new_pay_status = if matches!(pay_status_str.as_str(), "pending" | "authorized") {
            "voided"
        } else {
            pay_status_str.as_str()
        };

        sqlx::query(
            r#"
            UPDATE orders
               SET order_status = 'cancelled',
                   payment_status = $1,
                   cancellation_reason = $2,
                   cancelled_at = now(),
                   version = version + 1,
                   updated_at = now()
             WHERE store_id = $3 AND id = $4
            "#,
        )
        .bind(new_pay_status)
        .bind(reason_trimmed)
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO order_status_events (
                store_id, order_id, dimension, from_status, to_status, actor_type, actor_id, note
            ) VALUES ($1, $2, 'order', $3, 'cancelled', 'staff', $4, $5)
            "#,
        )
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .bind(&ord_status_str)
        .bind(actor_id.as_uuid())
        .bind(reason_trimmed)
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO outbox_events (
                id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
            ) VALUES ($1, $2, 'order.cancelled.v1', 'order', $3, $4, 10)
            "#,
        )
        .bind(OutboxEventId::new().as_uuid())
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .bind(serde_json::json!({
            "order_id": order_id,
            "reason": reason_trimmed
        }))
        .execute(&mut **tx)
        .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "order.cancelled".to_string(),
                target_type: "order".to_string(),
                target_id: order_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({"reason": reason_trimmed}),
            },
        )
        .await?;

        Ok(())
    }

    /// Creates a partial or full fulfillment for a `confirmed` order inside `tx`, delegating to
    /// `PgInventoryRepository::create_fulfillment_order_in_tx` and (when `tracking_number` is supplied)
    /// `PgInventoryRepository::create_shipment_in_tx` so `allocated` & `on_hand` inventory are
    /// atomically and idempotently deducted and `orders.fulfillment_status` accurately reflects shipped units.
    pub async fn create_fulfillment_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        order_id: OrderId,
        input: &CreateFulfillmentInput,
    ) -> Result<FulfillmentView, DomainError> {
        let fo = PgInventoryRepository::create_fulfillment_order_in_tx(
            tx,
            scope,
            actor_id,
            request_id,
            None,
            &CreateFulfillmentOrderInput {
                order_id,
                location_id: input.location_id,
                notes: None,
                lines: input
                    .lines
                    .iter()
                    .map(|l| CreateFulfillmentOrderLineInput {
                        order_line_id: l.order_line_id,
                        quantity: l.quantity,
                    })
                    .collect(),
            },
        )
        .await?;

        let final_status = if let Some(ref tracking) = input.tracking_number {
            let carrier = input
                .carrier
                .clone()
                .unwrap_or_else(|| "Manual Carrier".to_string());
            PgInventoryRepository::create_shipment_in_tx(
                tx,
                scope,
                actor_id,
                request_id,
                fo.id,
                None,
                &CreateShipmentInput {
                    carrier,
                    tracking_number: tracking.clone(),
                    tracking_url: input.tracking_url.clone(),
                    lines: Vec::new(), // ship all allocated lines of this fulfillment
                },
            )
            .await?;
            "shipped".to_string()
        } else {
            fo.status.as_str().to_string()
        };

        Ok(FulfillmentView {
            id: fo.id,
            order_id,
            location_id: input.location_id,
            status: final_status,
            carrier: input.carrier.clone(),
            tracking_number: input.tracking_number.clone(),
            created_at: fo.created_at,
        })
    }

    /// Integration/3PL variant of `create_fulfillment_in_tx` for scoped API-key actors.
    pub async fn create_integration_fulfillment_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        integration_actor_label: &str,
        request_id: RequestId,
        order_id: OrderId,
        input: &CreateFulfillmentInput,
    ) -> Result<FulfillmentView, DomainError> {
        let fo = PgInventoryRepository::create_fulfillment_order_for_integration_in_tx(
            tx,
            scope,
            integration_actor_label,
            request_id,
            None,
            &CreateFulfillmentOrderInput {
                order_id,
                location_id: input.location_id,
                notes: None,
                lines: input
                    .lines
                    .iter()
                    .map(|l| CreateFulfillmentOrderLineInput {
                        order_line_id: l.order_line_id,
                        quantity: l.quantity,
                    })
                    .collect(),
            },
        )
        .await?;

        let final_status = if let Some(ref tracking) = input.tracking_number {
            let carrier = input
                .carrier
                .clone()
                .unwrap_or_else(|| "Integration Carrier".to_string());
            PgInventoryRepository::create_shipment_for_integration_in_tx(
                tx,
                scope,
                integration_actor_label,
                request_id,
                fo.id,
                None,
                &CreateShipmentInput {
                    carrier,
                    tracking_number: tracking.clone(),
                    tracking_url: input.tracking_url.clone(),
                    lines: Vec::new(),
                },
            )
            .await?;
            "shipped".to_string()
        } else {
            fo.status.as_str().to_string()
        };

        Ok(FulfillmentView {
            id: fo.id,
            order_id,
            location_id: input.location_id,
            status: final_status,
            carrier: input.carrier.clone(),
            tracking_number: input.tracking_number.clone(),
            created_at: fo.created_at,
        })
    }

    /// Initiates a durable, idempotent refund request for an inspected return using the
    /// immutable order snapshot's computed `refund_amount_minor` (or an explicit bounded override).
    /// NEVER calls external payment providers inside the DB transaction!
    #[allow(clippy::too_many_arguments)]
    pub async fn request_return_refund_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        return_id: ReturnId,
        idempotency_key: &str,
        override_amount_minor: Option<i64>,
        reason: Option<&str>,
    ) -> Result<RefundView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type RetLock = (
            Uuid,
            String,
            Option<Uuid>,
            Option<i64>,
            Option<String>,
            String,
        );
        let row: Option<RetLock> = sqlx::query_as(
            r#"
            SELECT order_id, status, refund_id, refund_amount_minor, trim(currency), reason
              FROM returns
             WHERE store_id = $1 AND id = $2
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(return_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (order_uuid, status, existing_refund_id, snapshot_minor_opt, curr_opt, ret_reason) =
            row.ok_or_else(|| DomainError::NotFound {
                code: "RETURN_NOT_FOUND",
                message: format!("Return {return_id} not found in store scope"),
            })?;

        if !matches!(status.as_str(), "inspected" | "resolved") {
            return Err(DomainError::Conflict {
                code: "RETURN_NOT_INSPECTED_FOR_REFUND",
                message: format!(
                    "Return {return_id} is in '{status}' status; items must be received & inspected before issuing refund"
                ),
            });
        }

        // If a non-failed refund is already linked to this return, check its status to prevent double refunds
        if let Some(ref_uuid) = existing_refund_id {
            type PrevRefTuple = (
                String,
                Option<String>,
                String,
                i64,
                String,
                DateTime<Utc>,
                Uuid,
            );
            let prev: Option<PrevRefTuple> =
                sqlx::query_as(
                    r#"
                    SELECT status, provider_refund_ref, trim(currency), amount_minor, reason, created_at, payment_intent_id
                      FROM payment_refunds
                     WHERE store_id = $1 AND id = $2
                    "#,
                )
                .bind(store_uuid)
                .bind(ref_uuid)
                .fetch_optional(&mut **tx)
                .await?;
            if let Some((st, pref, cs, am, rsn, cat, pi_u)) = prev {
                if st != "failed" && st != "cancelled" {
                    return Ok(RefundView {
                        id: ferqora_foundation::RefundId::from_uuid(ref_uuid),
                        order_id: OrderId::from_uuid(order_uuid),
                        payment_intent_id: PaymentIntentId::from_uuid(pi_u),
                        provider_refund_ref: pref.unwrap_or_default(),
                        amount: Money::new(am, CurrencyCode::from_str(&cs)?)?,
                        status: st,
                        reason: rsn,
                        created_at: cat,
                    });
                }
            }
        }

        let snapshot_minor = snapshot_minor_opt.unwrap_or(0);
        let refund_minor = override_amount_minor.unwrap_or(snapshot_minor);
        if refund_minor <= 0 {
            return Err(DomainError::Validation {
                code: "INVALID_REFUND_AMOUNT",
                message: "Refundable amount must be > 0".to_string(),
            });
        }
        if snapshot_minor > 0 && refund_minor > snapshot_minor {
            return Err(DomainError::Conflict {
                code: "REFUND_EXCEEDS_RETURN_SNAPSHOT",
                message: format!(
                    "Requested refund ({refund_minor}) exceeds immutable return snapshot amount ({snapshot_minor})"
                ),
            });
        }

        let currency_str = curr_opt.ok_or_else(|| DomainError::Validation {
            code: "MISSING_RETURN_CURRENCY",
            message: "Return is missing currency".to_string(),
        })?;
        let currency = CurrencyCode::from_str(&currency_str)?;
        let refund_money = Money::new(refund_minor, currency)?;

        // Locate the captured payment_intent for this order
        let pi_row: Option<(Uuid,)> = sqlx::query_as(
            r#"
            SELECT id FROM payment_intents
             WHERE store_id = $1 AND order_id = $2
               AND status IN ('captured', 'partially_captured')
             ORDER BY created_at DESC
             LIMIT 1
            "#,
        )
        .bind(store_uuid)
        .bind(order_uuid)
        .fetch_optional(&mut **tx)
        .await?;
        let (pi_uuid,) = pi_row.ok_or_else(|| DomainError::Conflict {
            code: "PAYMENT_INTENT_NOT_CAPTURED",
            message: format!("No captured PaymentIntent found for order {order_uuid}"),
        })?;

        let refund_reason = reason.unwrap_or(&ret_reason);
        let refund_view = PgPaymentRepository::request_refund_in_tx(
            tx,
            scope,
            actor_id,
            request_id,
            OrderId::from_uuid(order_uuid),
            PaymentIntentId::from_uuid(pi_uuid),
            Some(return_id),
            idempotency_key,
            refund_money,
            refund_reason,
        )
        .await?;

        sqlx::query(
            "UPDATE returns SET refund_id = $1, version = version + 1, updated_at = now() WHERE store_id = $2 AND id = $3",
        )
        .bind(refund_view.id.as_uuid())
        .bind(store_uuid)
        .bind(return_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        Ok(refund_view)
    }

    async fn load_lines_for_order(
        pool: &PgPool,
        store_uuid: Uuid,
        order_uuid: Uuid,
        currency: CurrencyCode,
    ) -> Result<Vec<OrderLineSnapshotView>, DomainError> {
        type OrderLineRowTuple = (
            Uuid,
            Option<Uuid>,
            String,
            String,
            i32,
            i64,
            i64,
            i64,
            i64,
            i64,
        );
        let rows: Vec<OrderLineRowTuple> = sqlx::query_as(
            r#"
            SELECT id, variant_id, sku_snapshot, name_snapshot, quantity,
                   unit_amount_minor, subtotal_amount_minor, discount_amount_minor,
                   tax_amount_minor, total_amount_minor
              FROM order_lines
             WHERE store_id = $1 AND order_id = $2
             ORDER BY created_at ASC, id ASC
            "#,
        )
        .bind(store_uuid)
        .bind(order_uuid)
        .fetch_all(pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for (id, var_id, sku, name, qty_i32, unit_m, sub_m, disc_m, tax_m, tot_m) in rows {
            out.push(OrderLineSnapshotView {
                id: OrderLineId::from_uuid(id),
                variant_id: var_id.map(VariantId::from_uuid),
                sku_snapshot: sku,
                name_snapshot: name,
                quantity: u32::try_from(qty_i32).unwrap_or(1),
                unit_amount: Money::new(unit_m, currency)?,
                subtotal_amount: Money::new(sub_m, currency)?,
                discount_amount: Money::new(disc_m, currency)?,
                tax_amount: Money::new(tax_m, currency)?,
                total_amount: Money::new(tot_m, currency)?,
            });
        }
        Ok(out)
    }
}
