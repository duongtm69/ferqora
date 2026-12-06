//! Wave 3 M3.4: Point of Sale (POS) Registers, Shift Reconciliation & Offline Sync (`pos.rs`).

use chrono::{DateTime, Utc};
use ferqora_foundation::{
    CurrencyCode, DomainError, LocationId, OrderId, RequestId, StoreId, UserId,
};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PosRegisterView {
    pub id: Uuid,
    pub store_id: StoreId,
    pub location_id: LocationId,
    pub code: String,
    pub name: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PosShiftView {
    pub id: Uuid,
    pub register_id: Uuid,
    pub currency: CurrencyCode,
    pub opening_float_minor: i64,
    pub expected_cash_minor: i64,
    pub counted_cash_minor: Option<i64>,
    pub variance_minor: Option<i64>,
    pub status: String,
    pub opened_at: DateTime<Utc>,
    pub closed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PosOfflineSyncResult {
    pub synced_count: usize,
    pub replayed_count: usize,
    pub shift: PosShiftView,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreatePosRegisterInput {
    pub location_id: LocationId,
    pub code: String,
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OpenPosShiftInput {
    pub register_id: Uuid,
    pub currency: CurrencyCode,
    pub opening_float_minor: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OfflinePosSaleItem {
    pub client_idempotency_key: String,
    pub payment_method: String,
    pub currency: CurrencyCode,
    pub total_minor: i64,
    pub customer_email: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ClosePosShiftInput {
    pub counted_cash_minor: i64,
}

pub struct PgPosRepository;

impl PgPosRepository {
    pub async fn create_register(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &CreatePosRegisterInput,
    ) -> Result<PosRegisterView, DomainError> {
        let code = input.code.trim().to_ascii_lowercase();
        if code.len() < 2 || code.len() > 63 {
            return Err(DomainError::Validation {
                code: "INVALID_POS_REGISTER_CODE",
                message: "register code must be 2..63 chars".to_string(),
            });
        }
        let store_uuid = scope.store_id().as_uuid();
        let reg_id = Uuid::new_v4();
        let mut tx = pool.begin().await?;
        let created_at: DateTime<Utc> = sqlx::query_scalar(
            r#"
            INSERT INTO pos_registers (id, store_id, location_id, code, name, status)
            VALUES ($1, $2, $3, $4, $5, 'active')
            RETURNING created_at
            "#,
        )
        .bind(reg_id)
        .bind(store_uuid)
        .bind(input.location_id.as_uuid())
        .bind(&code)
        .bind(input.name.trim())
        .fetch_one(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "pos.register.created".to_string(),
                target_type: "pos_register".to_string(),
                target_id: reg_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({ "code": code }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(PosRegisterView {
            id: reg_id,
            store_id: scope.store_id(),
            location_id: input.location_id,
            code,
            name: input.name.trim().to_string(),
            status: "active".to_string(),
            created_at,
        })
    }

    pub async fn open_shift(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &OpenPosShiftInput,
    ) -> Result<PosShiftView, DomainError> {
        if input.opening_float_minor < 0 {
            return Err(DomainError::Validation {
                code: "INVALID_OPENING_FLOAT",
                message: "opening_float_minor must be >= 0".to_string(),
            });
        }
        let store_uuid = scope.store_id().as_uuid();
        let shift_id = Uuid::new_v4();
        let mut tx = pool.begin().await?;
        let opened_at: DateTime<Utc> = sqlx::query_scalar(
            r#"
            INSERT INTO pos_shifts (
                id, store_id, register_id, staff_user_id, currency, opening_float_minor,
                expected_cash_minor, status
            ) VALUES ($1, $2, $3, $4, $5, $6, 0, 'open')
            RETURNING opened_at
            "#,
        )
        .bind(shift_id)
        .bind(store_uuid)
        .bind(input.register_id)
        .bind(actor_id.as_uuid())
        .bind(input.currency.as_str())
        .bind(input.opening_float_minor)
        .fetch_one(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "pos.shift.opened".to_string(),
                target_type: "pos_shift".to_string(),
                target_id: shift_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({ "opening_float_minor": input.opening_float_minor }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(PosShiftView {
            id: shift_id,
            register_id: input.register_id,
            currency: input.currency,
            opening_float_minor: input.opening_float_minor,
            expected_cash_minor: 0,
            counted_cash_minor: None,
            variance_minor: None,
            status: "open".to_string(),
            opened_at,
            closed_at: None,
        })
    }

    pub async fn sync_offline_transactions(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        shift_id: Uuid,
        items: &[OfflinePosSaleItem],
    ) -> Result<PosOfflineSyncResult, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;

        type SRow = (Uuid, String, i64, i64, String, DateTime<Utc>);
        let shift_row: Option<SRow> = sqlx::query_as(
            "SELECT register_id, trim(currency), opening_float_minor, expected_cash_minor, status, opened_at FROM pos_shifts WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(shift_id)
        .fetch_optional(&mut *tx)
        .await?;
        let (reg_id, ccy_str, open_float, mut expected_cash, status, opened_at) = shift_row
            .ok_or_else(|| DomainError::NotFound {
                code: "POS_SHIFT_NOT_FOUND",
                message: format!("POS shift {shift_id} not found"),
            })?;
        if status != "open" {
            return Err(DomainError::Conflict {
                code: "POS_SHIFT_CLOSED",
                message: "Cannot sync transactions into a closed shift".to_string(),
            });
        }
        let shift_ccy: CurrencyCode = ccy_str.parse()?;
        let channel_id: Uuid = sqlx::query_scalar(
            "SELECT id FROM sales_channels WHERE store_id = $1 ORDER BY created_at ASC LIMIT 1",
        )
        .bind(store_uuid)
        .fetch_one(&mut *tx)
        .await?;

        let mut synced = 0_usize;
        let mut replayed = 0_usize;

        for item in items {
            let key = item.client_idempotency_key.trim();
            if key.len() < 4 || item.total_minor < 0 {
                return Err(DomainError::Validation {
                    code: "INVALID_POS_OFFLINE_TX",
                    message: "client_idempotency_key >= 4 chars and total_minor >= 0 required"
                        .to_string(),
                });
            }
            if !matches!(item.payment_method.as_str(), "cash" | "card_present") {
                return Err(DomainError::Validation {
                    code: "INVALID_POS_PAYMENT_METHOD",
                    message: "payment_method must be cash or card_present".to_string(),
                });
            }
            if item.currency != shift_ccy {
                return Err(DomainError::Validation {
                    code: "POS_CURRENCY_MISMATCH",
                    message: "Offline transaction currency must match open shift currency"
                        .to_string(),
                });
            }

            let exists: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM pos_offline_transactions WHERE store_id = $1 AND register_id = $2 AND client_idempotency_key = $3",
            )
            .bind(store_uuid)
            .bind(reg_id)
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?;

            if exists.is_some() {
                replayed += 1;
                continue;
            }

            let order_id = Uuid::new_v4();
            let order_num = format!(
                "POS-{}",
                order_id.simple().to_string()[..10].to_ascii_uppercase()
            );
            let email = item
                .customer_email
                .as_deref()
                .unwrap_or("pos-walkin@ferqora.local")
                .trim()
                .to_ascii_lowercase();
            sqlx::query(
                r#"
                INSERT INTO orders (
                    id, store_id, channel_id, customer_email, order_number, currency, tax_inclusive,
                    subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor,
                    order_status, payment_status, fulfillment_status, return_status
                ) VALUES (
                    $1, $2, $3, $4, $5, $6, false,
                    $7, 0, 0, 0, $7,
                    'completed', 'paid', 'fulfilled', 'none'
                )
                "#,
            )
            .bind(order_id)
            .bind(store_uuid)
            .bind(channel_id)
            .bind(email)
            .bind(&order_num)
            .bind(shift_ccy.as_str())
            .bind(item.total_minor)
            .execute(&mut *tx)
            .await?;

            sqlx::query(
                r#"
                INSERT INTO pos_offline_transactions (
                    id, store_id, shift_id, register_id, client_idempotency_key, order_id,
                    payment_method, currency, total_minor, payload_json
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, '{}'::jsonb)
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(store_uuid)
            .bind(shift_id)
            .bind(reg_id)
            .bind(key)
            .bind(OrderId::from_uuid(order_id).as_uuid())
            .bind(&item.payment_method)
            .bind(shift_ccy.as_str())
            .bind(item.total_minor)
            .execute(&mut *tx)
            .await?;

            if item.payment_method == "cash" {
                expected_cash = expected_cash
                    .checked_add(item.total_minor)
                    .ok_or(DomainError::ArithmeticOverflow)?;
            }
            synced += 1;
        }

        sqlx::query(
            "UPDATE pos_shifts SET expected_cash_minor = $1 WHERE store_id = $2 AND id = $3",
        )
        .bind(expected_cash)
        .bind(store_uuid)
        .bind(shift_id)
        .execute(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "pos.offline.synced".to_string(),
                target_type: "pos_shift".to_string(),
                target_id: shift_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({ "synced": synced, "replayed": replayed }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(PosOfflineSyncResult {
            synced_count: synced,
            replayed_count: replayed,
            shift: PosShiftView {
                id: shift_id,
                register_id: reg_id,
                currency: shift_ccy,
                opening_float_minor: open_float,
                expected_cash_minor: expected_cash,
                counted_cash_minor: None,
                variance_minor: None,
                status: "open".to_string(),
                opened_at,
                closed_at: None,
            },
        })
    }

    pub async fn close_shift(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        shift_id: Uuid,
        input: &ClosePosShiftInput,
    ) -> Result<PosShiftView, DomainError> {
        if input.counted_cash_minor < 0 {
            return Err(DomainError::Validation {
                code: "INVALID_COUNTED_CASH",
                message: "counted_cash_minor must be >= 0".to_string(),
            });
        }
        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;
        type SRow = (Uuid, String, i64, i64, String, DateTime<Utc>);
        let row: Option<SRow> = sqlx::query_as(
            "SELECT register_id, trim(currency), opening_float_minor, expected_cash_minor, status, opened_at FROM pos_shifts WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(shift_id)
        .fetch_optional(&mut *tx)
        .await?;
        let (reg_id, ccy_str, open_float, expected_cash, status, opened_at) =
            row.ok_or_else(|| DomainError::NotFound {
                code: "POS_SHIFT_NOT_FOUND",
                message: format!("POS shift {shift_id} not found"),
            })?;
        if status != "open" {
            return Err(DomainError::Conflict {
                code: "POS_SHIFT_ALREADY_CLOSED",
                message: "POS shift is already closed".to_string(),
            });
        }
        let expected_drawer = open_float
            .checked_add(expected_cash)
            .ok_or(DomainError::ArithmeticOverflow)?;
        let variance_minor = input
            .counted_cash_minor
            .checked_sub(expected_drawer)
            .ok_or(DomainError::ArithmeticOverflow)?;

        let closed_at: DateTime<Utc> = sqlx::query_scalar(
            r#"
            UPDATE pos_shifts
               SET counted_cash_minor = $1,
                   variance_minor = $2,
                   status = 'closed',
                   closed_at = now()
             WHERE store_id = $3 AND id = $4
             RETURNING closed_at
            "#,
        )
        .bind(input.counted_cash_minor)
        .bind(variance_minor)
        .bind(store_uuid)
        .bind(shift_id)
        .fetch_one(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "pos.shift.closed".to_string(),
                target_type: "pos_shift".to_string(),
                target_id: shift_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "expected_drawer_minor": expected_drawer,
                    "counted_cash_minor": input.counted_cash_minor,
                    "variance_minor": variance_minor,
                }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(PosShiftView {
            id: shift_id,
            register_id: reg_id,
            currency: ccy_str.parse()?,
            opening_float_minor: open_float,
            expected_cash_minor: expected_cash,
            counted_cash_minor: Some(input.counted_cash_minor),
            variance_minor: Some(variance_minor),
            status: "closed".to_string(),
            opened_at,
            closed_at: Some(closed_at),
        })
    }
}
