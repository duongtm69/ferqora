//! Wave 2 M2.3: Append-only Customer Store Credit Double-Entry Ledger.

use chrono::{DateTime, Utc};
use ferqora_foundation::{CurrencyCode, CustomerId, DomainError, OrderId, RequestId, UserId};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreCreditLedgerEntryView {
    pub id: Uuid,
    pub customer_id: CustomerId,
    pub entry_kind: String,
    pub currency: CurrencyCode,
    pub amount_delta_minor: i64,
    pub balance_after_minor: i64,
    pub order_id: Option<OrderId>,
    pub note: Option<String>,
    pub created_at: DateTime<Utc>,
    pub replayed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomerStoreCreditView {
    pub customer_id: CustomerId,
    pub currency: CurrencyCode,
    pub balance_minor: i64,
    pub entries: Vec<StoreCreditLedgerEntryView>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RecordStoreCreditEntryInput {
    pub entry_kind: String,
    pub currency: CurrencyCode,
    pub amount_delta_minor: i64,
    pub idempotency_key: String,
    pub order_id: Option<OrderId>,
    pub note: Option<String>,
}

pub struct PgStoreCreditRepository;

impl PgStoreCreditRepository {
    pub async fn get_balance_and_entries(
        pool: &PgPool,
        scope: StoreScopeGuard,
        customer_id: CustomerId,
        currency: CurrencyCode,
    ) -> Result<CustomerStoreCreditView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type Row = (
            Uuid,
            String,
            i64,
            i64,
            Option<Uuid>,
            Option<String>,
            DateTime<Utc>,
        );
        let rows: Vec<Row> = sqlx::query_as(
            r#"
            SELECT id, entry_kind, amount_delta_minor, balance_after_minor, order_id, note, created_at
              FROM customer_store_credit_ledgers
             WHERE store_id = $1 AND customer_id = $2 AND currency = $3
             ORDER BY created_at DESC, id DESC
             LIMIT 100
            "#,
        )
        .bind(store_uuid)
        .bind(customer_id.as_uuid())
        .bind(currency.as_str())
        .fetch_all(pool)
        .await?;

        let balance_minor = rows.first().map_or(0, |r| r.3);
        let entries = rows
            .into_iter()
            .map(
                |(
                    id,
                    entry_kind,
                    amount_delta_minor,
                    balance_after_minor,
                    order_id,
                    note,
                    created_at,
                )| {
                    StoreCreditLedgerEntryView {
                        id,
                        customer_id,
                        entry_kind,
                        currency,
                        amount_delta_minor,
                        balance_after_minor,
                        order_id: order_id.map(OrderId::from_uuid),
                        note,
                        created_at,
                        replayed: false,
                    }
                },
            )
            .collect();

        Ok(CustomerStoreCreditView {
            customer_id,
            currency,
            balance_minor,
            entries,
        })
    }

    pub async fn record_entry(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        customer_id: CustomerId,
        input: &RecordStoreCreditEntryInput,
    ) -> Result<StoreCreditLedgerEntryView, DomainError> {
        let kind = input.entry_kind.trim();
        if !matches!(
            kind,
            "grant" | "redeem" | "refund_credit" | "expire" | "adjustment"
        ) {
            return Err(DomainError::Validation {
                code: "INVALID_CREDIT_ENTRY_KIND",
                message: format!("Unsupported store credit entry_kind '{kind}'"),
            });
        }
        if input.amount_delta_minor == 0 {
            return Err(DomainError::Validation {
                code: "INVALID_CREDIT_DELTA",
                message: "amount_delta_minor must be non-zero".to_string(),
            });
        }
        let idem = input.idempotency_key.trim();
        if idem.len() < 4 || idem.len() > 255 {
            return Err(DomainError::Validation {
                code: "INVALID_IDEMPOTENCY_KEY",
                message: "idempotency_key must be 4..255 characters".to_string(),
            });
        }

        let store_uuid = scope.store_id().as_uuid();
        let cust_uuid = customer_id.as_uuid();
        let mut tx = pool.begin().await?;

        // Serialize per-customer currency credit mutations by locking customer row
        let cust_exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM customers WHERE store_id = $1 AND id = $2 FOR UPDATE")
                .bind(store_uuid)
                .bind(cust_uuid)
                .fetch_optional(&mut *tx)
                .await?;
        if cust_exists.is_none() {
            return Err(DomainError::NotFound {
                code: "CUSTOMER_NOT_FOUND",
                message: format!("Customer {customer_id} not found"),
            });
        }

        // Check idempotent replay
        type ReplayRow = (
            Uuid,
            String,
            i64,
            i64,
            Option<Uuid>,
            Option<String>,
            DateTime<Utc>,
        );
        let replay: Option<ReplayRow> = sqlx::query_as(
            r#"
            SELECT id, entry_kind, amount_delta_minor, balance_after_minor, order_id, note, created_at
              FROM customer_store_credit_ledgers
             WHERE store_id = $1 AND customer_id = $2 AND currency = $3 AND idempotency_key = $4
            "#,
        )
        .bind(store_uuid)
        .bind(cust_uuid)
        .bind(input.currency.as_str())
        .bind(idem)
        .fetch_optional(&mut *tx)
        .await?;

        if let Some((id, ek, delta, bal, oid, note, cat)) = replay {
            tx.commit().await?;
            return Ok(StoreCreditLedgerEntryView {
                id,
                customer_id,
                entry_kind: ek,
                currency: input.currency,
                amount_delta_minor: delta,
                balance_after_minor: bal,
                order_id: oid.map(OrderId::from_uuid),
                note,
                created_at: cat,
                replayed: true,
            });
        }

        let current_bal: i64 = sqlx::query_scalar(
            r#"
            SELECT COALESCE(
                (
                    SELECT balance_after_minor
                      FROM customer_store_credit_ledgers
                     WHERE store_id = $1 AND customer_id = $2 AND currency = $3
                     ORDER BY created_at DESC, id DESC
                     LIMIT 1
                ),
                0
            )
            "#,
        )
        .bind(store_uuid)
        .bind(cust_uuid)
        .bind(input.currency.as_str())
        .fetch_one(&mut *tx)
        .await?;

        let next_bal = current_bal
            .checked_add(input.amount_delta_minor)
            .ok_or(DomainError::ArithmeticOverflow)?;
        if next_bal < 0 {
            return Err(DomainError::Conflict {
                code: "INSUFFICIENT_STORE_CREDIT",
                message: format!(
                    "Debit {} exceeds current store credit balance {current_bal}",
                    -input.amount_delta_minor
                ),
            });
        }

        let id = Uuid::new_v4();
        let created_at: DateTime<Utc> = sqlx::query_scalar(
            r#"
            INSERT INTO customer_store_credit_ledgers (
                id, store_id, customer_id, entry_kind, currency, amount_delta_minor,
                balance_after_minor, idempotency_key, order_id, note
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
            RETURNING created_at
            "#,
        )
        .bind(id)
        .bind(store_uuid)
        .bind(cust_uuid)
        .bind(kind)
        .bind(input.currency.as_str())
        .bind(input.amount_delta_minor)
        .bind(next_bal)
        .bind(idem)
        .bind(input.order_id.map(|o| o.as_uuid()))
        .bind(input.note.as_deref())
        .fetch_one(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "customer.store_credit.recorded".to_string(),
                target_type: "customer".to_string(),
                target_id: cust_uuid.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "entry_kind": kind,
                    "currency": input.currency.as_str(),
                    "delta_minor": input.amount_delta_minor,
                    "balance_after_minor": next_bal,
                }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(StoreCreditLedgerEntryView {
            id,
            customer_id,
            entry_kind: kind.to_string(),
            currency: input.currency,
            amount_delta_minor: input.amount_delta_minor,
            balance_after_minor: next_bal,
            order_id: input.order_id,
            note: input.note.clone(),
            created_at,
            replayed: false,
        })
    }
}
