//! Wave 2 M2.3: Double-entry Gift Cards (`gift_cards`, append-only `gift_card_transactions`).

use chrono::{DateTime, Utc};
use ferqora_foundation::{
    CurrencyCode, CustomerId, DomainError, OrderId, RequestId, StoreId, UserId,
};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GiftCardView {
    pub id: Uuid,
    pub store_id: StoreId,
    pub last_four: String,
    pub currency: CurrencyCode,
    pub initial_amount_minor: i64,
    pub balance_minor: i64,
    pub customer_id: Option<CustomerId>,
    pub status: String,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plaintext_code_once: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GiftCardRedemptionResult {
    pub gift_card_id: Uuid,
    pub transaction_id: Uuid,
    pub redeemed_minor: i64,
    pub remaining_balance_minor: i64,
    pub currency: CurrencyCode,
    pub replayed: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IssueGiftCardInput {
    pub code: Option<String>,
    pub initial_amount_minor: i64,
    pub currency: CurrencyCode,
    pub customer_id: Option<CustomerId>,
    pub expires_at: Option<DateTime<Utc>>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RedeemGiftCardInput {
    pub amount_minor: i64,
    pub idempotency_key: String,
    pub order_id: Option<OrderId>,
    pub note: Option<String>,
}

fn normalize_gift_card_code(raw: &str) -> Result<String, DomainError> {
    let clean: String = raw
        .trim()
        .to_ascii_uppercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if clean.len() < 8 || clean.len() > 64 {
        return Err(DomainError::Validation {
            code: "INVALID_GIFT_CARD_CODE",
            message: "Gift card code must contain 8..64 alphanumeric characters".to_string(),
        });
    }
    Ok(clean)
}

fn hash_gift_card_code(normalized: &str) -> String {
    hex::encode(Sha256::digest(normalized.as_bytes()))
}

pub struct PgGiftCardRepository;

impl PgGiftCardRepository {
    pub async fn list_gift_cards(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<Vec<GiftCardView>, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type Row = (
            Uuid,
            String,
            String,
            i64,
            i64,
            Option<Uuid>,
            String,
            Option<DateTime<Utc>>,
            DateTime<Utc>,
        );
        let rows: Vec<Row> = sqlx::query_as(
            r#"
            SELECT id, last_four, trim(currency), initial_amount_minor, balance_minor,
                   customer_id, status, expires_at, created_at
              FROM gift_cards
             WHERE store_id = $1
             ORDER BY created_at DESC
             LIMIT 100
            "#,
        )
        .bind(store_uuid)
        .fetch_all(pool)
        .await?;

        rows.into_iter()
            .map(|r| {
                Ok(GiftCardView {
                    id: r.0,
                    store_id: scope.store_id(),
                    last_four: r.1,
                    currency: r.2.parse()?,
                    initial_amount_minor: r.3,
                    balance_minor: r.4,
                    customer_id: r.5.map(CustomerId::from_uuid),
                    status: r.6,
                    expires_at: r.7,
                    created_at: r.8,
                    plaintext_code_once: None,
                })
            })
            .collect()
    }

    pub async fn issue_gift_card(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &IssueGiftCardInput,
    ) -> Result<GiftCardView, DomainError> {
        if input.initial_amount_minor <= 0 {
            return Err(DomainError::Validation {
                code: "INVALID_GIFT_CARD_AMOUNT",
                message: "initial_amount_minor must be > 0".to_string(),
            });
        }
        let raw_code = match input.code.as_deref() {
            Some(c) if !c.trim().is_empty() => normalize_gift_card_code(c)?,
            _ => format!(
                "FQGC{}",
                Uuid::new_v4().simple().to_string()[..12].to_ascii_uppercase()
            ),
        };
        let code_sha256 = hash_gift_card_code(&raw_code);
        let last_four = raw_code[raw_code.len() - 4..].to_string();
        let store_uuid = scope.store_id().as_uuid();
        let card_id = Uuid::new_v4();

        let mut tx = pool.begin().await?;
        let created_at: DateTime<Utc> = sqlx::query_scalar(
            r#"
            INSERT INTO gift_cards (
                id, store_id, code_sha256, last_four, currency, initial_amount_minor,
                balance_minor, customer_id, status, expires_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $6, $7, 'active', $8)
            RETURNING created_at
            "#,
        )
        .bind(card_id)
        .bind(store_uuid)
        .bind(&code_sha256)
        .bind(&last_four)
        .bind(input.currency.as_str())
        .bind(input.initial_amount_minor)
        .bind(input.customer_id.map(|c| c.as_uuid()))
        .bind(input.expires_at)
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO gift_card_transactions (
                id, store_id, gift_card_id, entry_kind, amount_delta_minor,
                balance_after_minor, currency, idempotency_key, note
            ) VALUES ($1, $2, $3, 'issue', $4, $4, $5, $6, $7)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_uuid)
        .bind(card_id)
        .bind(input.initial_amount_minor)
        .bind(input.currency.as_str())
        .bind(format!("issue:{card_id}"))
        .bind(input.note.as_deref())
        .execute(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "gift_card.issued".to_string(),
                target_type: "gift_card".to_string(),
                target_id: card_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "last_four": last_four,
                    "currency": input.currency.as_str(),
                    "initial_amount_minor": input.initial_amount_minor,
                }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(GiftCardView {
            id: card_id,
            store_id: scope.store_id(),
            last_four,
            currency: input.currency,
            initial_amount_minor: input.initial_amount_minor,
            balance_minor: input.initial_amount_minor,
            customer_id: input.customer_id,
            status: "active".to_string(),
            expires_at: input.expires_at,
            created_at,
            plaintext_code_once: Some(raw_code),
        })
    }

    pub async fn redeem_gift_card(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        gift_card_id: Uuid,
        input: &RedeemGiftCardInput,
    ) -> Result<GiftCardRedemptionResult, DomainError> {
        if input.amount_minor <= 0 {
            return Err(DomainError::Validation {
                code: "INVALID_REDEEM_AMOUNT",
                message: "amount_minor must be > 0".to_string(),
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
        let mut tx = pool.begin().await?;

        type CardRow = (String, i64, String, Option<DateTime<Utc>>);
        let card_opt: Option<CardRow> = sqlx::query_as(
            r#"
            SELECT trim(currency), balance_minor, status, expires_at
              FROM gift_cards
             WHERE store_id = $1 AND id = $2
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(gift_card_id)
        .fetch_optional(&mut *tx)
        .await?;

        let (ccy_str, current_bal, status, expires_at) =
            card_opt.ok_or_else(|| DomainError::NotFound {
                code: "GIFT_CARD_NOT_FOUND",
                message: format!("Gift card {gift_card_id} not found"),
            })?;
        let currency: CurrencyCode = ccy_str.parse()?;

        // Check idempotent replay first under the row lock
        let existing_tx: Option<(Uuid, i64, i64)> = sqlx::query_as(
            r#"
            SELECT id, -amount_delta_minor, balance_after_minor
              FROM gift_card_transactions
             WHERE store_id = $1 AND gift_card_id = $2 AND idempotency_key = $3
            "#,
        )
        .bind(store_uuid)
        .bind(gift_card_id)
        .bind(idem)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((tx_id, red_amt, rem_bal)) = existing_tx {
            tx.commit().await?;
            return Ok(GiftCardRedemptionResult {
                gift_card_id,
                transaction_id: tx_id,
                redeemed_minor: red_amt,
                remaining_balance_minor: rem_bal,
                currency,
                replayed: true,
            });
        }

        if let Some(exp) = expires_at {
            if exp <= Utc::now() {
                return Err(DomainError::Conflict {
                    code: "GIFT_CARD_EXPIRED",
                    message: "Gift card has expired".to_string(),
                });
            }
        }
        if status != "active" {
            return Err(DomainError::Conflict {
                code: "GIFT_CARD_INACTIVE",
                message: format!("Gift card status '{status}' cannot be redeemed"),
            });
        }
        if current_bal < input.amount_minor {
            return Err(DomainError::Conflict {
                code: "INSUFFICIENT_GIFT_CARD_BALANCE",
                message: format!(
                    "Requested {} exceeds remaining balance {current_bal}",
                    input.amount_minor
                ),
            });
        }

        let new_balance = current_bal - input.amount_minor;
        let next_status = if new_balance == 0 {
            "depleted"
        } else {
            "active"
        };

        sqlx::query(
            "UPDATE gift_cards SET balance_minor = $1, status = $2, updated_at = now() WHERE store_id = $3 AND id = $4",
        )
        .bind(new_balance)
        .bind(next_status)
        .bind(store_uuid)
        .bind(gift_card_id)
        .execute(&mut *tx)
        .await?;

        let tx_id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO gift_card_transactions (
                id, store_id, gift_card_id, entry_kind, amount_delta_minor,
                balance_after_minor, currency, idempotency_key, order_id, note
            ) VALUES ($1, $2, $3, 'redeem', $4, $5, $6, $7, $8, $9)
            "#,
        )
        .bind(tx_id)
        .bind(store_uuid)
        .bind(gift_card_id)
        .bind(-input.amount_minor)
        .bind(new_balance)
        .bind(currency.as_str())
        .bind(idem)
        .bind(input.order_id.map(|o| o.as_uuid()))
        .bind(input.note.as_deref())
        .execute(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "gift_card.redeemed".to_string(),
                target_type: "gift_card".to_string(),
                target_id: gift_card_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "redeemed_minor": input.amount_minor,
                    "remaining_balance_minor": new_balance,
                }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(GiftCardRedemptionResult {
            gift_card_id,
            transaction_id: tx_id,
            redeemed_minor: input.amount_minor,
            remaining_balance_minor: new_balance,
            currency,
            replayed: false,
        })
    }
}
