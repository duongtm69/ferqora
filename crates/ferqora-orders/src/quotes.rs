//! Wave 3 M3.1: B2B Quotes, Approval Workflow & Atomic Conversion to Orders (`quotes.rs`).

use chrono::{DateTime, Utc};
use ferqora_foundation::{
    CurrencyCode, DomainError, OrderId, RequestId, StoreId, UserId, VariantId,
};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct B2bQuoteLineView {
    pub id: Uuid,
    pub variant_id: VariantId,
    pub sku_snapshot: String,
    pub title_snapshot: String,
    pub quantity: i32,
    pub unit_price_minor: i64,
    pub line_total_minor: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct B2bQuoteView {
    pub id: Uuid,
    pub store_id: StoreId,
    pub organization_id: Uuid,
    pub quote_number: String,
    pub currency: CurrencyCode,
    pub subtotal_minor: i64,
    pub tax_minor: i64,
    pub total_minor: i64,
    pub status: String,
    pub converted_order_id: Option<OrderId>,
    pub lines: Vec<B2bQuoteLineView>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateB2bQuoteLineInput {
    pub variant_id: VariantId,
    pub quantity: i32,
    pub unit_price_minor: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateB2bQuoteInput {
    pub organization_id: Uuid,
    pub tax_minor: Option<i64>,
    pub notes: Option<String>,
    pub lines: Vec<CreateB2bQuoteLineInput>,
}

pub struct PgB2bQuoteRepository;

impl PgB2bQuoteRepository {
    pub async fn create_quote(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &CreateB2bQuoteInput,
    ) -> Result<B2bQuoteView, DomainError> {
        if input.lines.is_empty() {
            return Err(DomainError::Validation {
                code: "EMPTY_QUOTE_LINES",
                message: "B2B quote requires at least one line item".to_string(),
            });
        }
        let tax_minor = input.tax_minor.unwrap_or(0);
        if tax_minor < 0 {
            return Err(DomainError::Validation {
                code: "INVALID_TAX_MINOR",
                message: "tax_minor must be >= 0".to_string(),
            });
        }

        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;

        let org_row: Option<(String, String)> = sqlx::query_as(
            "SELECT trim(currency), status FROM b2b_organizations WHERE store_id = $1 AND id = $2",
        )
        .bind(store_uuid)
        .bind(input.organization_id)
        .fetch_optional(&mut *tx)
        .await?;
        let (ccy_str, org_status) = org_row.ok_or_else(|| DomainError::NotFound {
            code: "B2B_ORG_NOT_FOUND",
            message: format!("B2B organization {} not found", input.organization_id),
        })?;
        if org_status != "active" {
            return Err(DomainError::Conflict {
                code: "B2B_ORG_INACTIVE",
                message: "B2B organization is not active".to_string(),
            });
        }
        let currency: CurrencyCode = ccy_str.parse()?;

        let mut subtotal_minor = 0_i64;
        let mut resolved_lines = Vec::with_capacity(input.lines.len());
        for line in &input.lines {
            if line.quantity <= 0 || line.unit_price_minor < 0 {
                return Err(DomainError::Validation {
                    code: "INVALID_QUOTE_LINE",
                    message: "Quote line quantity must be > 0 and unit_price_minor >= 0"
                        .to_string(),
                });
            }
            let var_row: Option<(String, String)> = sqlx::query_as(
                "SELECT sku, title FROM product_variants WHERE store_id = $1 AND id = $2",
            )
            .bind(store_uuid)
            .bind(line.variant_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
            let (sku, title) = var_row.ok_or_else(|| DomainError::NotFound {
                code: "VARIANT_NOT_FOUND",
                message: format!("Variant {} not found", line.variant_id),
            })?;
            let line_total = i64::from(line.quantity)
                .checked_mul(line.unit_price_minor)
                .ok_or(DomainError::ArithmeticOverflow)?;
            subtotal_minor = subtotal_minor
                .checked_add(line_total)
                .ok_or(DomainError::ArithmeticOverflow)?;
            resolved_lines.push((
                Uuid::new_v4(),
                line.variant_id,
                sku,
                title,
                line.quantity,
                line.unit_price_minor,
                line_total,
            ));
        }

        let total_minor = subtotal_minor
            .checked_add(tax_minor)
            .ok_or(DomainError::ArithmeticOverflow)?;
        let quote_id = Uuid::new_v4();
        let quote_number = format!(
            "QT-{}",
            quote_id.simple().to_string()[..10].to_ascii_uppercase()
        );

        let created_at: DateTime<Utc> = sqlx::query_scalar(
            r#"
            INSERT INTO b2b_quotes (
                id, store_id, organization_id, quote_number, currency,
                subtotal_minor, tax_minor, total_minor, status, notes, created_by
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'submitted', $9, $10)
            RETURNING created_at
            "#,
        )
        .bind(quote_id)
        .bind(store_uuid)
        .bind(input.organization_id)
        .bind(&quote_number)
        .bind(currency.as_str())
        .bind(subtotal_minor)
        .bind(tax_minor)
        .bind(total_minor)
        .bind(input.notes.as_deref())
        .bind(actor_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;

        let mut line_views = Vec::with_capacity(resolved_lines.len());
        for (lid, vid, sku, title, qty, up, lt) in resolved_lines {
            sqlx::query(
                r#"
                INSERT INTO b2b_quote_lines (
                    id, store_id, quote_id, variant_id, sku_snapshot, title_snapshot,
                    quantity, unit_price_minor, line_total_minor
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                "#,
            )
            .bind(lid)
            .bind(store_uuid)
            .bind(quote_id)
            .bind(vid.as_uuid())
            .bind(&sku)
            .bind(&title)
            .bind(qty)
            .bind(up)
            .bind(lt)
            .execute(&mut *tx)
            .await?;

            line_views.push(B2bQuoteLineView {
                id: lid,
                variant_id: vid,
                sku_snapshot: sku,
                title_snapshot: title,
                quantity: qty,
                unit_price_minor: up,
                line_total_minor: lt,
            });
        }

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "b2b.quote.created".to_string(),
                target_type: "b2b_quote".to_string(),
                target_id: quote_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "quote_number": quote_number,
                    "total_minor": total_minor,
                }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(B2bQuoteView {
            id: quote_id,
            store_id: scope.store_id(),
            organization_id: input.organization_id,
            quote_number,
            currency,
            subtotal_minor,
            tax_minor,
            total_minor,
            status: "submitted".to_string(),
            converted_order_id: None,
            lines: line_views,
            created_at,
        })
    }

    pub async fn approve_and_convert_quote(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        quote_id: Uuid,
        customer_email: &str,
    ) -> Result<B2bQuoteView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;

        type QRow = (
            Uuid,
            String,
            String,
            i64,
            i64,
            i64,
            String,
            Option<Uuid>,
            DateTime<Utc>,
        );
        let q_row: Option<QRow> = sqlx::query_as(
            r#"
            SELECT organization_id, quote_number, trim(currency), subtotal_minor, tax_minor,
                   total_minor, status, converted_order_id, created_at
              FROM b2b_quotes
             WHERE store_id = $1 AND id = $2
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(quote_id)
        .fetch_optional(&mut *tx)
        .await?;

        let (org_id, quote_number, ccy_str, sub, tax, total, status, existing_oid, created_at) =
            q_row.ok_or_else(|| DomainError::NotFound {
                code: "B2B_QUOTE_NOT_FOUND",
                message: format!("Quote {quote_id} not found"),
            })?;
        let currency: CurrencyCode = ccy_str.parse()?;

        if status == "converted" {
            tx.commit().await?;
            return Ok(B2bQuoteView {
                id: quote_id,
                store_id: scope.store_id(),
                organization_id: org_id,
                quote_number,
                currency,
                subtotal_minor: sub,
                tax_minor: tax,
                total_minor: total,
                status,
                converted_order_id: existing_oid.map(OrderId::from_uuid),
                lines: Vec::new(),
                created_at,
            });
        }
        if !matches!(status.as_str(), "draft" | "submitted" | "approved") {
            return Err(DomainError::Conflict {
                code: "B2B_QUOTE_NOT_CONVERTIBLE",
                message: format!("Quote status '{status}' cannot be converted"),
            });
        }

        // Lock organization credit row and enforce credit limit strictly
        let (credit_limit, credit_used, terms): (i64, i64, String) = sqlx::query_as(
            "SELECT credit_limit_minor, credit_used_minor, payment_terms FROM b2b_organizations WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(org_id)
        .fetch_one(&mut *tx)
        .await?;

        let new_credit_used = credit_used
            .checked_add(total)
            .ok_or(DomainError::ArithmeticOverflow)?;
        if terms != "net_0" && new_credit_used > credit_limit {
            return Err(DomainError::Conflict {
                code: "B2B_CREDIT_LIMIT_EXCEEDED",
                message: format!(
                    "Quote total {total} + used {credit_used} exceeds credit limit {credit_limit}"
                ),
            });
        }

        let channel_id: Uuid = sqlx::query_scalar(
            "SELECT id FROM sales_channels WHERE store_id = $1 ORDER BY created_at ASC LIMIT 1",
        )
        .bind(store_uuid)
        .fetch_one(&mut *tx)
        .await?;

        let order_id = Uuid::new_v4();
        let order_num = format!(
            "B2B-{}",
            order_id.simple().to_string()[..10].to_ascii_uppercase()
        );
        sqlx::query(
            r#"
            INSERT INTO orders (
                id, store_id, channel_id, customer_email, order_number, currency, tax_inclusive,
                subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor,
                order_status, payment_status, fulfillment_status, return_status
            ) VALUES (
                $1, $2, $3, $4, $5, $6, false,
                $7, 0, 0, $8, $9,
                'confirmed', 'authorized', 'unfulfilled', 'none'
            )
            "#,
        )
        .bind(order_id)
        .bind(store_uuid)
        .bind(channel_id)
        .bind(customer_email.trim().to_ascii_lowercase())
        .bind(&order_num)
        .bind(currency.as_str())
        .bind(sub)
        .bind(tax)
        .bind(total)
        .execute(&mut *tx)
        .await?;

        type QLineRow = (Uuid, Uuid, String, String, i32, i64, i64);
        let qlines: Vec<QLineRow> = sqlx::query_as(
            "SELECT id, variant_id, sku_snapshot, title_snapshot, quantity, unit_price_minor, line_total_minor FROM b2b_quote_lines WHERE store_id = $1 AND quote_id = $2",
        )
        .bind(store_uuid)
        .bind(quote_id)
        .fetch_all(&mut *tx)
        .await?;

        let mut line_views = Vec::with_capacity(qlines.len());
        for (lid, vid, sku, title, qty, up, lt) in qlines {
            sqlx::query(
                r#"
                INSERT INTO order_lines (
                    id, store_id, order_id, variant_id, sku_snapshot, name_snapshot,
                    quantity, unit_amount_minor, subtotal_amount_minor, total_amount_minor
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $9)
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(store_uuid)
            .bind(order_id)
            .bind(vid)
            .bind(&sku)
            .bind(&title)
            .bind(qty)
            .bind(up)
            .bind(lt)
            .execute(&mut *tx)
            .await?;

            line_views.push(B2bQuoteLineView {
                id: lid,
                variant_id: VariantId::from_uuid(vid),
                sku_snapshot: sku,
                title_snapshot: title,
                quantity: qty,
                unit_price_minor: up,
                line_total_minor: lt,
            });
        }

        if terms != "net_0" {
            sqlx::query(
                "UPDATE b2b_organizations SET credit_used_minor = $1, updated_at = now() WHERE store_id = $2 AND id = $3",
            )
            .bind(new_credit_used)
            .bind(store_uuid)
            .bind(org_id)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            "UPDATE b2b_quotes SET status = 'converted', converted_order_id = $1, approved_by = $2, updated_at = now() WHERE store_id = $3 AND id = $4",
        )
        .bind(order_id)
        .bind(actor_id.as_uuid())
        .bind(store_uuid)
        .bind(quote_id)
        .execute(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "b2b.quote.converted".to_string(),
                target_type: "b2b_quote".to_string(),
                target_id: quote_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "order_id": order_id.to_string(),
                    "credit_used_after_minor": if terms == "net_0" { credit_used } else { new_credit_used },
                }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(B2bQuoteView {
            id: quote_id,
            store_id: scope.store_id(),
            organization_id: org_id,
            quote_number,
            currency,
            subtotal_minor: sub,
            tax_minor: tax,
            total_minor: total,
            status: "converted".to_string(),
            converted_order_id: Some(OrderId::from_uuid(order_id)),
            lines: line_views,
            created_at,
        })
    }
}
