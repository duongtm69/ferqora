//! Wave 3 M3.1: B2B Organizations, Members & Contract Credit Limits (`b2b.rs`).

use chrono::{DateTime, Utc};
use ferqora_foundation::{CurrencyCode, CustomerId, DomainError, RequestId, StoreId, UserId};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct B2bOrganizationView {
    pub id: Uuid,
    pub store_id: StoreId,
    pub slug: String,
    pub name: String,
    pub tax_id: Option<String>,
    pub payment_terms: String,
    pub credit_limit_minor: i64,
    pub credit_used_minor: i64,
    pub currency: CurrencyCode,
    pub price_list_id: Option<Uuid>,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct B2bMemberView {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub customer_id: CustomerId,
    pub role: String,
    pub approval_limit_minor: Option<i64>,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateB2bOrganizationInput {
    pub slug: String,
    pub name: String,
    pub tax_id: Option<String>,
    pub payment_terms: String,
    pub credit_limit_minor: i64,
    pub currency: CurrencyCode,
    pub price_list_id: Option<Uuid>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AddB2bMemberInput {
    pub customer_id: CustomerId,
    pub role: String,
    pub approval_limit_minor: Option<i64>,
}

pub struct PgB2bOrganizationRepository;

impl PgB2bOrganizationRepository {
    pub async fn create_organization(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &CreateB2bOrganizationInput,
    ) -> Result<B2bOrganizationView, DomainError> {
        let slug = input.slug.trim().to_ascii_lowercase();
        if slug.len() < 2 || slug.len() > 63 {
            return Err(DomainError::Validation {
                code: "INVALID_B2B_ORG_SLUG",
                message: "B2B organization slug must be 2..63 characters".to_string(),
            });
        }
        let terms = input.payment_terms.trim();
        if !matches!(terms, "net_0" | "net_15" | "net_30" | "net_60") {
            return Err(DomainError::Validation {
                code: "INVALID_PAYMENT_TERMS",
                message: "payment_terms must be net_0, net_15, net_30, or net_60".to_string(),
            });
        }
        if input.credit_limit_minor < 0 {
            return Err(DomainError::Validation {
                code: "INVALID_CREDIT_LIMIT",
                message: "credit_limit_minor must be >= 0".to_string(),
            });
        }

        let store_uuid = scope.store_id().as_uuid();
        let org_id = Uuid::new_v4();
        let mut tx = pool.begin().await?;
        let created_at: DateTime<Utc> = sqlx::query_scalar(
            r#"
            INSERT INTO b2b_organizations (
                id, store_id, slug, name, tax_id, payment_terms, credit_limit_minor,
                credit_used_minor, currency, price_list_id, status
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, 0, $8, $9, 'active')
            RETURNING created_at
            "#,
        )
        .bind(org_id)
        .bind(store_uuid)
        .bind(&slug)
        .bind(input.name.trim())
        .bind(input.tax_id.as_deref())
        .bind(terms)
        .bind(input.credit_limit_minor)
        .bind(input.currency.as_str())
        .bind(input.price_list_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            if e.to_string().contains("duplicate key") {
                DomainError::Conflict {
                    code: "B2B_ORG_SLUG_EXISTS",
                    message: format!("Organization slug '{slug}' already exists"),
                }
            } else {
                DomainError::from(e)
            }
        })?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "b2b.organization.created".to_string(),
                target_type: "b2b_organization".to_string(),
                target_id: org_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "slug": slug,
                    "payment_terms": terms,
                    "credit_limit_minor": input.credit_limit_minor,
                }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(B2bOrganizationView {
            id: org_id,
            store_id: scope.store_id(),
            slug,
            name: input.name.trim().to_string(),
            tax_id: input.tax_id.clone(),
            payment_terms: terms.to_string(),
            credit_limit_minor: input.credit_limit_minor,
            credit_used_minor: 0,
            currency: input.currency,
            price_list_id: input.price_list_id,
            status: "active".to_string(),
            created_at,
        })
    }

    pub async fn list_organizations(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<Vec<B2bOrganizationView>, DomainError> {
        type Row = (
            Uuid,
            String,
            String,
            Option<String>,
            String,
            i64,
            i64,
            String,
            Option<Uuid>,
            String,
            DateTime<Utc>,
        );
        let rows: Vec<Row> = sqlx::query_as(
            r#"
            SELECT id, slug, name, tax_id, payment_terms, credit_limit_minor, credit_used_minor,
                   trim(currency), price_list_id, status, created_at
              FROM b2b_organizations
             WHERE store_id = $1
             ORDER BY created_at DESC
             LIMIT 100
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .fetch_all(pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(B2bOrganizationView {
                id: r.0,
                store_id: scope.store_id(),
                slug: r.1,
                name: r.2,
                tax_id: r.3,
                payment_terms: r.4,
                credit_limit_minor: r.5,
                credit_used_minor: r.6,
                currency: r.7.parse()?,
                price_list_id: r.8,
                status: r.9,
                created_at: r.10,
            });
        }
        Ok(out)
    }

    pub async fn add_member(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        organization_id: Uuid,
        input: &AddB2bMemberInput,
    ) -> Result<B2bMemberView, DomainError> {
        let role = input.role.trim();
        if !matches!(role, "buyer" | "approver" | "admin") {
            return Err(DomainError::Validation {
                code: "INVALID_B2B_MEMBER_ROLE",
                message: "role must be buyer, approver, or admin".to_string(),
            });
        }
        let store_uuid = scope.store_id().as_uuid();
        let mem_id = Uuid::new_v4();
        let mut tx = pool.begin().await?;
        let created_at: DateTime<Utc> = sqlx::query_scalar(
            r#"
            INSERT INTO b2b_organization_members (
                id, store_id, organization_id, customer_id, role, approval_limit_minor, status
            ) VALUES ($1, $2, $3, $4, $5, $6, 'active')
            ON CONFLICT (store_id, organization_id, customer_id) DO UPDATE SET
                role = EXCLUDED.role,
                approval_limit_minor = EXCLUDED.approval_limit_minor,
                status = 'active'
            RETURNING created_at
            "#,
        )
        .bind(mem_id)
        .bind(store_uuid)
        .bind(organization_id)
        .bind(input.customer_id.as_uuid())
        .bind(role)
        .bind(input.approval_limit_minor)
        .fetch_one(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "b2b.member.upserted".to_string(),
                target_type: "b2b_organization".to_string(),
                target_id: organization_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "customer_id": input.customer_id.as_uuid().to_string(),
                    "role": role,
                }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(B2bMemberView {
            id: mem_id,
            organization_id,
            customer_id: input.customer_id,
            role: role.to_string(),
            approval_limit_minor: input.approval_limit_minor,
            status: "active".to_string(),
            created_at,
        })
    }
}
