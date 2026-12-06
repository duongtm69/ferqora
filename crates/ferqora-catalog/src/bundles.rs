//! Wave 3 M3.2: Composite Products, Fixed Bundles & Grouped Kits (`bundles.rs`).

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use ferqora_foundation::{DomainError, ProductId, RequestId, StoreId, UserId, VariantId};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleComponentView {
    pub component_variant_id: VariantId,
    pub quantity_per_unit: i32,
    pub position: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProductBundleView {
    pub id: Uuid,
    pub store_id: StoreId,
    pub parent_product_id: ProductId,
    pub parent_variant_id: VariantId,
    pub bundle_kind: String,
    pub pricing_mode: String,
    pub active: bool,
    pub components: Vec<BundleComponentView>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertBundleComponentInput {
    pub component_variant_id: VariantId,
    pub quantity_per_unit: i32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertBundleInput {
    pub parent_product_id: ProductId,
    pub parent_variant_id: VariantId,
    pub bundle_kind: String,
    pub pricing_mode: String,
    pub components: Vec<UpsertBundleComponentInput>,
}

pub struct PgBundleRepository;

impl PgBundleRepository {
    pub async fn upsert_bundle(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &UpsertBundleInput,
    ) -> Result<ProductBundleView, DomainError> {
        let kind = input.bundle_kind.trim();
        if !matches!(kind, "fixed_bundle" | "grouped_kit") {
            return Err(DomainError::Validation {
                code: "INVALID_BUNDLE_KIND",
                message: "bundle_kind must be fixed_bundle or grouped_kit".to_string(),
            });
        }
        let pricing = input.pricing_mode.trim();
        if !matches!(pricing, "fixed_bundle_price" | "sum_of_components") {
            return Err(DomainError::Validation {
                code: "INVALID_BUNDLE_PRICING_MODE",
                message: "pricing_mode must be fixed_bundle_price or sum_of_components".to_string(),
            });
        }
        if input.components.is_empty() {
            return Err(DomainError::Validation {
                code: "EMPTY_BUNDLE_COMPONENTS",
                message: "Bundle requires at least one component variant".to_string(),
            });
        }
        let mut seen = BTreeSet::new();
        for c in &input.components {
            if c.component_variant_id == input.parent_variant_id {
                return Err(DomainError::Validation {
                    code: "BUNDLE_SELF_CYCLE",
                    message: "Bundle cannot reference its own parent variant as a component"
                        .to_string(),
                });
            }
            if c.quantity_per_unit <= 0 || !seen.insert(c.component_variant_id.as_uuid()) {
                return Err(DomainError::Validation {
                    code: "INVALID_BUNDLE_COMPONENT",
                    message: "Each bundle component must be unique with quantity_per_unit > 0"
                        .to_string(),
                });
            }
        }

        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;
        let (bundle_id, updated_at): (Uuid, DateTime<Utc>) = sqlx::query_as(
            r#"
            INSERT INTO product_bundles (
                id, store_id, parent_product_id, parent_variant_id, bundle_kind, pricing_mode, active, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, true, now())
            ON CONFLICT (store_id, parent_variant_id) DO UPDATE SET
                parent_product_id = EXCLUDED.parent_product_id,
                bundle_kind = EXCLUDED.bundle_kind,
                pricing_mode = EXCLUDED.pricing_mode,
                active = true,
                updated_at = now()
            RETURNING id, updated_at
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_uuid)
        .bind(input.parent_product_id.as_uuid())
        .bind(input.parent_variant_id.as_uuid())
        .bind(kind)
        .bind(pricing)
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM product_bundle_components WHERE store_id = $1 AND bundle_id = $2")
            .bind(store_uuid)
            .bind(bundle_id)
            .execute(&mut *tx)
            .await?;

        let mut comps = Vec::with_capacity(input.components.len());
        for (idx, c) in input.components.iter().enumerate() {
            let pos = i32::try_from(idx).unwrap_or(0);
            sqlx::query(
                r#"
                INSERT INTO product_bundle_components (
                    id, store_id, bundle_id, component_variant_id, quantity_per_unit, position
                ) VALUES ($1, $2, $3, $4, $5, $6)
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(store_uuid)
            .bind(bundle_id)
            .bind(c.component_variant_id.as_uuid())
            .bind(c.quantity_per_unit)
            .bind(pos)
            .execute(&mut *tx)
            .await?;

            comps.push(BundleComponentView {
                component_variant_id: c.component_variant_id,
                quantity_per_unit: c.quantity_per_unit,
                position: pos,
            });
        }

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "catalog.bundle.upserted".to_string(),
                target_type: "product_bundle".to_string(),
                target_id: bundle_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "parent_variant_id": input.parent_variant_id.as_uuid().to_string(),
                    "components_count": comps.len(),
                }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(ProductBundleView {
            id: bundle_id,
            store_id: scope.store_id(),
            parent_product_id: input.parent_product_id,
            parent_variant_id: input.parent_variant_id,
            bundle_kind: kind.to_string(),
            pricing_mode: pricing.to_string(),
            active: true,
            components: comps,
            updated_at,
        })
    }

    pub async fn list_bundles(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<Vec<ProductBundleView>, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type Row = (Uuid, Uuid, Uuid, String, String, bool, DateTime<Utc>);
        let rows: Vec<Row> = sqlx::query_as(
            r#"
            SELECT id, parent_product_id, parent_variant_id, bundle_kind, pricing_mode, active, updated_at
              FROM product_bundles
             WHERE store_id = $1
             ORDER BY updated_at DESC
             LIMIT 100
            "#,
        )
        .bind(store_uuid)
        .fetch_all(pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let comp_rows: Vec<(Uuid, i32, i32)> = sqlx::query_as(
                "SELECT component_variant_id, quantity_per_unit, position FROM product_bundle_components WHERE store_id = $1 AND bundle_id = $2 ORDER BY position ASC",
            )
            .bind(store_uuid)
            .bind(r.0)
            .fetch_all(pool)
            .await?;
            out.push(ProductBundleView {
                id: r.0,
                store_id: scope.store_id(),
                parent_product_id: ProductId::from_uuid(r.1),
                parent_variant_id: VariantId::from_uuid(r.2),
                bundle_kind: r.3,
                pricing_mode: r.4,
                active: r.5,
                components: comp_rows
                    .into_iter()
                    .map(|(cid, q, p)| BundleComponentView {
                        component_variant_id: VariantId::from_uuid(cid),
                        quantity_per_unit: q,
                        position: p,
                    })
                    .collect(),
                updated_at: r.6,
            });
        }
        Ok(out)
    }
}
