//! Wave 3 M3.2: Atomic Component Stock Reservation for Composite Bundles (`bundles.rs`).
//!
//! Expands bundle BOMs, sorts `(variant_id, location_id)` in canonical ascending order,
//! locks all component balance rows `FOR UPDATE OF ib`, and fails atomically with ZERO partial
//! deduction if any component has insufficient stock.

use std::collections::BTreeMap;

use ferqora_foundation::{DomainError, LocationId, VariantId};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleComponentReservation {
    pub component_variant_id: VariantId,
    pub location_id: LocationId,
    pub quantity_reserved: i32,
}

pub struct PgBundleInventoryRepository;

impl PgBundleInventoryRepository {
    pub async fn reserve_bundle_atomic(
        pool: &PgPool,
        scope: StoreScopeGuard,
        parent_variant_id: VariantId,
        bundle_quantity: i32,
    ) -> Result<Vec<BundleComponentReservation>, DomainError> {
        if bundle_quantity <= 0 {
            return Err(DomainError::Validation {
                code: "INVALID_BUNDLE_QUANTITY",
                message: "bundle_quantity must be > 0".to_string(),
            });
        }
        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;

        let comp_rows: Vec<(Uuid, i32)> = sqlx::query_as(
            r#"
            SELECT pbc.component_variant_id, pbc.quantity_per_unit
              FROM product_bundles pb
              JOIN product_bundle_components pbc ON pbc.store_id = pb.store_id AND pbc.bundle_id = pb.id
             WHERE pb.store_id = $1 AND pb.parent_variant_id = $2 AND pb.active = true
             ORDER BY pbc.component_variant_id ASC
            "#,
        )
        .bind(store_uuid)
        .bind(parent_variant_id.as_uuid())
        .fetch_all(&mut *tx)
        .await?;

        if comp_rows.is_empty() {
            return Err(DomainError::NotFound {
                code: "BUNDLE_NOT_FOUND",
                message: format!("Active bundle for variant {parent_variant_id} not found"),
            });
        }

        let mut needed_by_comp: BTreeMap<Uuid, i64> = BTreeMap::new();
        for (cid, q_per) in comp_rows {
            let need = i64::from(bundle_quantity)
                .checked_mul(i64::from(q_per))
                .ok_or(DomainError::ArithmeticOverflow)?;
            let entry = needed_by_comp.entry(cid).or_insert(0);
            *entry = entry
                .checked_add(need)
                .ok_or(DomainError::ArithmeticOverflow)?;
        }

        let comp_ids: Vec<Uuid> = needed_by_comp.keys().copied().collect();
        // Canonical ordered lock on inventory_balances prevents deadlocks and partial deductions
        let bal_rows: Vec<(Uuid, Uuid, i64)> = sqlx::query_as(
            r#"
            SELECT ib.variant_id, ib.location_id, (ib.on_hand - ib.reserved - ib.allocated) AS available
              FROM inventory_balances ib
              JOIN inventory_locations loc ON loc.store_id = ib.store_id AND loc.id = ib.location_id
             WHERE ib.store_id = $1 AND ib.variant_id = ANY($2) AND loc.active = true
             ORDER BY ib.variant_id ASC, ib.location_id ASC
             FOR UPDATE OF ib
            "#,
        )
        .bind(store_uuid)
        .bind(&comp_ids)
        .fetch_all(&mut *tx)
        .await?;

        let mut by_comp: BTreeMap<Uuid, Vec<(Uuid, i64)>> = BTreeMap::new();
        for (vid, lid, avail) in bal_rows {
            if avail > 0 {
                by_comp.entry(vid).or_default().push((lid, avail));
            }
        }

        let mut plan = Vec::new();
        for (cid, needed) in needed_by_comp {
            let mut rem = needed;
            for (lid, avail) in by_comp.remove(&cid).unwrap_or_default() {
                if rem <= 0 {
                    break;
                }
                let take = avail.min(rem);
                if take > 0 {
                    plan.push((cid, lid, take));
                    rem -= take;
                }
            }
            if rem > 0 {
                return Err(DomainError::Conflict {
                    code: "INSUFFICIENT_BUNDLE_COMPONENT_STOCK",
                    message: format!("Insufficient stock for bundle component variant {cid}"),
                });
            }
        }

        let mut reserved = Vec::with_capacity(plan.len());
        for (cid, lid, qty) in plan {
            sqlx::query(
                r#"
                UPDATE inventory_balances
                   SET reserved = reserved + $1, version = version + 1, updated_at = now()
                 WHERE store_id = $2 AND variant_id = $3 AND location_id = $4
                "#,
            )
            .bind(qty)
            .bind(store_uuid)
            .bind(cid)
            .bind(lid)
            .execute(&mut *tx)
            .await?;

            reserved.push(BundleComponentReservation {
                component_variant_id: VariantId::from_uuid(cid),
                location_id: LocationId::from_uuid(lid),
                quantity_reserved: i32::try_from(qty).unwrap_or(i32::MAX),
            });
        }

        tx.commit().await?;
        Ok(reserved)
    }
}
