-- =============================================================================
-- FERQORA PRODUCTION MIGRATION ROLLBACK: 0007_phase3_advanced_inventory.down.sql
-- =============================================================================

BEGIN;

DROP INDEX IF EXISTS payment_refunds_return_idx;
ALTER TABLE payment_refunds
  DROP COLUMN IF EXISTS version,
  DROP COLUMN IF EXISTS reconciled_at,
  DROP COLUMN IF EXISTS attempt_count,
  DROP COLUMN IF EXISTS failure_reason,
  DROP COLUMN IF EXISTS return_id;

DROP TABLE IF EXISTS cycle_count_lines;
DROP TABLE IF EXISTS cycle_counts;

DROP TABLE IF EXISTS shipment_lines;

DROP INDEX IF EXISTS returns_store_order_idx;
DROP INDEX IF EXISTS returns_store_idem_uidx;
ALTER TABLE return_lines
  DROP COLUMN IF EXISTS refundable_amount_minor,
  DROP COLUMN IF EXISTS restock_movement_id,
  DROP COLUMN IF EXISTS restocked_at,
  DROP COLUMN IF EXISTS restocked,
  DROP COLUMN IF EXISTS inspection_note,
  DROP COLUMN IF EXISTS inspected_at,
  DROP COLUMN IF EXISTS inspected_by,
  DROP COLUMN IF EXISTS item_condition,
  DROP COLUMN IF EXISTS location_id,
  DROP COLUMN IF EXISTS variant_id;

ALTER TABLE returns
  DROP COLUMN IF EXISTS version,
  DROP COLUMN IF EXISTS resolved_at,
  DROP COLUMN IF EXISTS inspected_at,
  DROP COLUMN IF EXISTS received_at,
  DROP COLUMN IF EXISTS approved_at,
  DROP COLUMN IF EXISTS approved_by,
  DROP COLUMN IF EXISTS requested_by,
  DROP COLUMN IF EXISTS idempotency_key,
  DROP COLUMN IF EXISTS currency,
  DROP COLUMN IF EXISTS refund_amount_minor,
  DROP COLUMN IF EXISTS refund_id,
  DROP COLUMN IF EXISTS resolution_type;

DROP INDEX IF EXISTS shipments_store_idem_uidx;
ALTER TABLE shipments
  DROP COLUMN IF EXISTS updated_at,
  DROP COLUMN IF EXISTS version,
  DROP COLUMN IF EXISTS idempotency_key,
  DROP COLUMN IF EXISTS stock_deducted,
  DROP COLUMN IF EXISTS delivered_at,
  DROP COLUMN IF EXISTS shipped_at,
  DROP COLUMN IF EXISTS status;

ALTER TABLE fulfillment_lines
  DROP CONSTRAINT IF EXISTS fulfillment_lines_conservation_check,
  DROP COLUMN IF EXISTS reservation_id,
  DROP COLUMN IF EXISTS cancelled_quantity,
  DROP COLUMN IF EXISTS fulfilled_quantity,
  DROP COLUMN IF EXISTS allocated_quantity,
  DROP COLUMN IF EXISTS ordered_quantity,
  DROP COLUMN IF EXISTS variant_id;

DROP INDEX IF EXISTS fulfillments_store_order_idx;
DROP INDEX IF EXISTS fulfillments_store_idem_uidx;
ALTER TABLE fulfillments
  DROP COLUMN IF EXISTS updated_by,
  DROP COLUMN IF EXISTS cancelled_at,
  DROP COLUMN IF EXISTS notes,
  DROP COLUMN IF EXISTS idempotency_key,
  DROP COLUMN IF EXISTS version;

DROP TABLE IF EXISTS inventory_reconciliation_exceptions;

DROP INDEX IF EXISTS inventory_movements_variant_loc_idx;
DROP INDEX IF EXISTS inventory_movements_store_idem_uidx;
ALTER TABLE inventory_movements
  DROP COLUMN IF EXISTS idempotency_key,
  DROP COLUMN IF EXISTS return_id,
  DROP COLUMN IF EXISTS reservation_id,
  DROP COLUMN IF EXISTS order_id,
  DROP COLUMN IF EXISTS destination_location_id,
  DROP COLUMN IF EXISTS source_location_id,
  DROP COLUMN IF EXISTS reason_code;

DROP INDEX IF EXISTS inventory_reservations_order_idx;
DROP INDEX IF EXISTS inventory_reservations_store_idem_uidx;
ALTER TABLE inventory_reservations
  DROP CONSTRAINT IF EXISTS inventory_reservations_fulfilled_qty_check,
  DROP COLUMN IF EXISTS fulfilled_quantity,
  DROP COLUMN IF EXISTS fulfilled_at,
  DROP COLUMN IF EXISTS expired_at,
  DROP COLUMN IF EXISTS released_at,
  DROP COLUMN IF EXISTS committed_at,
  DROP COLUMN IF EXISTS release_reason,
  DROP COLUMN IF EXISTS idempotency_key;

DROP INDEX IF EXISTS inventory_locations_store_active_prio_idx;
ALTER TABLE inventory_locations
  DROP COLUMN IF EXISTS updated_at,
  DROP COLUMN IF EXISTS version,
  DROP COLUMN IF EXISTS allow_split_fulfillment,
  DROP COLUMN IF EXISTS shipping_zone_ids,
  DROP COLUMN IF EXISTS capabilities,
  DROP COLUMN IF EXISTS location_type;

DELETE FROM schema_version WHERE version = 7;

COMMIT;
