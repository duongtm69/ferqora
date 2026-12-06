-- =============================================================================
-- FERQORA PRODUCTION MIGRATION: 0007_phase3_advanced_inventory.up.sql
-- Target: PostgreSQL 16+
-- Purpose: Phase 3-06 Advanced Inventory, Fulfillment, Returns & Stock Reconciliation
--          1. inventory_locations: location_type, capabilities, shipping_zone_ids,
--             allow_split_fulfillment, version, updated_at.
--          2. inventory_reservations: idempotency_key, lifecycle timestamps,
--             release_reason, fulfilled_quantity tracking.
--          3. inventory_movements: widened movement_type, reason_code, source/dest
--             locations, order/reservation/return references, idempotency_key.
--          4. inventory_reconciliation_exceptions: durable trail for late payment
--             stock shortages and cycle-count threshold escalations.
--          5. fulfillments, fulfillment_lines, shipments, shipment_lines: full
--             fulfillment state machine, quantity conservation, idempotent shipment
--             stock deduction.
--          6. returns, return_lines: inspection & disposition workflow (restock,
--             quarantine, damaged, scrap, other), idempotent restocking, financial
--             refund linkage.
--          7. cycle_counts, cycle_count_lines: audited physical stock reconciliation.
--          8. payment_refunds: return_id, failure_reason, attempt_count, version.
-- Safe forward-compatible additive upgrade from 0006_phase3_advanced_tax.
-- =============================================================================

BEGIN;

-- 1. Stock Locations Enhancements (P3-06-01 & P3-06-03)
ALTER TABLE inventory_locations
  ADD COLUMN IF NOT EXISTS location_type text NOT NULL DEFAULT 'warehouse'
    CHECK (location_type IN ('warehouse', 'retail_store', 'distribution_center', 'virtual')),
  ADD COLUMN IF NOT EXISTS capabilities text[] NOT NULL DEFAULT ARRAY['ship_to_customer']::text[],
  ADD COLUMN IF NOT EXISTS shipping_zone_ids uuid[] NOT NULL DEFAULT '{}'::uuid[],
  ADD COLUMN IF NOT EXISTS allow_split_fulfillment boolean NOT NULL DEFAULT true,
  ADD COLUMN IF NOT EXISTS version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

CREATE INDEX IF NOT EXISTS inventory_locations_store_active_prio_idx
  ON inventory_locations(store_id, active, priority ASC, id ASC);

-- 2. Inventory Reservations Enhancements (P3-06-01 & P3-06-02)
ALTER TABLE inventory_reservations
  ADD COLUMN IF NOT EXISTS idempotency_key text,
  ADD COLUMN IF NOT EXISTS release_reason text,
  ADD COLUMN IF NOT EXISTS committed_at timestamptz,
  ADD COLUMN IF NOT EXISTS released_at timestamptz,
  ADD COLUMN IF NOT EXISTS expired_at timestamptz,
  ADD COLUMN IF NOT EXISTS fulfilled_at timestamptz,
  ADD COLUMN IF NOT EXISTS fulfilled_quantity integer NOT NULL DEFAULT 0;

ALTER TABLE inventory_reservations
  DROP CONSTRAINT IF EXISTS inventory_reservations_fulfilled_qty_check;
ALTER TABLE inventory_reservations
  ADD CONSTRAINT inventory_reservations_fulfilled_qty_check
  CHECK (fulfilled_quantity >= 0 AND fulfilled_quantity <= quantity);

CREATE UNIQUE INDEX IF NOT EXISTS inventory_reservations_store_idem_uidx
  ON inventory_reservations(store_id, idempotency_key, variant_id, location_id)
  WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS inventory_reservations_order_idx
  ON inventory_reservations(store_id, order_id)
  WHERE order_id IS NOT NULL;

-- 3. Inventory Movements Ledger Enhancements (Append-Only Preserved)
ALTER TABLE inventory_movements
  DROP CONSTRAINT IF EXISTS inventory_movements_movement_type_check;
ALTER TABLE inventory_movements
  ADD CONSTRAINT inventory_movements_movement_type_check
  CHECK (movement_type IN (
    'initial_seed',
    'manual_adjustment',
    'reserve',
    'release_reserve',
    'allocate',
    'fulfill_deduct',
    'return_restock',
    'cycle_count_adjustment',
    'quarantine_in',
    'damaged_write_off',
    'scrap_write_off'
  ));

ALTER TABLE inventory_movements
  ADD COLUMN IF NOT EXISTS reason_code text,
  ADD COLUMN IF NOT EXISTS source_location_id uuid,
  ADD COLUMN IF NOT EXISTS destination_location_id uuid,
  ADD COLUMN IF NOT EXISTS order_id uuid,
  ADD COLUMN IF NOT EXISTS reservation_id uuid,
  ADD COLUMN IF NOT EXISTS return_id uuid,
  ADD COLUMN IF NOT EXISTS idempotency_key text;

CREATE UNIQUE INDEX IF NOT EXISTS inventory_movements_store_idem_uidx
  ON inventory_movements(store_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS inventory_movements_variant_loc_idx
  ON inventory_movements(store_id, variant_id, location_id, occurred_at DESC);

-- 4. Inventory Reconciliation Exceptions (Late payment shortage & threshold alerts)
CREATE TABLE IF NOT EXISTS inventory_reconciliation_exceptions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  order_id uuid,
  payment_intent_id uuid,
  reservation_id uuid,
  variant_id uuid NOT NULL,
  location_id uuid NOT NULL,
  requested_quantity integer NOT NULL CHECK (requested_quantity > 0),
  available_quantity bigint NOT NULL,
  exception_type text NOT NULL
    CHECK (exception_type IN ('late_payment_stock_shortage', 'allocation_mismatch', 'cycle_count_threshold_exceeded')),
  resolution_status text NOT NULL DEFAULT 'open'
    CHECK (resolution_status IN ('open', 'refund_initiated', 'reallocated', 'manually_resolved')),
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  resolved_by uuid REFERENCES users(id) ON DELETE SET NULL,
  resolved_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, variant_id) REFERENCES product_variants(store_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (store_id, location_id) REFERENCES inventory_locations(store_id, id) ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS inv_recon_exc_store_status_idx
  ON inventory_reconciliation_exceptions(store_id, resolution_status, created_at DESC);

-- 5. Fulfillment, Fulfillment Lines, Shipments & Shipment Lines (P3-06-04)
ALTER TABLE fulfillments
  DROP CONSTRAINT IF EXISTS fulfillments_status_check;
ALTER TABLE fulfillments
  ADD CONSTRAINT fulfillments_status_check
  CHECK (status IN (
    'pending',
    'allocated',
    'picking',
    'packed',
    'shipped',
    'delivered',
    'on_hold',
    'partially_fulfilled',
    'cancelled'
  ));

ALTER TABLE fulfillments
  ADD COLUMN IF NOT EXISTS version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  ADD COLUMN IF NOT EXISTS idempotency_key text,
  ADD COLUMN IF NOT EXISTS notes text,
  ADD COLUMN IF NOT EXISTS cancelled_at timestamptz,
  ADD COLUMN IF NOT EXISTS updated_by uuid REFERENCES users(id) ON DELETE SET NULL;

CREATE UNIQUE INDEX IF NOT EXISTS fulfillments_store_idem_uidx
  ON fulfillments(store_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS fulfillments_store_order_idx
  ON fulfillments(store_id, order_id, created_at DESC);

ALTER TABLE fulfillment_lines
  ADD COLUMN IF NOT EXISTS variant_id uuid,
  ADD COLUMN IF NOT EXISTS ordered_quantity integer NOT NULL DEFAULT 0 CHECK (ordered_quantity >= 0),
  ADD COLUMN IF NOT EXISTS allocated_quantity integer NOT NULL DEFAULT 0 CHECK (allocated_quantity >= 0),
  ADD COLUMN IF NOT EXISTS fulfilled_quantity integer NOT NULL DEFAULT 0 CHECK (fulfilled_quantity >= 0),
  ADD COLUMN IF NOT EXISTS cancelled_quantity integer NOT NULL DEFAULT 0 CHECK (cancelled_quantity >= 0),
  ADD COLUMN IF NOT EXISTS reservation_id uuid;

ALTER TABLE fulfillment_lines
  DROP CONSTRAINT IF EXISTS fulfillment_lines_conservation_check;
ALTER TABLE fulfillment_lines
  ADD CONSTRAINT fulfillment_lines_conservation_check
  CHECK (fulfilled_quantity <= quantity AND cancelled_quantity <= quantity AND (fulfilled_quantity + cancelled_quantity) <= quantity);

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'fulfillment_lines_store_id_id_key'
  ) THEN
    ALTER TABLE fulfillment_lines ADD CONSTRAINT fulfillment_lines_store_id_id_key UNIQUE (store_id, id);
  END IF;
END $$;

ALTER TABLE shipments
  ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'in_transit'
    CHECK (status IN ('pending', 'in_transit', 'out_for_delivery', 'delivered', 'exception', 'cancelled')),
  ADD COLUMN IF NOT EXISTS shipped_at timestamptz,
  ADD COLUMN IF NOT EXISTS delivered_at timestamptz,
  ADD COLUMN IF NOT EXISTS stock_deducted boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS idempotency_key text,
  ADD COLUMN IF NOT EXISTS version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'shipments_store_id_id_key'
  ) THEN
    ALTER TABLE shipments ADD CONSTRAINT shipments_store_id_id_key UNIQUE (store_id, id);
  END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS shipments_store_idem_uidx
  ON shipments(store_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS shipment_lines (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  shipment_id uuid NOT NULL,
  fulfillment_line_id uuid NOT NULL,
  order_line_id uuid NOT NULL,
  variant_id uuid,
  quantity integer NOT NULL CHECK (quantity > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (shipment_id, fulfillment_line_id),
  FOREIGN KEY (store_id, shipment_id) REFERENCES shipments(store_id, id) ON DELETE CASCADE,
  FOREIGN KEY (store_id, fulfillment_line_id) REFERENCES fulfillment_lines(store_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (store_id, order_line_id) REFERENCES order_lines(store_id, id) ON DELETE RESTRICT
);

-- 6. Returns & Return Lines Enhancements (P3-06-05)
ALTER TABLE returns
  DROP CONSTRAINT IF EXISTS returns_status_check;
ALTER TABLE returns
  ADD CONSTRAINT returns_status_check
  CHECK (status IN (
    'requested',
    'approved',
    'in_transit',
    'received',
    'inspected',
    'resolved',
    'completed',
    'rejected',
    'cancelled'
  ));

ALTER TABLE returns
  ADD COLUMN IF NOT EXISTS resolution_type text NOT NULL DEFAULT 'refund'
    CHECK (resolution_type IN ('refund', 'store_credit', 'exchange')),
  ADD COLUMN IF NOT EXISTS refund_id uuid,
  ADD COLUMN IF NOT EXISTS refund_amount_minor bigint CHECK (refund_amount_minor IS NULL OR refund_amount_minor >= 0),
  ADD COLUMN IF NOT EXISTS currency char(3) REFERENCES currencies(code),
  ADD COLUMN IF NOT EXISTS idempotency_key text,
  ADD COLUMN IF NOT EXISTS requested_by uuid REFERENCES users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS approved_by uuid REFERENCES users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS approved_at timestamptz,
  ADD COLUMN IF NOT EXISTS received_at timestamptz,
  ADD COLUMN IF NOT EXISTS inspected_at timestamptz,
  ADD COLUMN IF NOT EXISTS resolved_at timestamptz,
  ADD COLUMN IF NOT EXISTS version bigint NOT NULL DEFAULT 1 CHECK (version >= 1);

CREATE UNIQUE INDEX IF NOT EXISTS returns_store_idem_uidx
  ON returns(store_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS returns_store_order_idx
  ON returns(store_id, order_id, created_at DESC);

ALTER TABLE return_lines
  DROP CONSTRAINT IF EXISTS return_lines_restock_disposition_check;
ALTER TABLE return_lines
  ADD CONSTRAINT return_lines_restock_disposition_check
  CHECK (restock_disposition IN ('pending', 'restock', 'quarantine', 'damaged', 'scrap', 'write_off', 'other'));

ALTER TABLE return_lines
  ADD COLUMN IF NOT EXISTS variant_id uuid,
  ADD COLUMN IF NOT EXISTS location_id uuid,
  ADD COLUMN IF NOT EXISTS item_condition text
    CHECK (item_condition IS NULL OR item_condition IN ('unopened', 'like_new', 'opened', 'damaged', 'defective', 'missing_parts')),
  ADD COLUMN IF NOT EXISTS inspected_by uuid REFERENCES users(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS inspected_at timestamptz,
  ADD COLUMN IF NOT EXISTS inspection_note text,
  ADD COLUMN IF NOT EXISTS restocked boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS restocked_at timestamptz,
  ADD COLUMN IF NOT EXISTS restock_movement_id uuid,
  ADD COLUMN IF NOT EXISTS refundable_amount_minor bigint NOT NULL DEFAULT 0 CHECK (refundable_amount_minor >= 0);

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'return_lines_store_id_id_key'
  ) THEN
    ALTER TABLE return_lines ADD CONSTRAINT return_lines_store_id_id_key UNIQUE (store_id, id);
  END IF;
END $$;

-- Update return quantity cap trigger so cancelled returns are also excluded and partial fulfillments work accurately
CREATE OR REPLACE FUNCTION fn_enforce_return_quantity_cap()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  v_shipped_qty integer;
  v_existing_returned_qty integer;
BEGIN
  PERFORM 1 FROM order_lines WHERE id = NEW.order_line_id AND store_id = NEW.store_id FOR UPDATE;

  SELECT COALESCE(SUM(
           CASE
             WHEN fl.fulfilled_quantity > 0 THEN fl.fulfilled_quantity
             WHEN f.status IN ('shipped', 'delivered') THEN fl.quantity
             ELSE 0
           END
         ), 0)
    INTO v_shipped_qty
    FROM fulfillment_lines fl
    JOIN fulfillments f ON f.id = fl.fulfillment_id
   WHERE fl.order_line_id = NEW.order_line_id
     AND f.status IN ('shipped', 'delivered', 'partially_fulfilled');

  SELECT COALESCE(SUM(rl.quantity), 0)
    INTO v_existing_returned_qty
    FROM return_lines rl
    JOIN returns r ON r.id = rl.return_id
   WHERE rl.order_line_id = NEW.order_line_id
     AND rl.id <> COALESCE(NEW.id, '00000000-0000-0000-0000-000000000000'::uuid)
     AND r.status NOT IN ('rejected', 'cancelled');

  IF (v_existing_returned_qty + NEW.quantity) > v_shipped_qty THEN
    RAISE EXCEPTION 'RETURN_QUANTITY_EXCEEDED: Cannot return % units (shipped: %)',
      (v_existing_returned_qty + NEW.quantity), v_shipped_qty
      USING ERRCODE = 'check_violation';
  END IF;

  RETURN NEW;
END;
$$;

-- 7. Cycle Counts & Stock Reconciliation (P3-06-06)
CREATE TABLE IF NOT EXISTS cycle_counts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  location_id uuid NOT NULL,
  status text NOT NULL DEFAULT 'open'
    CHECK (status IN ('open', 'submitted', 'approved', 'closed', 'cancelled')),
  reason_code text NOT NULL DEFAULT 'scheduled_cycle_count',
  discrepancy_threshold bigint NOT NULL DEFAULT 0 CHECK (discrepancy_threshold >= 0),
  requires_escalation boolean NOT NULL DEFAULT false,
  notes text,
  idempotency_key text,
  started_by uuid REFERENCES users(id) ON DELETE SET NULL,
  submitted_by uuid REFERENCES users(id) ON DELETE SET NULL,
  approved_by uuid REFERENCES users(id) ON DELETE SET NULL,
  started_at timestamptz NOT NULL DEFAULT now(),
  submitted_at timestamptz,
  approved_at timestamptz,
  closed_at timestamptz,
  version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, location_id) REFERENCES inventory_locations(store_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX IF NOT EXISTS cycle_counts_store_idem_uidx
  ON cycle_counts(store_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS cycle_counts_store_status_idx
  ON cycle_counts(store_id, status, created_at DESC);

CREATE TABLE IF NOT EXISTS cycle_count_lines (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  cycle_count_id uuid NOT NULL,
  balance_id uuid NOT NULL,
  variant_id uuid NOT NULL,
  expected_on_hand bigint NOT NULL CHECK (expected_on_hand >= 0),
  reserved_snapshot bigint NOT NULL CHECK (reserved_snapshot >= 0),
  allocated_snapshot bigint NOT NULL CHECK (allocated_snapshot >= 0),
  counted_on_hand bigint CHECK (counted_on_hand IS NULL OR counted_on_hand >= 0),
  variance bigint GENERATED ALWAYS AS (
    CASE WHEN counted_on_hand IS NULL THEN NULL ELSE counted_on_hand - expected_on_hand END
  ) STORED,
  adjustment_applied boolean NOT NULL DEFAULT false,
  adjustment_movement_id uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (cycle_count_id, variant_id),
  FOREIGN KEY (store_id, cycle_count_id) REFERENCES cycle_counts(store_id, id) ON DELETE CASCADE,
  FOREIGN KEY (store_id, balance_id) REFERENCES inventory_balances(store_id, id) ON DELETE RESTRICT
);

-- 8. Payment Refunds Reconciliation Columns (P3-06-05)
ALTER TABLE payment_refunds
  ADD COLUMN IF NOT EXISTS return_id uuid,
  ADD COLUMN IF NOT EXISTS failure_reason text,
  ADD COLUMN IF NOT EXISTS attempt_count integer NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  ADD COLUMN IF NOT EXISTS reconciled_at timestamptz,
  ADD COLUMN IF NOT EXISTS version bigint NOT NULL DEFAULT 1 CHECK (version >= 1);

CREATE INDEX IF NOT EXISTS payment_refunds_return_idx
  ON payment_refunds(store_id, return_id)
  WHERE return_id IS NOT NULL;

INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
  7,
  '0007_phase3_advanced_inventory',
  encode(digest('0007_phase3_advanced_inventory_v1', 'sha256'), 'hex')
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
