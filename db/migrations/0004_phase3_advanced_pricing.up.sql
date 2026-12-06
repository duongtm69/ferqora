-- =============================================================================
-- FERQORA PRODUCTION MIGRATION: 0004_phase3_advanced_pricing.up.sql
-- Target: PostgreSQL 16+
-- Purpose: Phase 3 Advanced Pricing (P3-02) & Promotions/Discounts Engine (P3-03)
--          1. Customer groups & memberships for group-scoped pricing & promotions.
--          2. Price list priority & customer_group_id for deterministic pricing resolution.
--          3. Promotion lifecycle status, priority, stacking policy, code, and eligibility columns.
--          4. Coupon reservation lifecycle ('reserved' -> 'committed' | 'released' | 'expired'),
--             expiry timestamps, checkout session linkage, and idempotency keys.
--          5. Order discount line-allocation metadata for partial-refund awareness.
-- Safe forward-compatible upgrade from 0003_phase2_commerce_vertical_slice.
-- =============================================================================

BEGIN;

-- 1. Customer Groups & Memberships (P3-02 & P3-03 Eligibility)
CREATE TABLE IF NOT EXISTS customer_groups (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  code text NOT NULL CHECK (code ~ '^[a-z0-9_-]{2,64}$'),
  name text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, code),
  UNIQUE (store_id, id)
);

CREATE TABLE IF NOT EXISTS customer_group_memberships (
  store_id uuid NOT NULL,
  customer_group_id uuid NOT NULL,
  customer_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (store_id, customer_group_id, customer_id),
  FOREIGN KEY (store_id, customer_group_id) REFERENCES customer_groups(store_id, id) ON DELETE CASCADE,
  FOREIGN KEY (store_id, customer_id) REFERENCES customers(store_id, id) ON DELETE CASCADE
);

-- 2. Advanced Pricing Engine Additions (P3-02)
ALTER TABLE price_lists
  ADD COLUMN IF NOT EXISTS priority integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS customer_group_id uuid REFERENCES customer_groups(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS price_lists_Lookup_priority_idx
  ON price_lists(store_id, active, priority DESC, is_default ASC);

CREATE INDEX IF NOT EXISTS prices_lookup_variant_currency_qty_idx
  ON prices(store_id, variant_id, currency, min_quantity DESC);

-- 3. Promotions & Discounts Engine Additions (P3-03)
ALTER TABLE promotions
  ADD COLUMN IF NOT EXISTS code text,
  ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'active'
    CHECK (status IN ('draft', 'active', 'paused', 'expired', 'archived')),
  ADD COLUMN IF NOT EXISTS priority integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS stacking_policy text NOT NULL DEFAULT 'combinable'
    CHECK (stacking_policy IN ('exclusive', 'combinable')),
  ADD COLUMN IF NOT EXISTS is_automatic boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS min_quantity integer NOT NULL DEFAULT 1
    CHECK (min_quantity >= 1),
  ADD COLUMN IF NOT EXISTS customer_group_id uuid REFERENCES customer_groups(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS first_order_only boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS version bigint NOT NULL DEFAULT 1
    CHECK (version >= 1),
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

CREATE UNIQUE INDEX IF NOT EXISTS promotions_store_code_unique_idx
  ON promotions(store_id, code)
  WHERE code IS NOT NULL;

CREATE INDEX IF NOT EXISTS promotions_active_priority_idx
  ON promotions(store_id, status, priority DESC);

-- Widen promotion_rules.rule_type check constraint to support product & first_order_only rules
ALTER TABLE promotion_rules
  DROP CONSTRAINT IF EXISTS promotion_rules_rule_type_check;

ALTER TABLE promotion_rules
  ADD CONSTRAINT promotion_rules_rule_type_check
  CHECK (rule_type IN (
    'min_quantity',
    'eligible_category',
    'eligible_product',
    'eligible_variant',
    'customer_segment',
    'first_order_only'
  ));

-- 4. Coupon Codes & Concurrency-Safe Reservation Lifecycle (P3-03-03)
ALTER TABLE coupon_codes
  ADD COLUMN IF NOT EXISTS starts_at timestamptz,
  ADD COLUMN IF NOT EXISTS ends_at timestamptz,
  ADD COLUMN IF NOT EXISTS version bigint NOT NULL DEFAULT 1 CHECK (version >= 1);

ALTER TABLE coupon_redemptions
  ALTER COLUMN order_id DROP NOT NULL;

ALTER TABLE coupon_redemptions
  DROP CONSTRAINT IF EXISTS coupon_redemptions_order_id_key,
  DROP CONSTRAINT IF EXISTS coupon_redemptions_status_check;

ALTER TABLE coupon_redemptions
  ADD COLUMN IF NOT EXISTS promotion_id uuid,
  ADD COLUMN IF NOT EXISTS checkout_session_id uuid,
  ADD COLUMN IF NOT EXISTS customer_email text,
  ADD COLUMN IF NOT EXISTS idempotency_key text,
  ADD COLUMN IF NOT EXISTS expires_at timestamptz,
  ADD COLUMN IF NOT EXISTS committed_at timestamptz,
  ADD COLUMN IF NOT EXISTS released_at timestamptz,
  ADD COLUMN IF NOT EXISTS release_reason text,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE coupon_redemptions
  ADD CONSTRAINT coupon_redemptions_status_check
  CHECK (status IN ('reserved', 'committed', 'released', 'expired'));

CREATE UNIQUE INDEX IF NOT EXISTS coupon_redemptions_idempotency_unique_idx
  ON coupon_redemptions(store_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE INDEX IF NOT EXISTS coupon_redemptions_coupon_status_idx
  ON coupon_redemptions(store_id, coupon_code_id, status);

CREATE INDEX IF NOT EXISTS coupon_redemptions_order_idx
  ON coupon_redemptions(store_id, order_id)
  WHERE order_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS coupon_redemptions_expiry_idx
  ON coupon_redemptions(expires_at)
  WHERE status = 'reserved';

-- 5. Order Discounts Line Allocation Metadata
ALTER TABLE order_discounts
  ADD COLUMN IF NOT EXISTS metadata jsonb NOT NULL DEFAULT '{}'::jsonb;

INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
  4,
  '0004_phase3_advanced_pricing',
  encode(digest('0004_phase3_advanced_pricing_v1', 'sha256'), 'hex')
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
