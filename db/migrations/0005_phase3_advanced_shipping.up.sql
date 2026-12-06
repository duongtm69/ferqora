-- =============================================================================
-- FERQORA PRODUCTION MIGRATION: 0005_phase3_advanced_shipping.up.sql
-- Target: PostgreSQL 16+
-- Purpose: Phase 3-04 Advanced Shipping & Rate Resolution Engine
--          1. shipping_zones: postal_prefixes, priority, is_fallback, version, updated_at.
--          2. shipping_methods: priority, max_weight_grams, allowed_shipping_classes, version, updated_at.
--          3. shipping_rates: free_over_subtotal_minor, priority, active, version, updated_at, and 'free' rate_type.
--          4. product_variants: shipping_class for shipping-class eligibility restrictions.
--          5. order_shipping_lines: discount_amount_minor, currency, rate_version_snapshot,
--             destination_snapshot, and rate_breakdown_json for immutable order financial snapshots.
-- Safe forward-compatible upgrade from 0004_phase3_advanced_pricing.
-- =============================================================================

BEGIN;

-- 1. Shipping Zones Enhancements (P3-04-01 & P3-04-02)
ALTER TABLE shipping_zones
  ADD COLUMN IF NOT EXISTS postal_prefixes text[] NOT NULL DEFAULT '{}'::text[],
  ADD COLUMN IF NOT EXISTS priority integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS is_fallback boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

CREATE INDEX IF NOT EXISTS shipping_zones_store_active_priority_idx
  ON shipping_zones(store_id, active, priority DESC);

-- 2. Shipping Methods Enhancements (P3-04-01 & P3-04-03)
ALTER TABLE shipping_methods
  ADD COLUMN IF NOT EXISTS priority integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS max_weight_grams integer CHECK (max_weight_grams IS NULL OR max_weight_grams > 0),
  ADD COLUMN IF NOT EXISTS allowed_shipping_classes text[] NOT NULL DEFAULT '{}'::text[],
  ADD COLUMN IF NOT EXISTS version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

CREATE INDEX IF NOT EXISTS shipping_methods_zone_active_priority_idx
  ON shipping_methods(store_id, zone_id, active, priority DESC);

-- 3. Shipping Rates Enhancements (P3-04-03 & P3-04-04)
ALTER TABLE shipping_rates
  DROP CONSTRAINT IF EXISTS shipping_rates_rate_type_check;

ALTER TABLE shipping_rates
  ADD CONSTRAINT shipping_rates_rate_type_check
  CHECK (rate_type IN ('flat', 'subtotal_tiered', 'weight_tiered', 'free'));

ALTER TABLE shipping_rates
  ADD COLUMN IF NOT EXISTS free_over_subtotal_minor bigint
    CHECK (free_over_subtotal_minor IS NULL OR free_over_subtotal_minor >= 0),
  ADD COLUMN IF NOT EXISTS priority integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS active boolean NOT NULL DEFAULT true,
  ADD COLUMN IF NOT EXISTS version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

CREATE INDEX IF NOT EXISTS shipping_rates_method_currency_active_idx
  ON shipping_rates(store_id, method_id, currency, active, priority DESC);

-- 4. Product Variants Shipping Class
ALTER TABLE product_variants
  ADD COLUMN IF NOT EXISTS shipping_class text NOT NULL DEFAULT 'standard';

-- 5. Immutable Order Shipping Line Snapshot Fields (P3-04-08)
ALTER TABLE order_shipping_lines
  ADD COLUMN IF NOT EXISTS discount_amount_minor bigint NOT NULL DEFAULT 0
    CHECK (discount_amount_minor >= 0),
  ADD COLUMN IF NOT EXISTS currency char(3) REFERENCES currencies(code),
  ADD COLUMN IF NOT EXISTS rate_version_snapshot bigint NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS destination_snapshot jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS rate_breakdown_json jsonb NOT NULL DEFAULT '{}'::jsonb;

INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
  5,
  '0005_phase3_advanced_shipping',
  encode(digest('0005_phase3_advanced_shipping_v1', 'sha256'), 'hex')
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
