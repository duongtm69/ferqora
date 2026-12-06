-- =============================================================================
-- FERQORA PRODUCTION MIGRATION: 0005_phase3_advanced_shipping.down.sql
-- =============================================================================

BEGIN;

ALTER TABLE order_shipping_lines
  DROP COLUMN IF EXISTS rate_breakdown_json,
  DROP COLUMN IF EXISTS destination_snapshot,
  DROP COLUMN IF EXISTS rate_version_snapshot,
  DROP COLUMN IF EXISTS currency,
  DROP COLUMN IF EXISTS discount_amount_minor;

ALTER TABLE product_variants
  DROP COLUMN IF EXISTS shipping_class;

DROP INDEX IF EXISTS shipping_rates_method_currency_active_idx;

ALTER TABLE shipping_rates
  DROP COLUMN IF EXISTS updated_at,
  DROP COLUMN IF EXISTS version,
  DROP COLUMN IF EXISTS active,
  DROP COLUMN IF EXISTS priority,
  DROP COLUMN IF EXISTS free_over_subtotal_minor;

ALTER TABLE shipping_rates
  DROP CONSTRAINT IF EXISTS shipping_rates_rate_type_check;

ALTER TABLE shipping_rates
  ADD CONSTRAINT shipping_rates_rate_type_check
  CHECK (rate_type IN ('flat', 'subtotal_tiered', 'weight_tiered'));

DROP INDEX IF EXISTS shipping_methods_zone_active_priority_idx;

ALTER TABLE shipping_methods
  DROP COLUMN IF EXISTS updated_at,
  DROP COLUMN IF EXISTS version,
  DROP COLUMN IF EXISTS allowed_shipping_classes,
  DROP COLUMN IF EXISTS max_weight_grams,
  DROP COLUMN IF EXISTS priority;

DROP INDEX IF EXISTS shipping_zones_store_active_priority_idx;

ALTER TABLE shipping_zones
  DROP COLUMN IF EXISTS updated_at,
  DROP COLUMN IF EXISTS version,
  DROP COLUMN IF EXISTS is_fallback,
  DROP COLUMN IF EXISTS priority,
  DROP COLUMN IF EXISTS postal_prefixes;

DELETE FROM schema_version WHERE version = 5;

COMMIT;
