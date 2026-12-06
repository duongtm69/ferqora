-- =============================================================================
-- FERQORA PRODUCTION MIGRATION: 0008_phase3_unified_commerce_calculation.up.sql
-- Target: PostgreSQL 16+
-- Purpose: Phase 3-07 Unified Commerce Calculation
--          1. Add `tax_inclusive boolean NOT NULL DEFAULT false` to `checkout_sessions`.
--          2. Align `checkout_sessions` total conservation CHECK constraint with `orders`
--             so both tax-exclusive (`total = subtotal - discount + shipping + tax`) and
--             tax-inclusive (`total = subtotal - discount + shipping` with `tax <= total`)
--             quotes persist cleanly with strict DB-enforced financial conservation.
-- Safe forward-compatible additive upgrade from 0007_phase3_advanced_inventory.
-- =============================================================================

BEGIN;

ALTER TABLE checkout_sessions
  ADD COLUMN IF NOT EXISTS tax_inclusive boolean NOT NULL DEFAULT false;

ALTER TABLE checkout_sessions
  DROP CONSTRAINT IF EXISTS checkout_sessions_check;

ALTER TABLE checkout_sessions
  ADD CONSTRAINT checkout_sessions_check
  CHECK (
    (tax_inclusive = false AND total_minor = subtotal_minor + tax_minor + shipping_minor - discount_minor)
    OR
    (tax_inclusive = true AND total_minor = subtotal_minor + shipping_minor - discount_minor AND tax_minor <= total_minor)
  );

INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
  8,
  '0008_phase3_unified_commerce_calculation',
  encode(digest('0008_phase3_unified_commerce_calculation_v1', 'sha256'), 'hex')
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
