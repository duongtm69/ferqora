-- =============================================================================
-- FERQORA PRODUCTION MIGRATION ROLLBACK: 0008_phase3_unified_commerce_calculation.down.sql
-- =============================================================================

BEGIN;

ALTER TABLE checkout_sessions
  DROP CONSTRAINT IF EXISTS checkout_sessions_check;

ALTER TABLE checkout_sessions
  DROP COLUMN IF EXISTS tax_inclusive;

ALTER TABLE checkout_sessions
  ADD CONSTRAINT checkout_sessions_check
  CHECK (total_minor = subtotal_minor + tax_minor + shipping_minor - discount_minor);

DELETE FROM schema_version WHERE version = 8;

COMMIT;
