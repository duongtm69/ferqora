-- =============================================================================
-- FERQORA PRODUCTION MIGRATION: 0004_phase3_advanced_pricing.down.sql
-- =============================================================================

BEGIN;

ALTER TABLE order_discounts
  DROP COLUMN IF EXISTS metadata;

DROP INDEX IF EXISTS coupon_redemptions_expiry_idx;
DROP INDEX IF EXISTS coupon_redemptions_order_idx;
DROP INDEX IF EXISTS coupon_redemptions_coupon_status_idx;
DROP INDEX IF EXISTS coupon_redemptions_idempotency_unique_idx;

ALTER TABLE coupon_redemptions
  DROP CONSTRAINT IF EXISTS coupon_redemptions_status_check,
  DROP COLUMN IF EXISTS updated_at,
  DROP COLUMN IF EXISTS release_reason,
  DROP COLUMN IF EXISTS released_at,
  DROP COLUMN IF EXISTS committed_at,
  DROP COLUMN IF EXISTS expires_at,
  DROP COLUMN IF EXISTS idempotency_key,
  DROP COLUMN IF EXISTS customer_email,
  DROP COLUMN IF EXISTS checkout_session_id,
  DROP COLUMN IF EXISTS promotion_id;

ALTER TABLE coupon_redemptions
  ADD CONSTRAINT coupon_redemptions_status_check
  CHECK (status IN ('committed', 'released'));

ALTER TABLE coupon_codes
  DROP COLUMN IF EXISTS version,
  DROP COLUMN IF EXISTS ends_at,
  DROP COLUMN IF EXISTS starts_at;

DROP INDEX IF EXISTS promotions_active_priority_idx;
DROP INDEX IF EXISTS promotions_store_code_unique_idx;

ALTER TABLE promotions
  DROP COLUMN IF EXISTS updated_at,
  DROP COLUMN IF EXISTS version,
  DROP COLUMN IF EXISTS first_order_only,
  DROP COLUMN IF EXISTS customer_group_id,
  DROP COLUMN IF EXISTS min_quantity,
  DROP COLUMN IF EXISTS is_automatic,
  DROP COLUMN IF EXISTS stacking_policy,
  DROP COLUMN IF EXISTS priority,
  DROP COLUMN IF EXISTS status,
  DROP COLUMN IF EXISTS code;

DROP INDEX IF EXISTS prices_lookup_variant_currency_qty_idx;
DROP INDEX IF EXISTS price_lists_Lookup_priority_idx;

ALTER TABLE price_lists
  DROP COLUMN IF EXISTS customer_group_id,
  DROP COLUMN IF EXISTS priority;

DROP TABLE IF EXISTS customer_group_memberships;
DROP TABLE IF EXISTS customer_groups;

DELETE FROM schema_version WHERE version = 4;

COMMIT;
