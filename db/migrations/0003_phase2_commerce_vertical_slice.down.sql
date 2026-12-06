-- =============================================================================
-- FERQORA PRODUCTION MIGRATION ROLLBACK: 0003_phase2_commerce_vertical_slice.down.sql
-- Target: PostgreSQL 16+
-- =============================================================================

BEGIN;

DELETE FROM schema_version WHERE version = 3 AND name = '0003_phase2_commerce_vertical_slice';

ALTER TABLE payment_refunds
  DROP COLUMN IF EXISTS provider_status;

ALTER TABLE provider_webhook_events
  DROP COLUMN IF EXISTS disposition,
  DROP COLUMN IF EXISTS raw_payload;

ALTER TABLE payment_intents
  DROP COLUMN IF EXISTS reconciliation_status,
  DROP COLUMN IF EXISTS manual_verified_at,
  DROP COLUMN IF EXISTS manual_verified_by,
  DROP COLUMN IF EXISTS manual_evidence_ref;

ALTER TABLE carts
  DROP COLUMN IF EXISTS access_token_sha256;

COMMIT;
