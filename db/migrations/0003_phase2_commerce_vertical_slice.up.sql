-- =============================================================================
-- FERQORA PRODUCTION MIGRATION: 0003_phase2_commerce_vertical_slice.up.sql
-- Target: PostgreSQL 16+
-- Purpose: Phase 2 Commerce Vertical Slice schema additions:
--          1. Guest cart ownership token hash (carts.access_token_sha256)
--          2. Manual payment verification evidence & reconciliation status on payment_intents
--          3. Durable webhook raw_payload & out-of-order/duplicate disposition tracking
--          4. Provider-reconciled refund status tracking
-- Safe forward-compatible upgrade from 0002_phase1_operational_indexes.
-- =============================================================================

BEGIN;

ALTER TABLE carts
  ADD COLUMN IF NOT EXISTS access_token_sha256 text;

ALTER TABLE payment_intents
  ADD COLUMN IF NOT EXISTS manual_evidence_ref text,
  ADD COLUMN IF NOT EXISTS manual_verified_by uuid REFERENCES users(id),
  ADD COLUMN IF NOT EXISTS manual_verified_at timestamptz,
  ADD COLUMN IF NOT EXISTS reconciliation_status text NOT NULL DEFAULT 'ok'
    CHECK (reconciliation_status IN ('ok', 'needs_reconciliation', 'compensated'));

ALTER TABLE provider_webhook_events
  ADD COLUMN IF NOT EXISTS raw_payload jsonb,
  ADD COLUMN IF NOT EXISTS disposition text NOT NULL DEFAULT 'processed'
    CHECK (disposition IN ('processed', 'ignored_out_of_order', 'ignored_duplicate', 'failed'));

ALTER TABLE payment_refunds
  ADD COLUMN IF NOT EXISTS provider_status text;

INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
  3,
  '0003_phase2_commerce_vertical_slice',
  encode(digest('0003_phase2_commerce_vertical_slice_v1', 'sha256'), 'hex')
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
