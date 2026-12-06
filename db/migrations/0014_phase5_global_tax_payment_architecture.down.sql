-- Down migration for 0014_phase5_global_tax_payment_architecture (development/rollback only)

BEGIN;

ALTER TABLE payment_refunds
  DROP COLUMN IF EXISTS credit_note_ref,
  DROP COLUMN IF EXISTS tax_allocation_snapshot_json,
  DROP COLUMN IF EXISTS tax_refund_minor;

ALTER TABLE payment_intents
  DROP COLUMN IF EXISTS reconciliation_notes,
  DROP COLUMN IF EXISTS provider_capability_version,
  DROP COLUMN IF EXISTS capture_method,
  DROP COLUMN IF EXISTS payment_method_type,
  DROP COLUMN IF EXISTS settlement_amount_minor,
  DROP COLUMN IF EXISTS settlement_currency,
  DROP COLUMN IF EXISTS presentment_amount_minor,
  DROP COLUMN IF EXISTS presentment_currency;

ALTER TABLE orders
  DROP COLUMN IF EXISTS payment_provider_capability_version,
  DROP COLUMN IF EXISTS settlement_currency,
  DROP COLUMN IF EXISTS presentment_currency,
  DROP COLUMN IF EXISTS tax_snapshot_json,
  DROP COLUMN IF EXISTS tax_calculation_ref,
  DROP COLUMN IF EXISTS tax_rule_version,
  DROP COLUMN IF EXISTS tax_provider_id;

ALTER TABLE checkout_sessions
  DROP COLUMN IF EXISTS payment_provider_capability_version,
  DROP COLUMN IF EXISTS tax_snapshot_json,
  DROP COLUMN IF EXISTS tax_jurisdiction_status,
  DROP COLUMN IF EXISTS tax_calculation_ref,
  DROP COLUMN IF EXISTS tax_rule_version,
  DROP COLUMN IF EXISTS tax_provider_id;

DROP TABLE IF EXISTS tax_calculation_audits;
DROP TABLE IF EXISTS payment_provider_configs;
DROP TABLE IF EXISTS tax_provider_configs;
DROP TABLE IF EXISTS tax_jurisdiction_configs;

DELETE FROM schema_version WHERE version = 14;

COMMIT;
