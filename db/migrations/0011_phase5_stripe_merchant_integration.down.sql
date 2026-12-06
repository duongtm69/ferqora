-- Down migration for 0011_phase5_stripe_merchant_integration (development/rollback only)

DROP INDEX IF EXISTS idx_payment_refunds_reconciliation;
ALTER TABLE payment_refunds
    DROP COLUMN IF EXISTS provider_error_code,
    DROP COLUMN IF EXISTS reconciliation_status,
    DROP COLUMN IF EXISTS stripe_request_id;

DROP INDEX IF EXISTS idx_payment_intents_provider_ref;
ALTER TABLE payment_intents
    DROP COLUMN IF EXISTS last_reconciled_at,
    DROP COLUMN IF EXISTS stripe_charge_id,
    DROP COLUMN IF EXISTS stripe_request_id,
    DROP COLUMN IF EXISTS provider_mode;

DROP INDEX IF EXISTS idx_store_stripe_configs_store_enabled;
DROP TABLE IF EXISTS store_stripe_configs;

DELETE FROM schema_version WHERE version = 11;
