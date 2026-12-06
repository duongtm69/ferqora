-- =============================================================================
-- FERQORA Schema Migration 0017 Down: Rollback Global FX & Currency Conversion
-- =============================================================================

BEGIN;

ALTER TABLE payment_refunds
    DROP COLUMN IF EXISTS fx_refund_snapshot_json,
    DROP COLUMN IF EXISTS provider_refund_fx_rate_str,
    DROP COLUMN IF EXISTS provider_refund_currency,
    DROP COLUMN IF EXISTS provider_refund_amount_minor,
    DROP COLUMN IF EXISTS fx_quote_id;

ALTER TABLE orders
    DROP COLUMN IF EXISTS fx_snapshot_json,
    DROP COLUMN IF EXISTS fx_quote_id,
    DROP COLUMN IF EXISTS base_currency;

ALTER TABLE checkout_sessions
    DROP COLUMN IF EXISTS fx_snapshot_json,
    DROP COLUMN IF EXISTS fx_quote_id,
    DROP COLUMN IF EXISTS base_currency;

DROP INDEX IF EXISTS idx_fx_audit_events_store_time;
DROP TABLE IF EXISTS fx_audit_events;

DROP INDEX IF EXISTS idx_fx_settlement_records_order;
DROP TABLE IF EXISTS fx_settlement_records;

DROP INDEX IF EXISTS idx_fx_quotes_store_status;
DROP TABLE IF EXISTS fx_quotes;

DROP INDEX IF EXISTS idx_fx_rate_observations_lookup;
DROP TABLE IF EXISTS fx_rate_observations;

DROP TABLE IF EXISTS store_fx_policies;

DROP INDEX IF EXISTS uq_fx_provider_configs_store_code;
DROP INDEX IF EXISTS uq_fx_provider_configs_platform_code;
DROP TABLE IF EXISTS fx_provider_configs;

DELETE FROM schema_version WHERE version = 17;

COMMIT;
