-- Down migration for 0012_phase5_global_iso4217_currencies (development/rollback only)

BEGIN;

DELETE FROM currencies
 WHERE code NOT IN ('USD', 'EUR', 'GBP', 'VND', 'JPY', 'SGD', 'KWD');

DROP INDEX IF EXISTS idx_currencies_status_active;

ALTER TABLE currencies
    DROP COLUMN IF EXISTS updated_at,
    DROP COLUMN IF EXISTS dataset_version,
    DROP COLUMN IF EXISTS non_decimal_subunit,
    DROP COLUMN IF EXISTS category,
    DROP COLUMN IF EXISTS status;

DELETE FROM schema_version WHERE version = 12;

COMMIT;
