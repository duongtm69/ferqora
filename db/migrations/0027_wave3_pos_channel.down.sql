BEGIN;
DROP TABLE IF EXISTS pos_offline_transactions;
DROP TABLE IF EXISTS pos_shifts;
DROP TABLE IF EXISTS pos_registers;
DELETE FROM schema_version WHERE version = 27;
COMMIT;
