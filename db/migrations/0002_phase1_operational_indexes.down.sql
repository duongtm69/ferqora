-- =============================================================================
-- FERQORA PRODUCTION MIGRATION ROLLBACK: 0002_phase1_operational_indexes.down.sql
-- Target: PostgreSQL 16+
-- Rolls back 0002_phase1_operational_indexes to 0001_initial_schema without
-- dropping any core tables or existing data.
-- =============================================================================

BEGIN;

DELETE FROM schema_version WHERE version = 2 AND name = '0002_phase1_operational_indexes';

DROP FUNCTION IF EXISTS fn_current_store_id();

DROP INDEX IF EXISTS sessions_token_active_idx;
DROP INDEX IF EXISTS api_keys_store_active_idx;
DROP INDEX IF EXISTS inventory_reservations_store_status_idx;
DROP INDEX IF EXISTS outbox_dlq_idx;
DROP INDEX IF EXISTS outbox_store_type_idx;

COMMIT;
