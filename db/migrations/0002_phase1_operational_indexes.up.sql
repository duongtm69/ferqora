-- =============================================================================
-- FERQORA PRODUCTION MIGRATION: 0002_phase1_operational_indexes.up.sql
-- Target: PostgreSQL 16+
-- Purpose: Phase 1 operational hot-path indexes for API auth, outbox worker,
--          and expired reservation cleanup + connection store-scope helper.
-- Safe forward-compatible upgrade from 0001_initial_schema (zero data loss).
-- =============================================================================

BEGIN;

CREATE INDEX IF NOT EXISTS outbox_store_type_idx
  ON outbox_events(store_id, event_type, occurred_at DESC);

CREATE INDEX IF NOT EXISTS outbox_dlq_idx
  ON outbox_events(store_id, dead_lettered_at DESC)
  WHERE dead_lettered_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS inventory_reservations_store_status_idx
  ON inventory_reservations(store_id, status, expires_at);

CREATE INDEX IF NOT EXISTS api_keys_store_active_idx
  ON api_keys(store_id, key_type)
  WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS sessions_token_active_idx
  ON sessions(token_sha256, expires_at)
  WHERE revoked_at IS NULL;

CREATE OR REPLACE FUNCTION fn_current_store_id()
RETURNS uuid
LANGUAGE sql
STABLE
AS $$
  SELECT NULLIF(current_setting('app.current_store_id', true), '')::uuid;
$$;

INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
  2,
  '0002_phase1_operational_indexes',
  encode(digest('0002_phase1_operational_indexes_v1', 'sha256'), 'hex')
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
