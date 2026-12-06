-- Down migration for 0015_phase5_global_privacy_data_governance (development/rollback only)

BEGIN;

DROP TABLE IF EXISTS privacy_events_audit;
DROP TABLE IF EXISTS privacy_data_region_policies;
DROP TABLE IF EXISTS privacy_legal_holds;
DROP TABLE IF EXISTS privacy_retention_policies;
DROP TABLE IF EXISTS privacy_erasure_tombstones;
DROP TABLE IF EXISTS privacy_export_artifacts;
DROP TABLE IF EXISTS privacy_dsar_requests;

DROP INDEX IF EXISTS idx_customer_consents_store_customer_recorded;

ALTER TABLE customer_consents
  DROP CONSTRAINT IF EXISTS customer_consents_status_check,
  DROP CONSTRAINT IF EXISTS customer_consents_communication_class_check,
  DROP CONSTRAINT IF EXISTS customer_consents_lawful_basis_check;

ALTER TABLE customer_consents
  DROP COLUMN IF EXISTS withdrawn_at,
  DROP COLUMN IF EXISTS collection_context_json,
  DROP COLUMN IF EXISTS source,
  DROP COLUMN IF EXISTS status,
  DROP COLUMN IF EXISTS communication_class,
  DROP COLUMN IF EXISTS lawful_basis;

DELETE FROM schema_version WHERE version = 15;

COMMIT;
