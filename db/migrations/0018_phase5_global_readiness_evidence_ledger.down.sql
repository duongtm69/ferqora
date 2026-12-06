-- =============================================================================
-- FERQORA Schema Migration 0018 Down (DEV / CI ROLLBACK ONLY)
-- =============================================================================
-- WARNING: Development and CI schema round-trip rollback ONLY.
-- Do NOT execute destructive rollback against a production database holding
-- live governance or audit history.
-- Preserves all v1..v17 commerce, customer, order, payment, and financial rows.
-- =============================================================================

BEGIN;

-- 1. Drop triggers attached to existing and new governance tables
DROP TRIGGER IF EXISTS trg_platform_country_audit_supported ON platform_country_readiness;
DROP TRIGGER IF EXISTS trg_platform_country_enforce_supported ON platform_country_readiness;
DROP TRIGGER IF EXISTS trg_01_platform_country_immutable_code ON platform_country_readiness;
DROP TRIGGER IF EXISTS trg_00_lock_platform_country_readiness ON platform_country_readiness;
DROP TRIGGER IF EXISTS trg_00_lock_platform_hard_blocks ON platform_hard_blocks;

DROP TRIGGER IF EXISTS trg_readiness_audit_validate_insert ON readiness_evidence_audits;
DROP TRIGGER IF EXISTS trg_readiness_audit_append_only ON readiness_evidence_audits;

DROP TRIGGER IF EXISTS trg_readiness_evidence_audit_lifecycle ON readiness_evidence_records;
DROP TRIGGER IF EXISTS trg_readiness_evidence_lifecycle_update ON readiness_evidence_records;
DROP TRIGGER IF EXISTS trg_readiness_evidence_validate_insert ON readiness_evidence_records;
DROP TRIGGER IF EXISTS trg_readiness_evidence_no_delete ON readiness_evidence_records;
DROP TRIGGER IF EXISTS trg_00_lock_readiness_evidence_records ON readiness_evidence_records;

DROP TRIGGER IF EXISTS trg_owner_approval_audit_insert ON owner_approval_records;
DROP TRIGGER IF EXISTS trg_owner_approval_validate_insert ON owner_approval_records;
DROP TRIGGER IF EXISTS trg_owner_approval_append_only ON owner_approval_records;
DROP TRIGGER IF EXISTS trg_00_lock_owner_approval_records ON owner_approval_records;

-- 2. Drop additive constraints & nullable FK columns on existing v13..v17 tables
ALTER TABLE platform_country_readiness
    DROP CONSTRAINT IF EXISTS platform_country_supported_requires_approval,
    DROP COLUMN IF EXISTS owner_approval_id;

ALTER TABLE fx_provider_configs
    DROP COLUMN IF EXISTS owner_approval_id,
    DROP COLUMN IF EXISTS specialist_evidence_id;

ALTER TABLE privacy_data_region_policies
    DROP COLUMN IF EXISTS owner_approval_id,
    DROP COLUMN IF EXISTS specialist_evidence_id;

ALTER TABLE payment_provider_configs
    DROP COLUMN IF EXISTS owner_approval_id,
    DROP COLUMN IF EXISTS specialist_evidence_id;

ALTER TABLE tax_provider_configs
    DROP COLUMN IF EXISTS owner_approval_id,
    DROP COLUMN IF EXISTS specialist_evidence_id;

ALTER TABLE tax_jurisdiction_configs
    DROP COLUMN IF EXISTS owner_approval_id,
    DROP COLUMN IF EXISTS specialist_evidence_id;

-- 3. Drop SQL functions introduced in migration 0018
DROP FUNCTION IF EXISTS is_platform_country_evidence_currently_valid(CHAR(2), TIMESTAMPTZ);
DROP FUNCTION IF EXISTS is_owner_approval_authorized_for_country_promotion(UUID, CHAR(2), TIMESTAMPTZ);
DROP FUNCTION IF EXISTS enforce_platform_country_readiness_immutable_code();
DROP FUNCTION IF EXISTS audit_platform_country_supported_promotion();
DROP FUNCTION IF EXISTS enforce_platform_country_supported_promotion();
DROP FUNCTION IF EXISTS audit_readiness_evidence_lifecycle();
DROP FUNCTION IF EXISTS audit_owner_approval_insert();
DROP FUNCTION IF EXISTS validate_readiness_evidence_audit_insert();
DROP FUNCTION IF EXISTS enforce_readiness_audit_append_only();
DROP FUNCTION IF EXISTS enforce_readiness_evidence_lifecycle_and_immutability();
DROP FUNCTION IF EXISTS validate_readiness_evidence_insert();
DROP FUNCTION IF EXISTS prevent_readiness_evidence_delete();
DROP FUNCTION IF EXISTS validate_owner_approval_insert();
DROP FUNCTION IF EXISTS enforce_owner_approval_append_only();
DROP FUNCTION IF EXISTS acquire_global_readiness_governance_xact_lock();

-- 4. Revoke governance role table grants and drop the three migration 0018 tables
--    (cluster-wide roles are preserved safely across multi-DB PG16 instances)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role') THEN
        REVOKE ALL ON TABLE readiness_evidence_audits, readiness_evidence_records, owner_approval_records FROM ferqora_runtime_role;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_owner_projection_role') THEN
        REVOKE ALL ON TABLE readiness_evidence_audits, readiness_evidence_records, owner_approval_records FROM ferqora_owner_projection_role;
    END IF;
END
$$;

DROP TABLE IF EXISTS readiness_evidence_audits;
DROP TABLE IF EXISTS readiness_evidence_records;
DROP TABLE IF EXISTS owner_approval_records;

-- 5. Remove schema version 18 registration
DELETE FROM schema_version WHERE version = 18;

COMMIT;
