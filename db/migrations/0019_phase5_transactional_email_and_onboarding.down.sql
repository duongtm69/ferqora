-- =============================================================================
-- FERQORA Schema Migration 0019 Down (DEV / CI ROLLBACK ONLY)
-- =============================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role') THEN
        REVOKE ALL ON TABLE store_onboarding_states, email_deliveries, store_email_configs FROM ferqora_runtime_role;
    END IF;
END
$$;

DROP TABLE IF EXISTS store_onboarding_states;
DROP TABLE IF EXISTS email_deliveries;
DROP TABLE IF EXISTS store_email_configs;

DELETE FROM schema_version WHERE version = 19;

COMMIT;
