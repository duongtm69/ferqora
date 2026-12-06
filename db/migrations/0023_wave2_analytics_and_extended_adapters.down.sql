-- =============================================================================
-- FERQORA Schema Migration 0023 Down (DEV / CI ROLLBACK ONLY)
-- =============================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role') THEN
        REVOKE ALL ON TABLE
            store_adapter_configs,
            analytics_checkout_funnel,
            analytics_cohort_retention,
            analytics_daily_store_metrics
        FROM ferqora_runtime_role;
    END IF;
END
$$;

DROP TABLE IF EXISTS store_adapter_configs;
DROP TABLE IF EXISTS analytics_checkout_funnel;
DROP TABLE IF EXISTS analytics_cohort_retention;
DROP TABLE IF EXISTS analytics_daily_store_metrics;

DELETE FROM schema_version WHERE version = 23;

COMMIT;
