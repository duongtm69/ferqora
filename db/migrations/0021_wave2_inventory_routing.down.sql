-- =============================================================================
-- FERQORA Schema Migration 0021 Down (DEV / CI ROLLBACK ONLY)
-- =============================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role') THEN
        REVOKE ALL ON TABLE order_fulfillment_splits, inventory_routing_policies FROM ferqora_runtime_role;
    END IF;
END
$$;

DROP TABLE IF EXISTS order_fulfillment_splits;
DROP TABLE IF EXISTS inventory_routing_policies;

DELETE FROM schema_version WHERE version = 21;

COMMIT;
