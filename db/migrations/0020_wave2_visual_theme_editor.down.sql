-- =============================================================================
-- FERQORA Schema Migration 0020 Down (DEV / CI ROLLBACK ONLY)
-- =============================================================================

BEGIN;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role') THEN
        REVOKE ALL ON TABLE theme_layout_revisions, theme_page_layouts FROM ferqora_runtime_role;
    END IF;
END
$$;

DROP TABLE IF EXISTS theme_layout_revisions;
DROP TABLE IF EXISTS theme_page_layouts;

DELETE FROM schema_version WHERE version = 20;

COMMIT;
