BEGIN;
DROP TABLE IF EXISTS b2b_quote_lines;
DROP TABLE IF EXISTS b2b_quotes;
DROP TABLE IF EXISTS b2b_organization_members;
DROP TABLE IF EXISTS b2b_organizations;
DELETE FROM schema_version WHERE version = 24;
COMMIT;
