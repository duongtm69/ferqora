BEGIN;
DROP TABLE IF EXISTS product_bundle_components;
DROP TABLE IF EXISTS product_bundles;
DELETE FROM schema_version WHERE version = 25;
COMMIT;
