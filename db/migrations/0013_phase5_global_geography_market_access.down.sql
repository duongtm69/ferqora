-- Down migration for 0013_phase5_global_geography_market_access (development/rollback only)

BEGIN;

UPDATE order_addresses SET postal_code = '' WHERE postal_code IS NULL;
ALTER TABLE order_addresses
  DROP COLUMN IF EXISTS raw_address_json,
  DROP COLUMN IF EXISTS phone_normalized,
  DROP COLUMN IF EXISTS delivery_instructions,
  DROP COLUMN IF EXISTS administrative_areas_json,
  DROP COLUMN IF EXISTS subdivision_code,
  DROP COLUMN IF EXISTS dependent_locality,
  ALTER COLUMN postal_code SET NOT NULL;

UPDATE customer_addresses SET postal_code = '' WHERE postal_code IS NULL;
ALTER TABLE customer_addresses
  DROP COLUMN IF EXISTS raw_address_json,
  DROP COLUMN IF EXISTS phone_normalized,
  DROP COLUMN IF EXISTS delivery_instructions,
  DROP COLUMN IF EXISTS administrative_areas_json,
  DROP COLUMN IF EXISTS subdivision_code,
  DROP COLUMN IF EXISTS dependent_locality,
  ALTER COLUMN postal_code SET NOT NULL;

ALTER TABLE orders
  DROP COLUMN IF EXISTS market_policy_snapshot,
  DROP COLUMN IF EXISTS market_decision_code,
  DROP COLUMN IF EXISTS market_policy_version;

ALTER TABLE checkout_sessions
  DROP COLUMN IF EXISTS market_policy_snapshot,
  DROP COLUMN IF EXISTS market_decision_code,
  DROP COLUMN IF EXISTS market_policy_version;

ALTER TABLE carts
  DROP COLUMN IF EXISTS market_policy_version,
  DROP COLUMN IF EXISTS destination_subdivision_code,
  DROP COLUMN IF EXISTS destination_country_code;

DROP TABLE IF EXISTS market_access_decision_audits;
DROP TABLE IF EXISTS product_market_restrictions;
DROP TABLE IF EXISTS store_market_access_policies;
DROP TABLE IF EXISTS platform_hard_blocks;
DROP TABLE IF EXISTS platform_country_readiness;
DROP TABLE IF EXISTS country_subdivisions;
DROP TABLE IF EXISTS countries;

DELETE FROM schema_version WHERE version = 13;

COMMIT;
