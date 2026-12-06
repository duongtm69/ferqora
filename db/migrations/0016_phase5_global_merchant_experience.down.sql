-- Down migration for 0016_phase5_global_merchant_experience (development/rollback only)

BEGIN;

ALTER TABLE shipping_methods
  DROP COLUMN IF EXISTS delivery_estimate_note,
  DROP COLUMN IF EXISTS restricted_countries,
  DROP COLUMN IF EXISTS allows_digital_goods,
  DROP COLUMN IF EXISTS origin_location_id;

ALTER TABLE product_variants
  DROP CONSTRAINT IF EXISTS product_variants_declared_value_pair_check;

ALTER TABLE product_variants
  DROP COLUMN IF EXISTS declared_value_currency,
  DROP COLUMN IF EXISTS declared_value_minor,
  DROP COLUMN IF EXISTS hs_tariff_code,
  DROP COLUMN IF EXISTS customs_description,
  DROP COLUMN IF EXISTS country_of_origin;

DROP TABLE IF EXISTS catalog_translations;
DROP TABLE IF EXISTS store_localization_settings;

DELETE FROM schema_version WHERE version = 16;

COMMIT;
