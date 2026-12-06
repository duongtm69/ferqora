-- =============================================================================
-- FERQORA PRODUCTION MIGRATION: 0006_phase3_advanced_tax.down.sql
-- =============================================================================

BEGIN;

ALTER TABLE order_tax_lines
  DROP COLUMN IF EXISTS currency,
  DROP COLUMN IF EXISTS exemption_id,
  DROP COLUMN IF EXISTS rule_version_snapshot,
  DROP COLUMN IF EXISTS tax_inclusive,
  DROP COLUMN IF EXISTS compound,
  DROP COLUMN IF EXISTS tax_class,
  DROP COLUMN IF EXISTS authority_level,
  DROP COLUMN IF EXISTS tax_regime,
  DROP COLUMN IF EXISTS tax_rule_id,
  DROP COLUMN IF EXISTS tax_zone_id,
  DROP COLUMN IF EXISTS order_shipping_line_id;

DROP INDEX IF EXISTS tax_exemptions_lookup_idx;
DROP TABLE IF EXISTS tax_exemptions;
DROP TABLE IF EXISTS tax_registrations;

DROP INDEX IF EXISTS tax_rules_zone_class_active_idx;

ALTER TABLE tax_rules
  DROP CONSTRAINT IF EXISTS tax_rules_schedule_check,
  DROP COLUMN IF EXISTS updated_at,
  DROP COLUMN IF EXISTS version,
  DROP COLUMN IF EXISTS ends_at,
  DROP COLUMN IF EXISTS starts_at,
  DROP COLUMN IF EXISTS calculation_order,
  DROP COLUMN IF EXISTS tax_target;

DROP INDEX IF EXISTS tax_zones_store_country_active_idx;

ALTER TABLE tax_zones
  DROP COLUMN IF EXISTS updated_at,
  DROP COLUMN IF EXISTS version,
  DROP COLUMN IF EXISTS priority,
  DROP COLUMN IF EXISTS tax_inclusive_override,
  DROP COLUMN IF EXISTS authority_level,
  DROP COLUMN IF EXISTS jurisdiction_code;

DELETE FROM schema_version WHERE version = 6;

COMMIT;
