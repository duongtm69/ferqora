-- =============================================================================
-- FERQORA PRODUCTION MIGRATION: 0006_phase3_advanced_tax.up.sql
-- Target: PostgreSQL 16+
-- Purpose: Phase 3-05 Tax Engine & Financial Calculation Integration
--          1. tax_zones: jurisdiction_code, authority_level, tax_inclusive_override, priority, version, updated_at.
--          2. tax_rules: 'non_taxable' tax_class, tax_target ('merchandise'|'shipping'|'both'),
--             calculation_order, starts_at, ends_at, version, updated_at.
--          3. tax_registrations: store-scoped seller tax nexus & registration records.
--          4. tax_exemptions: staff-approved customer tax exemption certificates with expiry & audit trail.
--          5. order_tax_lines: immutable purchase-time snapshots for regime, authority, compound flag,
--             tax_inclusive flag, rule_version_snapshot, shipping tax linkage, and exemption_id.
-- Safe forward-compatible upgrade from 0005_phase3_advanced_shipping.
-- =============================================================================

BEGIN;

-- 1. Widen tax_class check constraints across products, shipping_methods, and tax_rules to include 'non_taxable'
ALTER TABLE products
  DROP CONSTRAINT IF EXISTS products_tax_class_check;
ALTER TABLE products
  ADD CONSTRAINT products_tax_class_check
  CHECK (tax_class IN ('standard', 'reduced', 'zero', 'exempt', 'non_taxable'));

ALTER TABLE shipping_methods
  DROP CONSTRAINT IF EXISTS shipping_methods_tax_class_check;
ALTER TABLE shipping_methods
  ADD CONSTRAINT shipping_methods_tax_class_check
  CHECK (tax_class IN ('standard', 'reduced', 'zero', 'exempt', 'non_taxable'));

ALTER TABLE tax_rules
  DROP CONSTRAINT IF EXISTS tax_rules_tax_class_check;
ALTER TABLE tax_rules
  ADD CONSTRAINT tax_rules_tax_class_check
  CHECK (tax_class IN ('standard', 'reduced', 'zero', 'exempt', 'non_taxable'));

-- 2. Tax Zones Enhancements (P3-05-01 & P3-05-02)
ALTER TABLE tax_zones
  ADD COLUMN IF NOT EXISTS jurisdiction_code text,
  ADD COLUMN IF NOT EXISTS authority_level text NOT NULL DEFAULT 'country'
    CHECK (authority_level IN ('country', 'state_region', 'county_district', 'city_local')),
  ADD COLUMN IF NOT EXISTS tax_inclusive_override boolean,
  ADD COLUMN IF NOT EXISTS priority integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

CREATE INDEX IF NOT EXISTS tax_zones_store_country_active_idx
  ON tax_zones(store_id, country_code, active, priority DESC);

-- 3. Tax Rules Enhancements (P3-05-03, P3-05-04, P3-05-05)
ALTER TABLE tax_rules
  ADD COLUMN IF NOT EXISTS tax_target text NOT NULL DEFAULT 'merchandise'
    CHECK (tax_target IN ('merchandise', 'shipping', 'both')),
  ADD COLUMN IF NOT EXISTS calculation_order integer NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS starts_at timestamptz,
  ADD COLUMN IF NOT EXISTS ends_at timestamptz,
  ADD COLUMN IF NOT EXISTS version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE tax_rules
  DROP CONSTRAINT IF EXISTS tax_rules_schedule_check;
ALTER TABLE tax_rules
  ADD CONSTRAINT tax_rules_schedule_check
  CHECK (ends_at IS NULL OR starts_at IS NULL OR ends_at > starts_at);

CREATE INDEX IF NOT EXISTS tax_rules_zone_class_active_idx
  ON tax_rules(store_id, tax_zone_id, tax_class, active, priority DESC);

-- 4. Seller Tax Registrations (P3-05-01 & P3-05-02)
CREATE TABLE IF NOT EXISTS tax_registrations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  country_code char(2) NOT NULL CHECK (country_code ~ '^[A-Z]{2}$'),
  region_code text,
  tax_regime text NOT NULL DEFAULT 'sales_tax' CHECK (tax_regime IN ('sales_tax', 'vat', 'gst')),
  registration_reference text NOT NULL,
  collect_tax boolean NOT NULL DEFAULT true,
  effective_from timestamptz NOT NULL DEFAULT now(),
  effective_to timestamptz,
  active boolean NOT NULL DEFAULT true,
  version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, id)
);

-- 5. Customer Tax Exemptions (P3-05-06)
CREATE TABLE IF NOT EXISTS tax_exemptions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  customer_id uuid,
  customer_email text,
  country_code char(2) NOT NULL CHECK (country_code ~ '^[A-Z]{2}$'),
  region_code text,
  exemption_category text NOT NULL
    CHECK (exemption_category IN ('resale', 'government', 'diplomatic', 'non_profit', 'b2b_reverse_charge', 'educational')),
  certificate_reference text NOT NULL,
  tax_identifier_sha256 text,
  validation_status text NOT NULL DEFAULT 'pending'
    CHECK (validation_status IN ('pending', 'approved', 'rejected', 'revoked', 'expired')),
  approved_by uuid REFERENCES users(id) ON DELETE SET NULL,
  approved_at timestamptz,
  starts_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz,
  version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, customer_id) REFERENCES customers(store_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS tax_exemptions_lookup_idx
  ON tax_exemptions(store_id, country_code, validation_status);

-- 6. Immutable Order Tax Line Snapshot Enhancements (P3-05-10)
ALTER TABLE order_tax_lines
  ADD COLUMN IF NOT EXISTS order_shipping_line_id uuid REFERENCES order_shipping_lines(id) ON DELETE RESTRICT,
  ADD COLUMN IF NOT EXISTS tax_zone_id uuid,
  ADD COLUMN IF NOT EXISTS tax_rule_id uuid,
  ADD COLUMN IF NOT EXISTS tax_regime text NOT NULL DEFAULT 'sales_tax',
  ADD COLUMN IF NOT EXISTS authority_level text NOT NULL DEFAULT 'country',
  ADD COLUMN IF NOT EXISTS tax_class text NOT NULL DEFAULT 'standard',
  ADD COLUMN IF NOT EXISTS compound boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS tax_inclusive boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS rule_version_snapshot bigint NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS exemption_id uuid,
  ADD COLUMN IF NOT EXISTS currency char(3) REFERENCES currencies(code);

INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
  6,
  '0006_phase3_advanced_tax',
  encode(digest('0006_phase3_advanced_tax_v1', 'sha256'), 'hex')
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
