-- =============================================================================
-- FERQORA Migration 0016 — P5-12E Global Merchant Experience
-- =============================================================================
-- Additive schema v16 migration introducing:
--   1. store_localization_settings   (BCP 47 locales, fallback, switcher, IANA timezone)
--   2. catalog_translations          (canonical-ID localized product/variant/category/SEO content
--                                     with draft/review/approve/publish workflow & unique slugs)
--   3. product_variants customs cols (merchant-managed origin, customs description, HS ref, declared Money)
--   4. shipping_methods global cols  (origin location, digital goods flag, restricted countries, estimate note)
--
-- Governance invariants:
--   - ZERO fake approved or published translations seeded.
--   - ZERO countries marked SUPPORTED (COUNTRIES_MARKED_SUPPORTED = 0).
--   - ZERO active data residency regions (ACTIVE_DATA_RESIDENCY_REGIONS = 0).
--   - ZERO active production payment providers (PRODUCTION_PAYMENT_PROVIDERS_ACTIVE = 0).
--   - Preserves all existing products, variants, inventory, orders, tax, payment & privacy rows intact.
-- =============================================================================

BEGIN;

-- 1. Store localization & storefront presentation settings
CREATE TABLE IF NOT EXISTS store_localization_settings (
  store_id UUID PRIMARY KEY REFERENCES stores(id) ON DELETE RESTRICT,
  default_locale TEXT NOT NULL DEFAULT 'en-US',
  fallback_locale TEXT NOT NULL DEFAULT 'en-US',
  enabled_locales TEXT[] NOT NULL DEFAULT ARRAY['en-US']::TEXT[],
  show_language_switcher BOOLEAN NOT NULL DEFAULT true,
  default_timezone TEXT NOT NULL DEFAULT 'UTC',
  currency_display_mode TEXT NOT NULL DEFAULT 'symbol_and_code'
    CHECK (currency_display_mode IN ('symbol_and_code', 'code_only', 'locale_symbol')),
  updated_by UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT store_localization_enabled_non_empty CHECK (cardinality(enabled_locales) >= 1)
);

-- 2. Canonical-ID localized merchant catalog & content translations
CREATE TABLE IF NOT EXISTS catalog_translations (
  id UUID PRIMARY KEY,
  store_id UUID NOT NULL REFERENCES stores(id) ON DELETE RESTRICT,
  entity_type TEXT NOT NULL
    CHECK (entity_type IN ('product', 'variant', 'category', 'collection', 'media', 'content_block')),
  entity_id UUID NOT NULL,
  locale_code TEXT NOT NULL,
  title TEXT,
  description_sanitized_html TEXT,
  slug TEXT,
  seo_title TEXT,
  seo_description TEXT,
  alt_text TEXT,
  content_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  status TEXT NOT NULL DEFAULT 'draft'
    CHECK (status IN ('not_translated', 'draft', 'needs_review', 'approved', 'published')),
  is_machine_generated BOOLEAN NOT NULL DEFAULT false,
  version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
  updated_by UUID REFERENCES users(id) ON DELETE SET NULL,
  approved_by UUID REFERENCES users(id) ON DELETE SET NULL,
  approved_at TIMESTAMPTZ,
  published_by UUID REFERENCES users(id) ON DELETE SET NULL,
  published_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (store_id, entity_type, entity_id, locale_code),
  -- Machine-generated content must be explicitly approved by an authorized merchant user before publication
  CONSTRAINT catalog_translation_machine_cannot_auto_publish CHECK (
    status <> 'published' OR NOT is_machine_generated OR approved_by IS NOT NULL
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_catalog_translations_store_entity_locale_slug
  ON catalog_translations (store_id, entity_type, locale_code, slug)
  WHERE slug IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_catalog_translations_store_lookup
  ON catalog_translations (store_id, entity_type, locale_code, status);

CREATE INDEX IF NOT EXISTS idx_catalog_translations_entity
  ON catalog_translations (store_id, entity_id);

-- 3. Additive merchant-managed customs & cross-border metadata on product_variants
--    (Zero invented tariff rates or duty calculation; merchant-declared metadata only.)
ALTER TABLE product_variants
  ADD COLUMN IF NOT EXISTS country_of_origin CHAR(2) REFERENCES countries(code) ON DELETE RESTRICT,
  ADD COLUMN IF NOT EXISTS customs_description TEXT,
  ADD COLUMN IF NOT EXISTS hs_tariff_code TEXT,
  ADD COLUMN IF NOT EXISTS declared_value_minor BIGINT CHECK (declared_value_minor IS NULL OR declared_value_minor >= 0),
  ADD COLUMN IF NOT EXISTS declared_value_currency CHAR(3) REFERENCES currencies(code) ON DELETE RESTRICT;

ALTER TABLE product_variants
  DROP CONSTRAINT IF EXISTS product_variants_declared_value_pair_check,
  ADD CONSTRAINT product_variants_declared_value_pair_check CHECK (
    (declared_value_minor IS NULL AND declared_value_currency IS NULL)
    OR (declared_value_minor IS NOT NULL AND declared_value_currency IS NOT NULL)
  );

-- 4. Additive global shipping metadata on shipping_methods (reuses P3 shipping engine intact)
ALTER TABLE shipping_methods
  ADD COLUMN IF NOT EXISTS origin_location_id UUID REFERENCES inventory_locations(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS allows_digital_goods BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS restricted_countries TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD COLUMN IF NOT EXISTS delivery_estimate_note TEXT;

-- Register schema version 16 (exact SHA-256 of "0016_phase5_global_merchant_experience_v1")
INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
  16,
  '0016_phase5_global_merchant_experience',
  '933ad2de384dd18c0784fd629260944af4e10297067791215d9858685cc19728'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
