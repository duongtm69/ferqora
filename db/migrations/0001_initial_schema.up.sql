-- =============================================================================
-- FERQORA PRODUCTION MIGRATION: 0001_initial_schema.up.sql
-- Target: PostgreSQL 16+
-- Domains: 14 (79 Core Tables + 130 Foreign Keys + 16 Financial/Audit Triggers)
-- Clean-Room Implementation — Apache-2.0
-- =============================================================================

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- =============================================================================
-- 0. FOUNDATION & CURRENCY METADATA (ferqora-foundation)
-- =============================================================================

CREATE TABLE currencies (
  code char(3) PRIMARY KEY CHECK (code ~ '^[A-Z]{3}$'),
  numeric_code char(3) NOT NULL CHECK (numeric_code ~ '^[0-9]{3}$'),
  name text NOT NULL,
  minor_unit smallint NOT NULL CHECK (minor_unit IN (0, 2, 3)),
  symbol text NOT NULL,
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);

INSERT INTO currencies (code, numeric_code, name, minor_unit, symbol) VALUES
  ('USD', '840', 'US Dollar', 2, '$'),
  ('EUR', '978', 'Euro', 2, '€'),
  ('GBP', '826', 'Pound Sterling', 2, '£'),
  ('VND', '704', 'Vietnamese Dong', 0, '₫'),
  ('JPY', '392', 'Japanese Yen', 0, '¥'),
  ('SGD', '702', 'Singapore Dollar', 2, 'S$'),
  ('KWD', '414', 'Kuwaiti Dinar', 3, 'KD')
ON CONFLICT (code) DO NOTHING;

CREATE TABLE schema_version (
  version bigint PRIMARY KEY,
  name text NOT NULL,
  checksum_sha256 text NOT NULL,
  applied_at timestamptz NOT NULL DEFAULT now()
);

-- =============================================================================
-- 1. STORE & CHANNELS (ferqora-store)
-- =============================================================================

CREATE TABLE stores (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  slug text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  name text NOT NULL,
  legal_name text,
  default_currency char(3) NOT NULL REFERENCES currencies(code),
  default_locale text NOT NULL DEFAULT 'en-US',
  timezone text NOT NULL DEFAULT 'UTC',
  tax_inclusive_pricing boolean NOT NULL DEFAULT false,
  status text NOT NULL DEFAULT 'onboarding' CHECK (status IN ('onboarding', 'active', 'maintenance', 'suspended')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE locales (
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  locale_code text NOT NULL CHECK (locale_code ~ '^[a-z]{2}(-[A-Z]{2})?$'),
  name text NOT NULL,
  is_default boolean NOT NULL DEFAULT false,
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (store_id, locale_code)
);

CREATE TABLE sales_channels (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  code text NOT NULL CHECK (code ~ '^[a-z0-9_-]{2,64}$'),
  name text NOT NULL,
  channel_type text NOT NULL DEFAULT 'web_storefront' CHECK (channel_type IN ('web_storefront', 'headless_api', 'pos', 'b2b_portal')),
  default_currency char(3) NOT NULL REFERENCES currencies(code),
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, code),
  UNIQUE (store_id, id)
);

CREATE TABLE storefront_domains (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  channel_id uuid NOT NULL,
  hostname text NOT NULL UNIQUE CHECK (hostname = lower(hostname)),
  is_primary boolean NOT NULL DEFAULT false,
  tls_status text NOT NULL DEFAULT 'pending' CHECK (tls_status IN ('pending', 'active', 'failed')),
  verified_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, channel_id) REFERENCES sales_channels(store_id, id) ON DELETE CASCADE
);

CREATE TABLE store_settings (
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  namespace text NOT NULL CHECK (namespace ~ '^[a-z0-9_.-]{2,64}$'),
  key text NOT NULL CHECK (key ~ '^[a-z0-9_.-]{2,64}$'),
  value_json jsonb NOT NULL,
  updated_by uuid,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (store_id, namespace, key)
);

-- =============================================================================
-- 2. IDENTITY, AUTH, MFA & RBAC (ferqora-identity)
-- =============================================================================

CREATE TABLE users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email text NOT NULL UNIQUE CHECK (email = lower(email) AND position('@' IN email) > 1),
  password_hash text NOT NULL,
  full_name text NOT NULL,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'locked', 'disabled')),
  mfa_enforced boolean NOT NULL DEFAULT true,
  failed_login_attempts integer NOT NULL DEFAULT 0 CHECK (failed_login_attempts >= 0),
  locked_until timestamptz,
  last_login_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE mfa_factors (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  factor_type text NOT NULL CHECK (factor_type IN ('totp', 'recovery_code')),
  secret_ciphertext bytea NOT NULL,
  label text NOT NULL DEFAULT 'Authenticator',
  verified_at timestamptz,
  last_used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE roles (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid REFERENCES stores(id) ON DELETE CASCADE,
  code text NOT NULL,
  name text NOT NULL,
  description text,
  is_system boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE NULLS NOT DISTINCT (store_id, code)
);

CREATE TABLE role_permissions (
  role_id uuid NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_scope text NOT NULL CHECK (permission_scope ~ '^[a-z_]+\.(read|write|manage|approve)$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (role_id, permission_scope)
);

CREATE TABLE staff_memberships (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id uuid NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, user_id)
);

CREATE TABLE sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  store_id uuid REFERENCES stores(id) ON DELETE CASCADE,
  token_sha256 text NOT NULL UNIQUE,
  csrf_token_sha256 text NOT NULL,
  mfa_verified boolean NOT NULL DEFAULT false,
  step_up_verified_until timestamptz,
  ip_inet inet,
  user_agent text,
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sessions_user_active_idx ON sessions(user_id, expires_at) WHERE revoked_at IS NULL;

CREATE TABLE api_keys (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  name text NOT NULL,
  key_prefix text NOT NULL,
  key_sha256 text NOT NULL UNIQUE,
  key_type text NOT NULL CHECK (key_type IN ('storefront_public', 'admin_secret', 'integration_scoped')),
  scopes text[] NOT NULL DEFAULT '{}',
  expires_at timestamptz,
  revoked_at timestamptz,
  last_used_at timestamptz,
  created_by uuid REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now()
);

-- =============================================================================
-- 3. CUSTOMERS & PRIVACY (ferqora-customer)
-- =============================================================================

CREATE TABLE customers (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  email text NOT NULL CHECK (email = lower(email)),
  password_hash text,
  first_name text,
  last_name text,
  phone text,
  locale text NOT NULL DEFAULT 'en-US',
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'anonymized')),
  anonymized_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, email),
  UNIQUE (store_id, id)
);

CREATE TABLE customer_addresses (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  customer_id uuid NOT NULL,
  label text,
  recipient_name text NOT NULL,
  company text,
  line1 text NOT NULL,
  line2 text,
  city text NOT NULL,
  region_code text,
  postal_code text NOT NULL,
  country_code char(2) NOT NULL CHECK (country_code ~ '^[A-Z]{2}$'),
  phone text,
  is_default_shipping boolean NOT NULL DEFAULT false,
  is_default_billing boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, customer_id) REFERENCES customers(store_id, id) ON DELETE CASCADE
);

CREATE TABLE customer_consents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  customer_id uuid NOT NULL,
  consent_type text NOT NULL CHECK (consent_type IN ('privacy_policy', 'marketing_email', 'marketing_sms', 'data_processing')),
  granted boolean NOT NULL,
  policy_version text NOT NULL,
  ip_hash text,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, customer_id) REFERENCES customers(store_id, id) ON DELETE CASCADE
);

-- =============================================================================
-- 4. CATALOG & PIM (ferqora-catalog)
-- =============================================================================

CREATE TABLE categories (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  parent_id uuid,
  handle text NOT NULL CHECK (handle ~ '^[a-z0-9][a-z0-9-]*$'),
  name text NOT NULL,
  description text,
  position integer NOT NULL DEFAULT 0,
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, handle),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, parent_id) REFERENCES categories(store_id, id) ON DELETE SET NULL
);

CREATE TABLE products (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  handle text NOT NULL CHECK (handle ~ '^[a-z0-9][a-z0-9-]*$'),
  title text NOT NULL,
  subtitle text,
  description_html text,
  status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'active', 'archived')),
  tax_class text NOT NULL DEFAULT 'standard' CHECK (tax_class IN ('standard', 'reduced', 'zero', 'exempt')),
  seo_title text,
  seo_description text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object'),
  version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  published_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, handle),
  UNIQUE (store_id, id)
);
CREATE INDEX products_store_status_idx ON products(store_id, status, created_at DESC);
CREATE INDEX products_title_trgm_idx ON products USING gin (title gin_trgm_ops);

CREATE TABLE product_categories (
  store_id uuid NOT NULL,
  product_id uuid NOT NULL,
  category_id uuid NOT NULL,
  position integer NOT NULL DEFAULT 0,
  PRIMARY KEY (store_id, product_id, category_id),
  FOREIGN KEY (store_id, product_id) REFERENCES products(store_id, id) ON DELETE CASCADE,
  FOREIGN KEY (store_id, category_id) REFERENCES categories(store_id, id) ON DELETE CASCADE
);

CREATE TABLE product_options (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  product_id uuid NOT NULL,
  name text NOT NULL,
  position smallint NOT NULL DEFAULT 1 CHECK (position BETWEEN 1 AND 3),
  UNIQUE (store_id, product_id, name),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, product_id) REFERENCES products(store_id, id) ON DELETE CASCADE
);

CREATE TABLE product_variants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  product_id uuid NOT NULL,
  sku text NOT NULL CHECK (length(trim(sku)) > 0),
  barcode text,
  title text NOT NULL,
  requires_shipping boolean NOT NULL DEFAULT true,
  track_inventory boolean NOT NULL DEFAULT true,
  allow_backorder boolean NOT NULL DEFAULT false,
  weight_grams integer NOT NULL DEFAULT 0 CHECK (weight_grams >= 0),
  length_mm integer CHECK (length_mm IS NULL OR length_mm >= 0),
  width_mm integer CHECK (width_mm IS NULL OR width_mm >= 0),
  height_mm integer CHECK (height_mm IS NULL OR height_mm >= 0),
  position integer NOT NULL DEFAULT 0,
  active boolean NOT NULL DEFAULT true,
  version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, sku),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, product_id) REFERENCES products(store_id, id) ON DELETE CASCADE
);
CREATE INDEX product_variants_product_idx ON product_variants(store_id, product_id, position);

CREATE TABLE variant_option_values (
  store_id uuid NOT NULL,
  variant_id uuid NOT NULL,
  option_id uuid NOT NULL,
  value text NOT NULL,
  PRIMARY KEY (store_id, variant_id, option_id),
  FOREIGN KEY (store_id, variant_id) REFERENCES product_variants(store_id, id) ON DELETE CASCADE,
  FOREIGN KEY (store_id, option_id) REFERENCES product_options(store_id, id) ON DELETE CASCADE
);

CREATE TABLE product_media (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  product_id uuid NOT NULL,
  variant_id uuid,
  storage_key text NOT NULL,
  public_url text NOT NULL,
  mime_type text NOT NULL CHECK (mime_type IN ('image/jpeg', 'image/png', 'image/webp', 'image/avif')),
  byte_size integer NOT NULL CHECK (byte_size > 0 AND byte_size <= 20971520),
  width_px integer CHECK (width_px > 0),
  height_px integer CHECK (height_px > 0),
  alt_text text NOT NULL DEFAULT '',
  position integer NOT NULL DEFAULT 0,
  sha256_hex text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, product_id) REFERENCES products(store_id, id) ON DELETE CASCADE,
  FOREIGN KEY (store_id, variant_id) REFERENCES product_variants(store_id, id) ON DELETE SET NULL
);

CREATE TABLE attribute_definitions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  code text NOT NULL CHECK (code ~ '^[a-z][a-z0-9_]{1,62}$'),
  name text NOT NULL,
  value_type text NOT NULL CHECK (value_type IN ('text', 'integer', 'boolean', 'enum', 'json')),
  filterable boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, code),
  UNIQUE (store_id, id)
);

CREATE TABLE attribute_values (
  store_id uuid NOT NULL,
  product_id uuid NOT NULL,
  attribute_id uuid NOT NULL,
  value_text text,
  value_int bigint,
  value_bool boolean,
  value_json jsonb,
  PRIMARY KEY (store_id, product_id, attribute_id),
  FOREIGN KEY (store_id, product_id) REFERENCES products(store_id, id) ON DELETE CASCADE,
  FOREIGN KEY (store_id, attribute_id) REFERENCES attribute_definitions(store_id, id) ON DELETE CASCADE
);

-- =============================================================================
-- 5. PRICING & CURRENCY CONVERSION (ferqora-pricing)
-- =============================================================================

CREATE TABLE price_lists (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  channel_id uuid,
  code text NOT NULL,
  name text NOT NULL,
  is_default boolean NOT NULL DEFAULT false,
  starts_at timestamptz,
  ends_at timestamptz,
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, code),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, channel_id) REFERENCES sales_channels(store_id, id) ON DELETE SET NULL,
  CHECK (ends_at IS NULL OR starts_at IS NULL OR ends_at > starts_at)
);

CREATE TABLE prices (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  price_list_id uuid NOT NULL,
  variant_id uuid NOT NULL,
  currency char(3) NOT NULL REFERENCES currencies(code),
  amount_minor bigint NOT NULL CHECK (amount_minor >= 0),
  compare_at_amount_minor bigint CHECK (compare_at_amount_minor IS NULL OR compare_at_amount_minor >= amount_minor),
  min_quantity integer NOT NULL DEFAULT 1 CHECK (min_quantity >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, price_list_id, variant_id, currency, min_quantity),
  FOREIGN KEY (store_id, price_list_id) REFERENCES price_lists(store_id, id) ON DELETE CASCADE,
  FOREIGN KEY (store_id, variant_id) REFERENCES product_variants(store_id, id) ON DELETE CASCADE
);

CREATE TABLE price_rules (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  price_list_id uuid NOT NULL,
  name text NOT NULL,
  adjustment_type text NOT NULL CHECK (adjustment_type IN ('percentage_bps', 'fixed_minor')),
  adjustment_value bigint NOT NULL CHECK (adjustment_value >= 0),
  priority integer NOT NULL DEFAULT 0,
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, price_list_id) REFERENCES price_lists(store_id, id) ON DELETE CASCADE
);

CREATE TABLE exchange_rate_snapshots (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  base_currency char(3) NOT NULL REFERENCES currencies(code),
  quote_currency char(3) NOT NULL REFERENCES currencies(code),
  rate_scaled_1e8 bigint NOT NULL CHECK (rate_scaled_1e8 > 0),
  provider_source text NOT NULL,
  effective_at timestamptz NOT NULL DEFAULT now(),
  created_at timestamptz NOT NULL DEFAULT now()
);

-- =============================================================================
-- 6. INVENTORY & RESERVATION ENGINE (ferqora-inventory)
-- =============================================================================

CREATE TABLE inventory_locations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  code text NOT NULL CHECK (code ~ '^[a-z0-9_-]{2,64}$'),
  name text NOT NULL,
  country_code char(2) NOT NULL CHECK (country_code ~ '^[A-Z]{2}$'),
  region_code text,
  postal_code text,
  priority integer NOT NULL DEFAULT 0,
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, code),
  UNIQUE (store_id, id)
);

CREATE TABLE inventory_items (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  variant_id uuid NOT NULL,
  sku_snapshot text NOT NULL,
  tracked boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, variant_id),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, variant_id) REFERENCES product_variants(store_id, id) ON DELETE CASCADE
);

CREATE TABLE inventory_balances (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  item_id uuid NOT NULL,
  variant_id uuid NOT NULL,
  location_id uuid NOT NULL,
  on_hand bigint NOT NULL DEFAULT 0 CHECK (on_hand >= 0),
  reserved bigint NOT NULL DEFAULT 0 CHECK (reserved >= 0),
  allocated bigint NOT NULL DEFAULT 0 CHECK (allocated >= 0),
  allow_backorder boolean NOT NULL DEFAULT false,
  low_stock_threshold bigint NOT NULL DEFAULT 5 CHECK (low_stock_threshold >= 0),
  version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, variant_id, location_id),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, item_id) REFERENCES inventory_items(store_id, id) ON DELETE CASCADE,
  FOREIGN KEY (store_id, variant_id) REFERENCES product_variants(store_id, id) ON DELETE CASCADE,
  FOREIGN KEY (store_id, location_id) REFERENCES inventory_locations(store_id, id) ON DELETE CASCADE,
  CHECK (allow_backorder OR (on_hand - reserved - allocated >= 0))
);
CREATE INDEX inventory_balances_lookup_idx ON inventory_balances(variant_id, location_id);

CREATE TABLE inventory_reservations (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  balance_id uuid NOT NULL,
  variant_id uuid NOT NULL,
  location_id uuid NOT NULL,
  checkout_session_id uuid NOT NULL,
  order_id uuid,
  quantity integer NOT NULL CHECK (quantity > 0),
  status text NOT NULL DEFAULT 'held' CHECK (status IN ('held', 'committed', 'released', 'expired', 'fulfilled')),
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (checkout_session_id, variant_id, location_id),
  FOREIGN KEY (store_id, balance_id) REFERENCES inventory_balances(store_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (store_id, variant_id) REFERENCES product_variants(store_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (store_id, location_id) REFERENCES inventory_locations(store_id, id) ON DELETE RESTRICT
);
CREATE INDEX inventory_reservations_expiry_idx ON inventory_reservations(expires_at) WHERE status = 'held';

CREATE TABLE inventory_movements (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  balance_id uuid NOT NULL,
  variant_id uuid NOT NULL,
  location_id uuid NOT NULL,
  movement_type text NOT NULL CHECK (movement_type IN ('initial_seed', 'manual_adjustment', 'reserve', 'release_reserve', 'allocate', 'fulfill_deduct', 'return_restock')),
  quantity_delta bigint NOT NULL CHECK (quantity_delta <> 0),
  reference_type text NOT NULL,
  reference_id uuid NOT NULL,
  actor_id uuid,
  reason text,
  occurred_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, balance_id) REFERENCES inventory_balances(store_id, id) ON DELETE RESTRICT
);
CREATE INDEX inventory_movements_balance_idx ON inventory_movements(store_id, balance_id, occurred_at DESC);

-- =============================================================================
-- 7. SHIPPING & TAX PRIMITIVES (ferqora-shipping, ferqora-tax)
-- =============================================================================

CREATE TABLE shipping_zones (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  name text NOT NULL,
  country_codes char(2)[] NOT NULL,
  region_codes text[] NOT NULL DEFAULT '{}',
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, id)
);

CREATE TABLE shipping_methods (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  zone_id uuid NOT NULL,
  code text NOT NULL,
  name text NOT NULL,
  carrier_code text,
  estimated_days_min smallint CHECK (estimated_days_min >= 0),
  estimated_days_max smallint CHECK (estimated_days_max IS NULL OR estimated_days_max >= estimated_days_min),
  tax_class text NOT NULL DEFAULT 'standard' CHECK (tax_class IN ('standard', 'reduced', 'zero', 'exempt')),
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, code),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, zone_id) REFERENCES shipping_zones(store_id, id) ON DELETE CASCADE
);

CREATE TABLE shipping_rates (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  method_id uuid NOT NULL,
  currency char(3) NOT NULL REFERENCES currencies(code),
  rate_type text NOT NULL DEFAULT 'flat' CHECK (rate_type IN ('flat', 'subtotal_tiered', 'weight_tiered')),
  min_subtotal_minor bigint NOT NULL DEFAULT 0 CHECK (min_subtotal_minor >= 0),
  max_subtotal_minor bigint CHECK (max_subtotal_minor IS NULL OR max_subtotal_minor >= min_subtotal_minor),
  min_weight_grams integer NOT NULL DEFAULT 0 CHECK (min_weight_grams >= 0),
  max_weight_grams integer CHECK (max_weight_grams IS NULL OR max_weight_grams >= min_weight_grams),
  amount_minor bigint NOT NULL CHECK (amount_minor >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, method_id) REFERENCES shipping_methods(store_id, id) ON DELETE CASCADE
);

CREATE TABLE tax_zones (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  name text NOT NULL,
  country_code char(2) NOT NULL CHECK (country_code ~ '^[A-Z]{2}$'),
  region_code text,
  postal_prefix text,
  tax_regime text NOT NULL DEFAULT 'sales_tax' CHECK (tax_regime IN ('sales_tax', 'vat', 'gst')),
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, id)
);

CREATE TABLE tax_rules (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  tax_zone_id uuid NOT NULL,
  name text NOT NULL,
  tax_class text NOT NULL DEFAULT 'standard' CHECK (tax_class IN ('standard', 'reduced', 'zero', 'exempt')),
  rate_bps integer NOT NULL CHECK (rate_bps >= 0 AND rate_bps <= 10000),
  priority integer NOT NULL DEFAULT 0,
  compound boolean NOT NULL DEFAULT false,
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, tax_zone_id) REFERENCES tax_zones(store_id, id) ON DELETE CASCADE
);

-- =============================================================================
-- 8. PROMOTIONS & COUPONS (ferqora-promotion)
-- =============================================================================

CREATE TABLE promotions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  name text NOT NULL,
  description text,
  discount_type text NOT NULL CHECK (discount_type IN ('percentage_bps', 'fixed_amount_minor', 'free_shipping')),
  discount_value bigint NOT NULL CHECK (discount_value >= 0),
  currency char(3) REFERENCES currencies(code),
  min_subtotal_minor bigint NOT NULL DEFAULT 0 CHECK (min_subtotal_minor >= 0),
  max_discount_minor bigint CHECK (max_discount_minor IS NULL OR max_discount_minor > 0),
  starts_at timestamptz NOT NULL DEFAULT now(),
  ends_at timestamptz,
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, id),
  CHECK (ends_at IS NULL OR ends_at > starts_at)
);

CREATE TABLE promotion_rules (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  promotion_id uuid NOT NULL,
  rule_type text NOT NULL CHECK (rule_type IN ('min_quantity', 'eligible_category', 'eligible_variant', 'customer_segment')),
  rule_config jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, promotion_id) REFERENCES promotions(store_id, id) ON DELETE CASCADE
);

CREATE TABLE coupon_codes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  promotion_id uuid NOT NULL,
  code text NOT NULL CHECK (code = upper(trim(code)) AND length(code) >= 3),
  max_uses integer CHECK (max_uses IS NULL OR max_uses > 0),
  max_uses_per_customer integer NOT NULL DEFAULT 1 CHECK (max_uses_per_customer > 0),
  current_uses integer NOT NULL DEFAULT 0 CHECK (current_uses >= 0),
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, code),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, promotion_id) REFERENCES promotions(store_id, id) ON DELETE CASCADE,
  CHECK (max_uses IS NULL OR current_uses <= max_uses)
);

-- =============================================================================
-- 9. CARTS & CHECKOUT SESSIONS (ferqora-cart, ferqora-checkout)
-- =============================================================================

CREATE TABLE carts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  channel_id uuid NOT NULL,
  customer_id uuid,
  currency char(3) NOT NULL REFERENCES currencies(code),
  locale text NOT NULL DEFAULT 'en-US',
  coupon_code_id uuid,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'converted', 'abandoned', 'expired')),
  version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, channel_id) REFERENCES sales_channels(store_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (store_id, customer_id) REFERENCES customers(store_id, id) ON DELETE SET NULL,
  FOREIGN KEY (store_id, coupon_code_id) REFERENCES coupon_codes(store_id, id) ON DELETE SET NULL
);

CREATE TABLE cart_lines (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  cart_id uuid NOT NULL,
  variant_id uuid NOT NULL,
  quantity integer NOT NULL CHECK (quantity > 0 AND quantity <= 10000),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (cart_id, variant_id),
  FOREIGN KEY (store_id, cart_id) REFERENCES carts(store_id, id) ON DELETE CASCADE,
  FOREIGN KEY (store_id, variant_id) REFERENCES product_variants(store_id, id) ON DELETE RESTRICT
);

CREATE TABLE cart_adjustments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  cart_id uuid NOT NULL,
  promotion_id uuid,
  code_snapshot text,
  description text NOT NULL,
  amount_minor bigint NOT NULL CHECK (amount_minor >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, cart_id) REFERENCES carts(store_id, id) ON DELETE CASCADE
);

CREATE TABLE checkout_sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  channel_id uuid NOT NULL,
  cart_id uuid NOT NULL UNIQUE,
  customer_id uuid,
  customer_email text,
  currency char(3) NOT NULL REFERENCES currencies(code),
  shipping_method_id uuid,
  shipping_address_json jsonb,
  billing_address_json jsonb,
  subtotal_minor bigint NOT NULL DEFAULT 0 CHECK (subtotal_minor >= 0),
  discount_minor bigint NOT NULL DEFAULT 0 CHECK (discount_minor >= 0),
  shipping_minor bigint NOT NULL DEFAULT 0 CHECK (shipping_minor >= 0),
  tax_minor bigint NOT NULL DEFAULT 0 CHECK (tax_minor >= 0),
  total_minor bigint NOT NULL DEFAULT 0 CHECK (total_minor >= 0),
  quote_fingerprint text,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'quoted', 'payment_pending', 'requires_action', 'completed', 'expired', 'cancelled')),
  version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  expires_at timestamptz NOT NULL,
  completed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, cart_id) REFERENCES carts(store_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (store_id, channel_id) REFERENCES sales_channels(store_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (store_id, shipping_method_id) REFERENCES shipping_methods(store_id, id) ON DELETE SET NULL,
  CHECK (total_minor = subtotal_minor + tax_minor + shipping_minor - discount_minor)
);

-- =============================================================================
-- 10. ORDERS & IMMUTABLE SNAPSHOTS (ferqora-orders)
-- =============================================================================

CREATE TABLE orders (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE RESTRICT,
  channel_id uuid NOT NULL,
  cart_id uuid UNIQUE,
  checkout_session_id uuid UNIQUE,
  customer_id uuid,
  customer_email text NOT NULL,
  guest_lookup_token_sha256 text UNIQUE,
  order_number text NOT NULL,
  currency char(3) NOT NULL REFERENCES currencies(code),
  tax_inclusive boolean NOT NULL DEFAULT false,
  subtotal_minor bigint NOT NULL CHECK (subtotal_minor >= 0),
  discount_minor bigint NOT NULL DEFAULT 0 CHECK (discount_minor >= 0),
  shipping_minor bigint NOT NULL DEFAULT 0 CHECK (shipping_minor >= 0),
  tax_minor bigint NOT NULL DEFAULT 0 CHECK (tax_minor >= 0),
  total_minor bigint NOT NULL CHECK (total_minor >= 0),
  order_status text NOT NULL DEFAULT 'placed' CHECK (order_status IN ('draft', 'placed', 'confirmed', 'completed', 'cancelled')),
  payment_status text NOT NULL DEFAULT 'pending' CHECK (payment_status IN ('pending', 'authorized', 'partially_paid', 'paid', 'partially_refunded', 'refunded', 'voided', 'failed')),
  fulfillment_status text NOT NULL DEFAULT 'unfulfilled' CHECK (fulfillment_status IN ('unfulfilled', 'partially_fulfilled', 'fulfilled', 'cancelled')),
  return_status text NOT NULL DEFAULT 'none' CHECK (return_status IN ('none', 'return_requested', 'partially_returned', 'returned')),
  cancellation_reason text,
  version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  placed_at timestamptz NOT NULL DEFAULT now(),
  confirmed_at timestamptz,
  cancelled_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, order_number),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, channel_id) REFERENCES sales_channels(store_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (store_id, cart_id) REFERENCES carts(store_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (store_id, checkout_session_id) REFERENCES checkout_sessions(store_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (store_id, customer_id) REFERENCES customers(store_id, id) ON DELETE SET NULL,
  CHECK (
    (tax_inclusive = false AND total_minor = subtotal_minor + tax_minor + shipping_minor - discount_minor)
    OR
    (tax_inclusive = true AND total_minor = subtotal_minor + shipping_minor - discount_minor AND tax_minor <= total_minor)
  )
);
CREATE INDEX orders_store_placed_idx ON orders(store_id, placed_at DESC);
CREATE INDEX orders_customer_idx ON orders(store_id, customer_id, placed_at DESC);

CREATE TABLE order_lines (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  order_id uuid NOT NULL,
  variant_id uuid,
  sku_snapshot text NOT NULL,
  name_snapshot text NOT NULL,
  options_snapshot jsonb NOT NULL DEFAULT '[]'::jsonb,
  requires_shipping boolean NOT NULL DEFAULT true,
  quantity integer NOT NULL CHECK (quantity > 0),
  unit_amount_minor bigint NOT NULL CHECK (unit_amount_minor >= 0),
  subtotal_amount_minor bigint NOT NULL CHECK (subtotal_amount_minor >= 0),
  discount_amount_minor bigint NOT NULL DEFAULT 0 CHECK (discount_amount_minor >= 0),
  tax_rate_bps integer NOT NULL DEFAULT 0 CHECK (tax_rate_bps >= 0),
  tax_amount_minor bigint NOT NULL DEFAULT 0 CHECK (tax_amount_minor >= 0),
  total_amount_minor bigint NOT NULL CHECK (total_amount_minor >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, order_id) REFERENCES orders(store_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (store_id, variant_id) REFERENCES product_variants(store_id, id) ON DELETE SET NULL,
  CHECK (subtotal_amount_minor = unit_amount_minor * quantity)
);
CREATE INDEX order_lines_order_idx ON order_lines(store_id, order_id);

CREATE TABLE order_tax_lines (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  order_id uuid NOT NULL,
  order_line_id uuid,
  title text NOT NULL,
  jurisdiction_code text NOT NULL,
  rate_bps integer NOT NULL CHECK (rate_bps >= 0),
  taxable_amount_minor bigint NOT NULL CHECK (taxable_amount_minor >= 0),
  tax_amount_minor bigint NOT NULL CHECK (tax_amount_minor >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, order_id) REFERENCES orders(store_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (store_id, order_line_id) REFERENCES order_lines(store_id, id) ON DELETE RESTRICT
);

CREATE TABLE order_shipping_lines (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  order_id uuid NOT NULL,
  shipping_method_id uuid,
  code_snapshot text NOT NULL,
  name_snapshot text NOT NULL,
  amount_minor bigint NOT NULL CHECK (amount_minor >= 0),
  tax_amount_minor bigint NOT NULL DEFAULT 0 CHECK (tax_amount_minor >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, order_id) REFERENCES orders(store_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (store_id, shipping_method_id) REFERENCES shipping_methods(store_id, id) ON DELETE SET NULL
);

CREATE TABLE order_discounts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  order_id uuid NOT NULL,
  promotion_id uuid,
  coupon_code_id uuid,
  code_snapshot text,
  title_snapshot text NOT NULL,
  amount_minor bigint NOT NULL CHECK (amount_minor > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, order_id) REFERENCES orders(store_id, id) ON DELETE RESTRICT
);

CREATE TABLE order_addresses (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  order_id uuid NOT NULL,
  address_type text NOT NULL CHECK (address_type IN ('shipping', 'billing')),
  recipient_name text NOT NULL,
  company text,
  line1 text NOT NULL,
  line2 text,
  city text NOT NULL,
  region_code text,
  postal_code text NOT NULL,
  country_code char(2) NOT NULL CHECK (country_code ~ '^[A-Z]{2}$'),
  phone text,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (order_id, address_type),
  FOREIGN KEY (store_id, order_id) REFERENCES orders(store_id, id) ON DELETE RESTRICT
);

CREATE TABLE order_status_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  order_id uuid NOT NULL,
  dimension text NOT NULL CHECK (dimension IN ('order', 'payment', 'fulfillment', 'return')),
  from_status text,
  to_status text NOT NULL,
  actor_type text NOT NULL CHECK (actor_type IN ('customer', 'staff', 'system', 'webhook')),
  actor_id uuid,
  note text,
  occurred_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, order_id) REFERENCES orders(store_id, id) ON DELETE RESTRICT
);

CREATE TABLE order_adjustments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  order_id uuid NOT NULL,
  reason text NOT NULL,
  amount_delta_minor bigint NOT NULL CHECK (amount_delta_minor <> 0),
  tax_delta_minor bigint NOT NULL DEFAULT 0,
  created_by uuid REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, order_id) REFERENCES orders(store_id, id) ON DELETE RESTRICT
);

CREATE TABLE coupon_redemptions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  coupon_code_id uuid NOT NULL,
  order_id uuid NOT NULL UNIQUE,
  customer_id uuid,
  discount_amount_minor bigint NOT NULL CHECK (discount_amount_minor > 0),
  status text NOT NULL DEFAULT 'committed' CHECK (status IN ('committed', 'released')),
  redeemed_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, coupon_code_id) REFERENCES coupon_codes(store_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (store_id, order_id) REFERENCES orders(store_id, id) ON DELETE RESTRICT
);

-- =============================================================================
-- 11. PAYMENTS, WEBHOOKS & REFUND LEDGER (ferqora-payment)
-- =============================================================================

CREATE TABLE payment_intents (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  order_id uuid NOT NULL,
  provider text NOT NULL CHECK (provider IN ('stripe_v1', 'manual_v1', 'vnpay_v1')),
  provider_account_ref text NOT NULL,
  provider_intent_ref text,
  currency char(3) NOT NULL REFERENCES currencies(code),
  amount_minor bigint NOT NULL CHECK (amount_minor >= 0),
  authorized_amount_minor bigint NOT NULL DEFAULT 0 CHECK (authorized_amount_minor >= 0),
  captured_amount_minor bigint NOT NULL DEFAULT 0 CHECK (captured_amount_minor >= 0),
  refunded_amount_minor bigint NOT NULL DEFAULT 0 CHECK (refunded_amount_minor >= 0),
  status text NOT NULL DEFAULT 'created' CHECK (status IN ('created', 'requires_action', 'processing', 'authorized', 'partially_captured', 'captured', 'failed', 'cancelled')),
  version bigint NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, order_id) REFERENCES orders(store_id, id) ON DELETE RESTRICT,
  CHECK (authorized_amount_minor <= amount_minor),
  CHECK (captured_amount_minor <= authorized_amount_minor OR provider = 'manual_v1'),
  CHECK (refunded_amount_minor <= captured_amount_minor)
);
CREATE UNIQUE INDEX payment_intents_provider_unique
  ON payment_intents(provider, provider_account_ref, provider_intent_ref)
  WHERE provider_intent_ref IS NOT NULL;

CREATE TABLE payment_attempts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  payment_intent_id uuid NOT NULL,
  idempotency_key text NOT NULL,
  status text NOT NULL DEFAULT 'created' CHECK (status IN ('created', 'requires_action', 'processing', 'authorized', 'captured', 'failed', 'cancelled')),
  redirect_url text,
  failure_code text,
  failure_message text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (payment_intent_id, idempotency_key),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, payment_intent_id) REFERENCES payment_intents(store_id, id) ON DELETE RESTRICT
);

CREATE TABLE payment_transactions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  payment_intent_id uuid NOT NULL,
  payment_attempt_id uuid,
  provider text NOT NULL,
  provider_account_ref text NOT NULL,
  provider_transaction_ref text NOT NULL,
  kind text NOT NULL CHECK (kind IN ('authorization', 'capture', 'void', 'refund')),
  currency char(3) NOT NULL REFERENCES currencies(code),
  amount_minor bigint NOT NULL CHECK (amount_minor > 0),
  status text NOT NULL CHECK (status IN ('succeeded', 'failed')),
  raw_metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  occurred_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (provider, provider_account_ref, provider_transaction_ref),
  FOREIGN KEY (store_id, payment_intent_id) REFERENCES payment_intents(store_id, id) ON DELETE RESTRICT
);

CREATE TABLE payment_refunds (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  order_id uuid NOT NULL,
  payment_intent_id uuid NOT NULL,
  idempotency_key text NOT NULL,
  provider_refund_ref text,
  currency char(3) NOT NULL REFERENCES currencies(code),
  amount_minor bigint NOT NULL CHECK (amount_minor > 0),
  reason text NOT NULL,
  status text NOT NULL DEFAULT 'requested' CHECK (status IN ('requested', 'approved', 'processing', 'succeeded', 'failed', 'cancelled')),
  requested_by uuid REFERENCES users(id),
  approved_by uuid REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, payment_intent_id, idempotency_key),
  FOREIGN KEY (store_id, order_id) REFERENCES orders(store_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (store_id, payment_intent_id) REFERENCES payment_intents(store_id, id) ON DELETE RESTRICT
);

CREATE TABLE provider_webhook_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid REFERENCES stores(id) ON DELETE SET NULL,
  provider text NOT NULL,
  provider_account_ref text NOT NULL,
  provider_event_id text NOT NULL,
  event_type text NOT NULL,
  payload_sha256 text NOT NULL,
  signature_header text NOT NULL,
  verified_at timestamptz NOT NULL DEFAULT now(),
  processed_at timestamptz,
  processing_error text,
  UNIQUE (provider, provider_account_ref, provider_event_id)
);

-- =============================================================================
-- 12. FULFILLMENTS, SHIPMENTS & RETURNS (ferqora-orders)
-- =============================================================================

CREATE TABLE fulfillments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  order_id uuid NOT NULL,
  location_id uuid NOT NULL,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'allocated', 'packed', 'shipped', 'delivered', 'cancelled')),
  created_by uuid REFERENCES users(id),
  shipped_at timestamptz,
  delivered_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, order_id) REFERENCES orders(store_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (store_id, location_id) REFERENCES inventory_locations(store_id, id) ON DELETE RESTRICT
);

CREATE TABLE fulfillment_lines (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  fulfillment_id uuid NOT NULL,
  order_line_id uuid NOT NULL,
  quantity integer NOT NULL CHECK (quantity > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (fulfillment_id, order_line_id),
  FOREIGN KEY (store_id, fulfillment_id) REFERENCES fulfillments(store_id, id) ON DELETE CASCADE,
  FOREIGN KEY (store_id, order_line_id) REFERENCES order_lines(store_id, id) ON DELETE RESTRICT
);

CREATE TABLE shipments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  fulfillment_id uuid NOT NULL,
  carrier text NOT NULL,
  tracking_number text NOT NULL,
  tracking_url text,
  dispatched_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, fulfillment_id) REFERENCES fulfillments(store_id, id) ON DELETE CASCADE
);

CREATE TABLE returns (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  order_id uuid NOT NULL,
  rma_number text NOT NULL,
  status text NOT NULL DEFAULT 'requested' CHECK (status IN ('requested', 'approved', 'in_transit', 'received', 'inspected', 'completed', 'rejected')),
  reason text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, rma_number),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, order_id) REFERENCES orders(store_id, id) ON DELETE RESTRICT
);

CREATE TABLE return_lines (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  return_id uuid NOT NULL,
  order_line_id uuid NOT NULL,
  quantity integer NOT NULL CHECK (quantity > 0),
  restock_disposition text NOT NULL DEFAULT 'pending' CHECK (restock_disposition IN ('pending', 'restock', 'write_off')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (return_id, order_line_id),
  FOREIGN KEY (store_id, return_id) REFERENCES returns(store_id, id) ON DELETE CASCADE,
  FOREIGN KEY (store_id, order_line_id) REFERENCES order_lines(store_id, id) ON DELETE RESTRICT
);

-- =============================================================================
-- 13. CONTENT, SEO & THEMES (ferqora-content)
-- =============================================================================

CREATE TABLE pages (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  handle text NOT NULL CHECK (handle ~ '^[a-z0-9][a-z0-9-]*$'),
  title text NOT NULL,
  body_sanitized_html text NOT NULL DEFAULT '',
  status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'published', 'archived')),
  seo_title text,
  seo_description text,
  published_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, handle)
);

CREATE TABLE menus (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  handle text NOT NULL CHECK (handle IN ('main-header', 'main-footer', 'announcement', 'custom')),
  title text NOT NULL,
  items_json jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(items_json) = 'array'),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, handle)
);

CREATE TABLE redirects (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  source_path text NOT NULL CHECK (source_path ~ '^/'),
  target_path text NOT NULL CHECK (target_path ~ '^/' AND source_path <> target_path),
  status_code smallint NOT NULL DEFAULT 301 CHECK (status_code IN (301, 302, 307, 308)),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, source_path)
);

CREATE TABLE theme_instances (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  channel_id uuid NOT NULL,
  theme_id text NOT NULL,
  theme_version text NOT NULL,
  role text NOT NULL DEFAULT 'draft' CHECK (role IN ('live', 'draft', 'archived')),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, channel_id) REFERENCES sales_channels(store_id, id) ON DELETE CASCADE
);

CREATE TABLE theme_settings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  theme_instance_id uuid NOT NULL,
  locale_code text NOT NULL DEFAULT 'en-US',
  revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
  tokens_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  sections_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  updated_by uuid REFERENCES users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (theme_instance_id, locale_code, revision),
  FOREIGN KEY (store_id, theme_instance_id) REFERENCES theme_instances(store_id, id) ON DELETE CASCADE
);

-- =============================================================================
-- 14. EXTENSIONS, OUTBOX & OPERATIONS (ferqora-extension, ferqora-observability)
-- =============================================================================

CREATE TABLE installed_apps (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  app_identifier text NOT NULL CHECK (app_identifier ~ '^[a-z0-9_.-]{3,100}$'),
  name text NOT NULL,
  version text NOT NULL,
  sdk_constraint text NOT NULL,
  webhook_secret_ciphertext bytea NOT NULL,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'revoked')),
  installed_by uuid REFERENCES users(id),
  installed_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  UNIQUE (store_id, app_identifier),
  UNIQUE (store_id, id)
);

CREATE TABLE app_grants (
  store_id uuid NOT NULL,
  installed_app_id uuid NOT NULL,
  permission_scope text NOT NULL CHECK (permission_scope ~ '^[a-z_]+\.(read|write)$'),
  granted_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (store_id, installed_app_id, permission_scope),
  FOREIGN KEY (store_id, installed_app_id) REFERENCES installed_apps(store_id, id) ON DELETE CASCADE
);

CREATE TABLE webhook_subscriptions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  installed_app_id uuid NOT NULL,
  event_type text NOT NULL,
  target_url text NOT NULL CHECK (target_url ~ '^https://'),
  active boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (installed_app_id, event_type, target_url),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, installed_app_id) REFERENCES installed_apps(store_id, id) ON DELETE CASCADE
);

CREATE TABLE outbox_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  event_type text NOT NULL,
  aggregate_type text NOT NULL,
  aggregate_id uuid NOT NULL,
  schema_version integer NOT NULL DEFAULT 1 CHECK (schema_version >= 1),
  correlation_id uuid,
  payload jsonb NOT NULL,
  occurred_at timestamptz NOT NULL DEFAULT now(),
  available_at timestamptz NOT NULL DEFAULT now(),
  attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  max_attempts integer NOT NULL DEFAULT 10 CHECK (max_attempts >= 1),
  processed_at timestamptz,
  dead_lettered_at timestamptz,
  last_error text,
  UNIQUE (store_id, id)
);
CREATE INDEX outbox_pending_idx
  ON outbox_events(available_at, occurred_at)
  WHERE processed_at IS NULL AND dead_lettered_at IS NULL;

CREATE TABLE webhook_delivery_attempts (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  subscription_id uuid NOT NULL,
  outbox_event_id uuid NOT NULL,
  attempt_number smallint NOT NULL CHECK (attempt_number >= 1),
  request_signature text NOT NULL,
  response_status smallint,
  duration_ms integer,
  error_message text,
  attempted_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (store_id, subscription_id) REFERENCES webhook_subscriptions(store_id, id) ON DELETE CASCADE,
  FOREIGN KEY (store_id, outbox_event_id) REFERENCES outbox_events(store_id, id) ON DELETE CASCADE
);

CREATE TABLE idempotency_keys (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  principal_scope text NOT NULL,
  route text NOT NULL,
  key text NOT NULL CHECK (length(key) BETWEEN 8 AND 255),
  request_sha256 text NOT NULL,
  status text NOT NULL DEFAULT 'in_progress' CHECK (status IN ('in_progress', 'completed')),
  result_status integer,
  result_json jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  UNIQUE (store_id, principal_scope, route, key)
);
CREATE INDEX idempotency_keys_expiry_idx ON idempotency_keys(expires_at);

CREATE TABLE jobs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid REFERENCES stores(id) ON DELETE CASCADE,
  queue_name text NOT NULL DEFAULT 'default',
  job_type text NOT NULL,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  status text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'dead_letter')),
  attempts integer NOT NULL DEFAULT 0,
  max_attempts integer NOT NULL DEFAULT 5,
  run_at timestamptz NOT NULL DEFAULT now(),
  completed_at timestamptz,
  last_error text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX jobs_poll_idx ON jobs(queue_name, run_at) WHERE status = 'queued';

CREATE TABLE audit_events (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid REFERENCES stores(id) ON DELETE RESTRICT,
  actor_type text NOT NULL CHECK (actor_type IN ('staff', 'customer', 'app', 'system', 'webhook')),
  actor_id text NOT NULL,
  action text NOT NULL,
  target_type text NOT NULL,
  target_id text NOT NULL,
  request_id text NOT NULL,
  ip_hash text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  occurred_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_events_store_time_idx ON audit_events(store_id, occurred_at DESC);

-- =============================================================================
-- 15. FINANCIAL & SECURITY ENFORCEMENT TRIGGERS
-- =============================================================================

-- 15.1 Append-Only Ledger & Audit Trigger (Blocks UPDATE and DELETE)
CREATE OR REPLACE FUNCTION fn_prevent_immutable_table_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'IMMUTABLE_LEDGER_VIOLATION: Table "%" is append-only; % operation is forbidden.', TG_TABLE_NAME, TG_OP
    USING ERRCODE = 'integrity_constraint_violation';
END;
$$;

CREATE TRIGGER trg_audit_events_immutable
  BEFORE UPDATE OR DELETE ON audit_events
  FOR EACH ROW EXECUTE FUNCTION fn_prevent_immutable_table_mutation();

CREATE TRIGGER trg_payment_transactions_immutable
  BEFORE UPDATE OR DELETE ON payment_transactions
  FOR EACH ROW EXECUTE FUNCTION fn_prevent_immutable_table_mutation();

CREATE TRIGGER trg_inventory_movements_immutable
  BEFORE UPDATE OR DELETE ON inventory_movements
  FOR EACH ROW EXECUTE FUNCTION fn_prevent_immutable_table_mutation();

CREATE TRIGGER trg_order_status_events_immutable
  BEFORE UPDATE OR DELETE ON order_status_events
  FOR EACH ROW EXECUTE FUNCTION fn_prevent_immutable_table_mutation();

-- 15.2 Placed Order Lines Snapshot Immutability Trigger
CREATE OR REPLACE FUNCTION fn_prevent_order_line_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'ORDER_SNAPSHOT_IMMUTABLE: Placed order_lines cannot be modified or deleted (%). Use order_adjustments or returns instead.', TG_OP
    USING ERRCODE = 'integrity_constraint_violation';
END;
$$;

CREATE TRIGGER trg_order_lines_immutable
  BEFORE UPDATE OR DELETE ON order_lines
  FOR EACH ROW EXECUTE FUNCTION fn_prevent_order_line_mutation();

-- 15.3 Cumulative Refund Ceiling Trigger (Concurrency-Safe via Parent Row Lock)
CREATE OR REPLACE FUNCTION fn_enforce_refund_ceiling()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  v_captured_minor bigint;
  v_intent_currency char(3);
  v_cumulative_refunds bigint;
BEGIN
  -- Lock the parent payment_intent row exclusively to serialize concurrent refund requests
  SELECT captured_amount_minor, currency
    INTO v_captured_minor, v_intent_currency
    FROM payment_intents
   WHERE id = NEW.payment_intent_id
     AND store_id = NEW.store_id
     FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'PAYMENT_INTENT_NOT_FOUND: Payment intent % not found for store %', NEW.payment_intent_id, NEW.store_id
      USING ERRCODE = 'foreign_key_violation';
  END IF;

  IF NEW.currency <> v_intent_currency THEN
    RAISE EXCEPTION 'REFUND_CURRENCY_MISMATCH: Refund currency % does not match payment intent currency %', NEW.currency, v_intent_currency
      USING ERRCODE = 'check_violation';
  END IF;

  SELECT COALESCE(SUM(amount_minor), 0)
    INTO v_cumulative_refunds
    FROM payment_refunds
   WHERE payment_intent_id = NEW.payment_intent_id
     AND id <> COALESCE(NEW.id, '00000000-0000-0000-0000-000000000000'::uuid)
     AND status IN ('requested', 'approved', 'processing', 'succeeded');

  IF NEW.status IN ('requested', 'approved', 'processing', 'succeeded') THEN
    v_cumulative_refunds := v_cumulative_refunds + NEW.amount_minor;
  END IF;

  IF v_cumulative_refunds > v_captured_minor THEN
    RAISE EXCEPTION 'REFUND_EXCEEDS_CAPTURED_AMOUNT: Cumulative refund (%) exceeds captured amount (%) for payment_intent %',
      v_cumulative_refunds, v_captured_minor, NEW.payment_intent_id
      USING ERRCODE = 'check_violation';
  END IF;

  -- Synchronize payment_intents.refunded_amount_minor for succeeded refunds
  UPDATE payment_intents
     SET refunded_amount_minor = (
           SELECT COALESCE(SUM(amount_minor), 0)
             FROM (
               SELECT amount_minor FROM payment_refunds
                WHERE payment_intent_id = NEW.payment_intent_id
                  AND id <> NEW.id
                  AND status = 'succeeded'
               UNION ALL
               SELECT CASE WHEN NEW.status = 'succeeded' THEN NEW.amount_minor ELSE 0 END
             ) s
         ),
         updated_at = now()
   WHERE id = NEW.payment_intent_id;

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_payment_refunds_ceiling
  BEFORE INSERT OR UPDATE ON payment_refunds
  FOR EACH ROW EXECUTE FUNCTION fn_enforce_refund_ceiling();

-- 15.4 Fulfillment Quantity Bound Trigger
CREATE OR REPLACE FUNCTION fn_enforce_fulfillment_quantity_cap()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  v_ordered_qty integer;
  v_existing_fulfilled_qty integer;
BEGIN
  SELECT quantity INTO v_ordered_qty
    FROM order_lines
   WHERE id = NEW.order_line_id
     AND store_id = NEW.store_id
     FOR UPDATE;

  SELECT COALESCE(SUM(fl.quantity), 0)
    INTO v_existing_fulfilled_qty
    FROM fulfillment_lines fl
    JOIN fulfillments f ON f.id = fl.fulfillment_id
   WHERE fl.order_line_id = NEW.order_line_id
     AND fl.id <> COALESCE(NEW.id, '00000000-0000-0000-0000-000000000000'::uuid)
     AND f.status <> 'cancelled';

  IF (v_existing_fulfilled_qty + NEW.quantity) > v_ordered_qty THEN
    RAISE EXCEPTION 'FULFILLMENT_QUANTITY_EXCEEDED: Cannot fulfill % units (ordered: %)',
      (v_existing_fulfilled_qty + NEW.quantity), v_ordered_qty
      USING ERRCODE = 'check_violation';
  END IF;

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_fulfillment_lines_cap
  BEFORE INSERT OR UPDATE ON fulfillment_lines
  FOR EACH ROW EXECUTE FUNCTION fn_enforce_fulfillment_quantity_cap();

-- 15.5 Return Quantity Bound Trigger (Cannot return more than shipped quantity)
CREATE OR REPLACE FUNCTION fn_enforce_return_quantity_cap()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
  v_shipped_qty integer;
  v_existing_returned_qty integer;
BEGIN
  PERFORM 1 FROM order_lines WHERE id = NEW.order_line_id AND store_id = NEW.store_id FOR UPDATE;

  SELECT COALESCE(SUM(fl.quantity), 0)
    INTO v_shipped_qty
    FROM fulfillment_lines fl
    JOIN fulfillments f ON f.id = fl.fulfillment_id
   WHERE fl.order_line_id = NEW.order_line_id
     AND f.status IN ('shipped', 'delivered');

  SELECT COALESCE(SUM(rl.quantity), 0)
    INTO v_existing_returned_qty
    FROM return_lines rl
    JOIN returns r ON r.id = rl.return_id
   WHERE rl.order_line_id = NEW.order_line_id
     AND rl.id <> COALESCE(NEW.id, '00000000-0000-0000-0000-000000000000'::uuid)
     AND r.status <> 'rejected';

  IF (v_existing_returned_qty + NEW.quantity) > v_shipped_qty THEN
    RAISE EXCEPTION 'RETURN_QUANTITY_EXCEEDED: Cannot return % units (shipped: %)',
      (v_existing_returned_qty + NEW.quantity), v_shipped_qty
      USING ERRCODE = 'check_violation';
  END IF;

  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_return_lines_cap
  BEFORE INSERT OR UPDATE ON return_lines
  FOR EACH ROW EXECUTE FUNCTION fn_enforce_return_quantity_cap();

-- Record migration version
INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (1, '0001_initial_schema', encode(digest('0001_initial_schema_v1', 'sha256'), 'hex'));

COMMIT;
