-- =============================================================================
-- FERQORA Migration 0014: Global Tax & Payment Provider Architecture
-- Phase 5-12C (Global-First Commerce Engineering, Backward-Compatible with v13)
--
-- Adds:
--   1. `tax_jurisdiction_configs` (per-store jurisdiction tax governance lifecycle;
--      ZERO `active` rows seeded; DB CHECK requires owner + specialist refs for `active`)
--   2. `tax_provider_configs` (per-store encrypted tax provider configs, lifecycle & health)
--   3. `payment_provider_configs` (provider-independent per-store payment provider activation,
--      account-country, presentment/settlement & method governance; ZERO `active` production
--      providers seeded; DB CHECK requires owner + external verification refs for `active`)
--   4. `tax_calculation_audits` (data-minimized reproducible tax quote/failure/refund audit log;
--      ZERO raw customer PII, ZERO raw provider credentials)
--   5. Additive immutable tax snapshot, presentment/settlement & refund tax-allocation columns
--      on `checkout_sessions`, `orders`, `payment_intents`, and `payment_refunds`.
--
-- Preserves:
--   - All existing orders, payment records, tax zones/rules/exemptions, and Stripe configs.
--   - All 249 `platform_country_readiness` rows (`supported = 0` invariant unchanged).
-- =============================================================================

BEGIN;

-- 1. Tax Jurisdiction Configuration Governance (Section 3.4)
CREATE TABLE IF NOT EXISTS tax_jurisdiction_configs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  country_code char(2) NOT NULL REFERENCES countries(code) ON DELETE RESTRICT,
  region_code text NOT NULL DEFAULT '',
  status text NOT NULL DEFAULT 'not_configured' CHECK (
    status IN (
      'not_configured',
      'pending_review',
      'test_only',
      'approved_for_activation',
      'active',
      'blocked'
    )
  ),
  tax_regime text NOT NULL DEFAULT 'vat' CHECK (
    tax_regime IN (
      'sales_tax',
      'vat',
      'gst',
      'consumption_tax',
      'digital_services_tax',
      'zero_tax'
    )
  ),
  provider_id text NOT NULL DEFAULT 'ferqora_local_v1',
  rule_version bigint NOT NULL DEFAULT 1 CHECK (rule_version >= 1),
  tax_inclusive boolean NOT NULL DEFAULT false,
  supports_b2b_reverse_charge boolean NOT NULL DEFAULT false,
  owner_authorization_ref text,
  specialist_clearance_ref text,
  notes text,
  updated_by uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, country_code, region_code),
  CONSTRAINT tax_jurisdiction_active_requires_clearances CHECK (
    status <> 'active'
    OR (
      owner_authorization_ref IS NOT NULL
      AND length(trim(owner_authorization_ref)) > 0
      AND specialist_clearance_ref IS NOT NULL
      AND length(trim(specialist_clearance_ref)) > 0
    )
  )
);

CREATE INDEX IF NOT EXISTS idx_tax_jurisdiction_configs_store_status
  ON tax_jurisdiction_configs(store_id, status, country_code);

-- 2. Tax Provider Configurations (Section 3.3 & Section 6)
CREATE TABLE IF NOT EXISTS tax_provider_configs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  provider_id text NOT NULL CHECK (length(trim(provider_id)) > 0 AND length(provider_id) <= 64),
  display_name text NOT NULL,
  lifecycle_state text NOT NULL DEFAULT 'unconfigured' CHECK (
    lifecycle_state IN (
      'unconfigured',
      'test_only',
      'pending_review',
      'approved',
      'active',
      'suspended'
    )
  ),
  capability_version text NOT NULL DEFAULT 'v1',
  supported_countries text[] NOT NULL DEFAULT ARRAY[]::text[],
  supported_currencies text[] NOT NULL DEFAULT ARRAY[]::text[],
  supported_tax_regimes text[] NOT NULL DEFAULT ARRAY['vat', 'sales_tax', 'gst']::text[],
  timeout_ms integer NOT NULL DEFAULT 3000 CHECK (timeout_ms >= 100 AND timeout_ms <= 30000),
  max_retries smallint NOT NULL DEFAULT 1 CHECK (max_retries >= 0 AND max_retries <= 5),
  fail_closed_on_outage boolean NOT NULL DEFAULT true,
  encrypted_credentials_b64 text,
  credential_key_id text,
  health_status text NOT NULL DEFAULT 'unknown' CHECK (
    health_status IN ('healthy', 'degraded', 'unavailable', 'unknown')
  ),
  last_health_check_at timestamptz,
  owner_authorization_ref text,
  specialist_clearance_ref text,
  updated_by uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, provider_id),
  CONSTRAINT tax_provider_active_requires_clearances CHECK (
    lifecycle_state <> 'active'
    OR (
      owner_authorization_ref IS NOT NULL
      AND length(trim(owner_authorization_ref)) > 0
      AND specialist_clearance_ref IS NOT NULL
      AND length(trim(specialist_clearance_ref)) > 0
    )
  )
);

CREATE INDEX IF NOT EXISTS idx_tax_provider_configs_store
  ON tax_provider_configs(store_id, lifecycle_state);

-- 3. Provider-Independent Payment Provider Governance Configurations (Section 4.1 & 4.5)
CREATE TABLE IF NOT EXISTS payment_provider_configs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  provider_id text NOT NULL CHECK (provider_id IN ('stripe_v1', 'manual_v1', 'vnpay_v1')),
  lifecycle_state text NOT NULL DEFAULT 'unconfigured' CHECK (
    lifecycle_state IN (
      'unconfigured',
      'test_only',
      'pending_review',
      'approved',
      'active',
      'suspended'
    )
  ),
  account_reference text,
  account_country_code char(2) REFERENCES countries(code) ON DELETE RESTRICT,
  settlement_currency char(3),
  enabled_payment_methods text[] NOT NULL DEFAULT ARRAY[]::text[],
  allowed_countries text[] NOT NULL DEFAULT ARRAY[]::text[],
  capture_method text NOT NULL DEFAULT 'automatic' CHECK (capture_method IN ('automatic', 'manual')),
  capability_version text NOT NULL DEFAULT 'p5-12c-v1',
  health_status text NOT NULL DEFAULT 'unknown' CHECK (
    health_status IN ('healthy', 'degraded', 'unavailable', 'unknown')
  ),
  encrypted_credentials_b64 text,
  owner_authorization_ref text,
  external_verification_ref text,
  test_evidence_ref text,
  updated_by uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (store_id, provider_id),
  CONSTRAINT payment_provider_active_requires_authorizations CHECK (
    lifecycle_state <> 'active'
    OR (
      owner_authorization_ref IS NOT NULL
      AND length(trim(owner_authorization_ref)) > 0
      AND external_verification_ref IS NOT NULL
      AND length(trim(external_verification_ref)) > 0
      AND test_evidence_ref IS NOT NULL
      AND length(trim(test_evidence_ref)) > 0
    )
  )
);

CREATE INDEX IF NOT EXISTS idx_payment_provider_configs_store
  ON payment_provider_configs(store_id, lifecycle_state);

-- 4. Data-Minimized Tax Calculation & Governance Audit Log (ZERO customer PII, ZERO credentials)
CREATE TABLE IF NOT EXISTS tax_calculation_audits (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  calculation_ref text NOT NULL,
  event_kind text NOT NULL CHECK (
    event_kind IN (
      'quote_preview',
      'checkout_quote',
      'checkout_confirm',
      'quote_failed',
      'refund_allocation',
      'jurisdiction_config_changed',
      'provider_config_changed'
    )
  ),
  provider_id text NOT NULL,
  rule_version text NOT NULL,
  country_code char(2) NOT NULL,
  region_code text,
  jurisdiction_status text NOT NULL,
  outcome text NOT NULL,
  reason_code text NOT NULL,
  currency char(3),
  taxable_base_minor bigint,
  tax_amount_minor bigint,
  rounding_policy text NOT NULL DEFAULT 'half_even',
  checkout_session_id uuid,
  order_id uuid,
  refund_id uuid,
  trace_id text NOT NULL,
  calculated_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_tax_calculation_audits_store_time
  ON tax_calculation_audits(store_id, calculated_at DESC);
CREATE INDEX IF NOT EXISTS idx_tax_calculation_audits_calc_ref
  ON tax_calculation_audits(store_id, calculation_ref);

-- 5. Additive Tax Snapshot, Presentment/Settlement & Refund Tax-Allocation Columns
ALTER TABLE checkout_sessions
  ADD COLUMN IF NOT EXISTS tax_provider_id text,
  ADD COLUMN IF NOT EXISTS tax_rule_version text,
  ADD COLUMN IF NOT EXISTS tax_calculation_ref text,
  ADD COLUMN IF NOT EXISTS tax_jurisdiction_status text,
  ADD COLUMN IF NOT EXISTS tax_snapshot_json jsonb,
  ADD COLUMN IF NOT EXISTS payment_provider_capability_version text;

ALTER TABLE orders
  ADD COLUMN IF NOT EXISTS tax_provider_id text,
  ADD COLUMN IF NOT EXISTS tax_rule_version text,
  ADD COLUMN IF NOT EXISTS tax_calculation_ref text,
  ADD COLUMN IF NOT EXISTS tax_snapshot_json jsonb,
  ADD COLUMN IF NOT EXISTS presentment_currency char(3),
  ADD COLUMN IF NOT EXISTS settlement_currency char(3),
  ADD COLUMN IF NOT EXISTS payment_provider_capability_version text;

-- Backfill presentment_currency on existing historical orders cleanly from existing `currency`
UPDATE orders SET presentment_currency = currency WHERE presentment_currency IS NULL;

ALTER TABLE payment_intents
  ADD COLUMN IF NOT EXISTS presentment_currency char(3),
  ADD COLUMN IF NOT EXISTS presentment_amount_minor bigint,
  ADD COLUMN IF NOT EXISTS settlement_currency char(3),
  ADD COLUMN IF NOT EXISTS settlement_amount_minor bigint,
  ADD COLUMN IF NOT EXISTS payment_method_type text,
  ADD COLUMN IF NOT EXISTS capture_method text,
  ADD COLUMN IF NOT EXISTS provider_capability_version text,
  ADD COLUMN IF NOT EXISTS reconciliation_notes text;

UPDATE payment_intents
   SET presentment_currency = currency,
       presentment_amount_minor = amount_minor
 WHERE presentment_currency IS NULL;

ALTER TABLE payment_refunds
  ADD COLUMN IF NOT EXISTS tax_refund_minor bigint,
  ADD COLUMN IF NOT EXISTS tax_allocation_snapshot_json jsonb,
  ADD COLUMN IF NOT EXISTS credit_note_ref text;

INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (14, '0014_phase5_global_tax_payment_architecture', '28b01c4e5456e7d4b05e2141d42ad7563c8fc640b987810b27a8d07c55b39aa4')
ON CONFLICT (version) DO NOTHING;

COMMIT;
