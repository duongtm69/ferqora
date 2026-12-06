-- =============================================================================
-- FERQORA Schema Migration 0017: Global FX & Currency Conversion Engine (P5-12F)
-- =============================================================================
-- Governance & Financial Integrity Invariants:
-- 1. Zero production FX rates are seeded (0 rows in fx_rate_observations).
-- 2. Zero production FX providers are active (PRODUCTION_FX_PROVIDERS_ACTIVE = 0);
--    promoting any FX provider to 'active' requires explicit owner_authorization_ref,
--    external_verification_ref, test_evidence_ref, and is_synthetic_test_only = FALSE.
-- 3. Synthetic test rates must carry is_synthetic_test_only = TRUE and provenance_tag = 'TEST_ONLY'.
-- 4. Reference or indicative rates can NEVER be accepted or consumed as executable transaction quotes.
-- 5. Settlement amounts can NEVER be fabricated from reference rates.
-- 6. Zero default FX spread or fee is activated (spread_bps = 0, fixed_fee_minor = 0, proportional_fee_bps = 0).

-- 1. FX Provider / Rate-Source Governance Configuration
BEGIN;

CREATE TABLE IF NOT EXISTS fx_provider_configs (
    id UUID PRIMARY KEY,
    store_id UUID NULL REFERENCES stores(id) ON DELETE CASCADE,
    provider_code TEXT NOT NULL,
    display_name TEXT NOT NULL,
    rate_type TEXT NOT NULL CHECK (rate_type IN ('reference_rate', 'indicative_rate', 'executable_rate')),
    lifecycle_state TEXT NOT NULL DEFAULT 'unconfigured' CHECK (
        lifecycle_state IN ('unconfigured', 'test_only', 'pending_review', 'approved', 'active', 'suspended')
    ),
    health_status TEXT NOT NULL DEFAULT 'unknown' CHECK (
        health_status IN ('healthy', 'degraded', 'unavailable', 'unknown')
    ),
    supported_pairs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    reference_freshness_ttl_seconds INTEGER NOT NULL DEFAULT 3600 CHECK (
        reference_freshness_ttl_seconds BETWEEN 1 AND 604800
    ),
    executable_quote_ttl_seconds INTEGER NOT NULL DEFAULT 300 CHECK (
        executable_quote_ttl_seconds BETWEEN 1 AND 86400
    ),
    is_synthetic_test_only BOOLEAN NOT NULL DEFAULT TRUE,
    owner_authorization_ref TEXT NULL,
    external_verification_ref TEXT NULL,
    test_evidence_ref TEXT NULL,
    credentials_encrypted BYTEA NULL,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fx_provider_active_requires_authorization CHECK (
        lifecycle_state <> 'active' OR (
            is_synthetic_test_only = FALSE
            AND owner_authorization_ref IS NOT NULL AND BTRIM(owner_authorization_ref) <> ''
            AND external_verification_ref IS NOT NULL AND BTRIM(external_verification_ref) <> ''
            AND test_evidence_ref IS NOT NULL AND BTRIM(test_evidence_ref) <> ''
        )
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_fx_provider_configs_platform_code
    ON fx_provider_configs (provider_code)
    WHERE store_id IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_fx_provider_configs_store_code
    ON fx_provider_configs (store_id, provider_code)
    WHERE store_id IS NOT NULL;

-- 2. Per-Store FX Conversion, Display, Spread & Fee Policy
CREATE TABLE IF NOT EXISTS store_fx_policies (
    store_id UUID PRIMARY KEY REFERENCES stores(id) ON DELETE CASCADE,
    base_currency TEXT NOT NULL REFERENCES currencies(code),
    allowed_display_currencies TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    allowed_transaction_currencies TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    display_conversion_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    transaction_conversion_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    triangulation_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    triangulation_pivot_currency TEXT NULL REFERENCES currencies(code),
    rounding_mode TEXT NOT NULL DEFAULT 'half_even' CHECK (
        rounding_mode IN ('half_even', 'half_up', 'down', 'up')
    ),
    spread_bps INTEGER NOT NULL DEFAULT 0 CHECK (spread_bps BETWEEN 0 AND 2500),
    fixed_fee_minor BIGINT NOT NULL DEFAULT 0 CHECK (fixed_fee_minor >= 0),
    fixed_fee_currency TEXT NULL REFERENCES currencies(code),
    proportional_fee_bps INTEGER NOT NULL DEFAULT 0 CHECK (proportional_fee_bps BETWEEN 0 AND 2500),
    fee_recipient TEXT NOT NULL DEFAULT 'none' CHECK (
        fee_recipient IN ('none', 'merchant', 'platform', 'provider')
    ),
    policy_version INTEGER NOT NULL DEFAULT 1 CHECK (policy_version >= 1),
    updated_by UUID NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT store_fx_policies_fixed_fee_currency_pair CHECK (
        (fixed_fee_minor = 0) OR (fixed_fee_currency IS NOT NULL)
    ),
    CONSTRAINT store_fx_policies_triangulation_pivot_check CHECK (
        (triangulation_enabled = FALSE) OR (triangulation_pivot_currency IS NOT NULL)
    )
);

-- 3. Directional FX Rate Observations (Zero Production Seed Rows)
CREATE TABLE IF NOT EXISTS fx_rate_observations (
    id UUID PRIMARY KEY,
    store_id UUID NULL REFERENCES stores(id) ON DELETE CASCADE,
    provider_code TEXT NOT NULL,
    base_currency TEXT NOT NULL REFERENCES currencies(code),
    quote_currency TEXT NOT NULL REFERENCES currencies(code),
    scaled_rate NUMERIC(38, 0) NOT NULL CHECK (scaled_rate > 0),
    rate_scale SMALLINT NOT NULL CHECK (rate_scale BETWEEN 0 AND 18),
    rate_decimal_str TEXT NOT NULL,
    rate_type TEXT NOT NULL CHECK (rate_type IN ('reference_rate', 'indicative_rate', 'executable_rate')),
    source_version TEXT NOT NULL,
    provenance_tag TEXT NOT NULL,
    is_synthetic_test_only BOOLEAN NOT NULL DEFAULT TRUE,
    quoted_at TIMESTAMPTZ NOT NULL,
    effective_from TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fx_rate_observations_distinct_pair CHECK (base_currency <> quote_currency),
    CONSTRAINT fx_rate_observations_synthetic_requires_test_only_tag CHECK (
        NOT is_synthetic_test_only OR provenance_tag = 'TEST_ONLY'
    ),
    CONSTRAINT fx_rate_observations_expiry_order CHECK (expires_at >= effective_from)
);

CREATE INDEX IF NOT EXISTS idx_fx_rate_observations_lookup
    ON fx_rate_observations (store_id, base_currency, quote_currency, rate_type, quoted_at DESC);

-- 4. Immutable-on-Acceptance FX Quotes
CREATE TABLE IF NOT EXISTS fx_quotes (
    id UUID PRIMARY KEY,
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    base_currency TEXT NOT NULL REFERENCES currencies(code),
    quote_currency TEXT NOT NULL REFERENCES currencies(code),
    source_amount_minor BIGINT NOT NULL CHECK (source_amount_minor >= 0),
    converted_amount_minor BIGINT NOT NULL CHECK (converted_amount_minor >= 0),
    base_scaled_rate NUMERIC(38, 0) NOT NULL CHECK (base_scaled_rate > 0),
    effective_scaled_rate NUMERIC(38, 0) NOT NULL CHECK (effective_scaled_rate > 0),
    rate_scale SMALLINT NOT NULL CHECK (rate_scale BETWEEN 0 AND 18),
    rate_decimal_str TEXT NOT NULL,
    effective_rate_decimal_str TEXT NOT NULL,
    provider_code TEXT NOT NULL,
    rate_type TEXT NOT NULL CHECK (rate_type IN ('reference_rate', 'indicative_rate', 'executable_rate')),
    status TEXT NOT NULL CHECK (
        status IN ('created', 'validated', 'accepted', 'expired', 'rejected', 'consumed', 'cancelled', 'superseded')
    ),
    rounding_mode TEXT NOT NULL CHECK (rounding_mode IN ('half_even', 'half_up', 'down', 'up')),
    spread_bps INTEGER NOT NULL DEFAULT 0 CHECK (spread_bps BETWEEN 0 AND 2500),
    spread_amount_minor BIGINT NOT NULL DEFAULT 0 CHECK (spread_amount_minor >= 0),
    fee_fixed_minor BIGINT NOT NULL DEFAULT 0 CHECK (fee_fixed_minor >= 0),
    fee_proportional_bps INTEGER NOT NULL DEFAULT 0 CHECK (fee_proportional_bps BETWEEN 0 AND 2500),
    fee_total_minor BIGINT NOT NULL DEFAULT 0 CHECK (fee_total_minor >= 0),
    fee_currency TEXT NOT NULL REFERENCES currencies(code),
    fee_recipient TEXT NOT NULL DEFAULT 'none' CHECK (
        fee_recipient IN ('none', 'merchant', 'platform', 'provider')
    ),
    legs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    policy_version INTEGER NOT NULL DEFAULT 1 CHECK (policy_version >= 1),
    source_version TEXT NOT NULL,
    provenance_tag TEXT NOT NULL,
    is_synthetic_test_only BOOLEAN NOT NULL DEFAULT TRUE,
    rate_timestamp TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ NULL,
    consumed_at TIMESTAMPTZ NULL,
    superseded_by_quote_id UUID NULL REFERENCES fx_quotes(id) ON DELETE SET NULL,
    quote_hash TEXT NOT NULL,
    CONSTRAINT fx_quotes_distinct_pair CHECK (base_currency <> quote_currency),
    CONSTRAINT fx_quotes_executable_required_for_acceptance CHECK (
        status NOT IN ('accepted', 'consumed') OR rate_type = 'executable_rate'
    ),
    CONSTRAINT fx_quotes_accepted_timestamp_required CHECK (
        status NOT IN ('accepted', 'consumed') OR accepted_at IS NOT NULL
    )
);

CREATE INDEX IF NOT EXISTS idx_fx_quotes_store_status
    ON fx_quotes (store_id, status, expires_at DESC);

-- 5. Settlement Conversion Evidence Records (Strictly Separated from Presentment)
CREATE TABLE IF NOT EXISTS fx_settlement_records (
    id UUID PRIMARY KEY,
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    order_id UUID NOT NULL REFERENCES orders(id) ON DELETE RESTRICT,
    payment_intent_id UUID NULL REFERENCES payment_intents(id) ON DELETE RESTRICT,
    refund_id UUID NULL REFERENCES payment_refunds(id) ON DELETE RESTRICT,
    record_kind TEXT NOT NULL CHECK (record_kind IN ('payment_settlement', 'refund_settlement')),
    presentment_currency TEXT NOT NULL REFERENCES currencies(code),
    presentment_amount_minor BIGINT NOT NULL CHECK (presentment_amount_minor >= 0),
    settlement_currency TEXT NOT NULL REFERENCES currencies(code),
    settlement_amount_minor BIGINT NULL CHECK (settlement_amount_minor IS NULL OR settlement_amount_minor >= 0),
    provider_reported_rate_str TEXT NULL,
    provider_fee_minor BIGINT NULL CHECK (provider_fee_minor IS NULL OR provider_fee_minor >= 0),
    provider_fee_currency TEXT NULL REFERENCES currencies(code),
    provider_code TEXT NOT NULL,
    provider_settlement_ref TEXT NULL,
    evidence_source TEXT NOT NULL CHECK (
        evidence_source IN ('pending_provider_report', 'authorized_provider_webhook', 'synthetic_test_fixture')
    ),
    settled_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT fx_settlement_amount_requires_provider_evidence CHECK (
        settlement_amount_minor IS NULL
        OR presentment_currency = settlement_currency
        OR (
            evidence_source IN ('authorized_provider_webhook', 'synthetic_test_fixture')
            AND provider_reported_rate_str IS NOT NULL
            AND provider_settlement_ref IS NOT NULL
        )
    )
);

CREATE INDEX IF NOT EXISTS idx_fx_settlement_records_order
    ON fx_settlement_records (store_id, order_id, created_at DESC);

-- 6. Zero-PII FX Governance & Conversion Audit Trail
CREATE TABLE IF NOT EXISTS fx_audit_events (
    id UUID PRIMARY KEY,
    store_id UUID NULL REFERENCES stores(id) ON DELETE CASCADE,
    quote_id UUID NULL REFERENCES fx_quotes(id) ON DELETE SET NULL,
    order_id UUID NULL REFERENCES orders(id) ON DELETE SET NULL,
    event_kind TEXT NOT NULL,
    actor_type TEXT NOT NULL,
    actor_id UUID NULL,
    outcome TEXT NOT NULL,
    reason_code TEXT NULL,
    base_currency TEXT NULL,
    quote_currency TEXT NULL,
    policy_version INTEGER NULL,
    correlation_id TEXT NOT NULL,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_fx_audit_events_store_time
    ON fx_audit_events (store_id, occurred_at DESC);

-- 7. Additive FX Snapshot Columns on checkout_sessions, orders, and refunds
ALTER TABLE checkout_sessions
    ADD COLUMN IF NOT EXISTS base_currency TEXT NULL REFERENCES currencies(code),
    ADD COLUMN IF NOT EXISTS fx_quote_id UUID NULL REFERENCES fx_quotes(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS fx_snapshot_json JSONB NULL;

ALTER TABLE orders
    ADD COLUMN IF NOT EXISTS base_currency TEXT NULL REFERENCES currencies(code),
    ADD COLUMN IF NOT EXISTS fx_quote_id UUID NULL REFERENCES fx_quotes(id) ON DELETE RESTRICT,
    ADD COLUMN IF NOT EXISTS fx_snapshot_json JSONB NULL;

ALTER TABLE payment_refunds
    ADD COLUMN IF NOT EXISTS fx_quote_id UUID NULL REFERENCES fx_quotes(id) ON DELETE RESTRICT,
    ADD COLUMN IF NOT EXISTS provider_refund_amount_minor BIGINT NULL CHECK (
        provider_refund_amount_minor IS NULL OR provider_refund_amount_minor >= 0
    ),
    ADD COLUMN IF NOT EXISTS provider_refund_currency TEXT NULL REFERENCES currencies(code),
    ADD COLUMN IF NOT EXISTS provider_refund_fx_rate_str TEXT NULL,
    ADD COLUMN IF NOT EXISTS fx_refund_snapshot_json JSONB NULL;

-- Register schema version 17 (exact SHA-256 of "0017_phase5_global_fx_currency_conversion_v1")
INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
  17,
  '0017_phase5_global_fx_currency_conversion',
  'dac7e3ee4465c03388d8d851ae6adfc8133b12ff897a9ee446037dde5aadeb39'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
