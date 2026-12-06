-- =============================================================================
-- FERQORA Schema Migration 0023: Analytics Aggregates & Extended Adapters (M2.4)
-- =============================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS analytics_daily_store_metrics (
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    metric_date DATE NOT NULL,
    currency CHAR(3) NOT NULL REFERENCES currencies(code),
    orders_count INTEGER NOT NULL DEFAULT 0 CHECK (orders_count >= 0),
    gross_revenue_minor BIGINT NOT NULL DEFAULT 0 CHECK (gross_revenue_minor >= 0),
    refunds_minor BIGINT NOT NULL DEFAULT 0 CHECK (refunds_minor >= 0),
    new_customers_count INTEGER NOT NULL DEFAULT 0 CHECK (new_customers_count >= 0),
    returning_customers_count INTEGER NOT NULL DEFAULT 0 CHECK (returning_customers_count >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (store_id, metric_date, currency)
);

CREATE TABLE IF NOT EXISTS analytics_cohort_retention (
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    cohort_month CHAR(7) NOT NULL CHECK (cohort_month ~ '^\d{4}-\d{2}$'),
    period_offset INTEGER NOT NULL CHECK (period_offset >= 0),
    cohort_size INTEGER NOT NULL DEFAULT 0 CHECK (cohort_size >= 0),
    retained_customers INTEGER NOT NULL DEFAULT 0 CHECK (retained_customers >= 0),
    retention_bps INTEGER NOT NULL DEFAULT 0 CHECK (retention_bps BETWEEN 0 AND 10000),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (store_id, cohort_month, period_offset)
);

CREATE TABLE IF NOT EXISTS analytics_checkout_funnel (
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    metric_date DATE NOT NULL,
    carts_created INTEGER NOT NULL DEFAULT 0 CHECK (carts_created >= 0),
    checkouts_quoted INTEGER NOT NULL DEFAULT 0 CHECK (checkouts_quoted >= 0),
    orders_confirmed INTEGER NOT NULL DEFAULT 0 CHECK (orders_confirmed >= 0),
    orders_paid INTEGER NOT NULL DEFAULT 0 CHECK (orders_paid >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (store_id, metric_date)
);

CREATE TABLE IF NOT EXISTS store_adapter_configs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    adapter_kind TEXT NOT NULL CHECK (
        adapter_kind IN ('vnpay', 'paypal', 'stripe_tax', 'valkey', 'meilisearch', 'typesense')
    ),
    enabled BOOLEAN NOT NULL DEFAULT false,
    endpoint_url TEXT NULL,
    public_identifier TEXT NULL,
    secret_ciphertext BYTEA NULL,
    secret_hint TEXT NULL CHECK (secret_hint IS NULL OR char_length(secret_hint) <= 32),
    key_version SMALLINT NOT NULL DEFAULT 1 CHECK (key_version >= 1),
    settings_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, adapter_kind),
    UNIQUE (store_id, id)
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
            ON TABLE
                analytics_daily_store_metrics,
                analytics_cohort_retention,
                analytics_checkout_funnel,
                store_adapter_configs
            TO ferqora_runtime_role;
    END IF;
END
$$;

-- Exact SHA-256 of "0023_wave2_analytics_and_extended_adapters_v1"
INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
    23,
    '0023_wave2_analytics_and_extended_adapters',
    '81737af69dd20195ecd3c74076c7f83182ced31e0d5489e0391a1a5c497b51f3'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
