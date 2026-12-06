-- =============================================================================
-- FERQORA Migration 0011: Phase 5-05 Merchant-Direct Stripe Integration
-- =============================================================================
-- Additive, forward-only, zero-downtime migration:
--   1. `store_stripe_configs`: per-store encrypted Stripe Test/Live credentials
--      using existing `FQMF2` RFC 8439 ChaCha20-Poly1305 AEAD envelopes.
--   2. Additive Stripe reconciliation & request-ID audit columns on
--      `payment_intents` and `payment_refunds`.
-- =============================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS store_stripe_configs (
    id                                  UUID PRIMARY KEY,
    store_id                            UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    mode                                TEXT NOT NULL CHECK (mode IN ('test', 'live')),
    enabled                             BOOLEAN NOT NULL DEFAULT false,
    status                              TEXT NOT NULL CHECK (status IN (
        'not_configured',
        'test_configured',
        'test_verified',
        'live_configured',
        'live_verified'
    )),
    stripe_account_id                   TEXT NOT NULL,
    publishable_key                     TEXT NOT NULL,
    secret_key_ciphertext               BYTEA NOT NULL,
    secret_key_hint                     TEXT NOT NULL,
    webhook_secret_ciphertext           BYTEA NOT NULL,
    previous_webhook_secret_ciphertext  BYTEA,
    previous_webhook_secret_expires_at  TIMESTAMPTZ,
    secret_key_version                  SMALLINT NOT NULL DEFAULT 1,
    encryption_format                   TEXT NOT NULL DEFAULT 'FQMF2' CHECK (encryption_format = 'FQMF2'),
    stripe_api_version                  TEXT NOT NULL DEFAULT '2025-02-24.acacia',
    capture_method                      TEXT NOT NULL DEFAULT 'automatic' CHECK (capture_method IN ('automatic', 'manual')),
    verified_at                         TIMESTAMPTZ,
    verification_evidence_ref           TEXT,
    rotated_at                          TIMESTAMPTZ,
    created_at                          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, mode),
    UNIQUE (store_id, id)
);

CREATE INDEX IF NOT EXISTS idx_store_stripe_configs_store_enabled
    ON store_stripe_configs (store_id, enabled, mode);

ALTER TABLE payment_intents
    ADD COLUMN IF NOT EXISTS provider_mode TEXT NOT NULL DEFAULT 'test'
        CHECK (provider_mode IN ('test', 'live', 'offline')),
    ADD COLUMN IF NOT EXISTS stripe_request_id TEXT,
    ADD COLUMN IF NOT EXISTS stripe_charge_id TEXT,
    ADD COLUMN IF NOT EXISTS last_reconciled_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_payment_intents_provider_ref
    ON payment_intents (store_id, provider, provider_intent_ref)
    WHERE provider_intent_ref IS NOT NULL;

ALTER TABLE payment_refunds
    ADD COLUMN IF NOT EXISTS stripe_request_id TEXT,
    ADD COLUMN IF NOT EXISTS reconciliation_status TEXT NOT NULL DEFAULT 'reconciled'
        CHECK (reconciliation_status IN ('pending_provider', 'reconciled', 'needs_reconciliation', 'failed')),
    ADD COLUMN IF NOT EXISTS provider_error_code TEXT;

CREATE INDEX IF NOT EXISTS idx_payment_refunds_reconciliation
    ON payment_refunds (store_id, reconciliation_status)
    WHERE reconciliation_status IN ('pending_provider', 'needs_reconciliation');

INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
    11,
    '0011_phase5_stripe_merchant_integration',
    encode(digest('0011_phase5_stripe_merchant_integration_v1', 'sha256'), 'hex')
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
