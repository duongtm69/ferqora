-- =============================================================================
-- FERQORA Schema Migration 0019: Transactional Email Engine & Store Onboarding
-- =============================================================================
-- Adds:
--   1. `store_email_configs` (AEAD encrypted SMTP/Resend credentials per store)
--   2. `email_deliveries` (durable SKIP LOCKED queue with AEAD encrypted recipient
--      addresses wiped upon terminal send/DLQ/tombstone suppression)
--   3. `store_onboarding_states` (6-step guided onboarding progress tracking)
--   4. Grants least-privilege permissions to `ferqora_runtime_role` if present
--   5. Registers schema_version = 19
-- =============================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS store_email_configs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    provider_kind TEXT NOT NULL DEFAULT 'disabled'
        CHECK (provider_kind IN ('disabled', 'console_sink', 'smtp', 'resend_https')),
    enabled BOOLEAN NOT NULL DEFAULT false,
    from_name TEXT NOT NULL CHECK (char_length(btrim(from_name)) BETWEEN 1 AND 120),
    from_email TEXT NOT NULL CHECK (position('@' IN from_email) > 1 AND char_length(from_email) <= 254),
    reply_to_email TEXT NULL CHECK (
        reply_to_email IS NULL OR (position('@' IN reply_to_email) > 1 AND char_length(reply_to_email) <= 254)
    ),
    smtp_host TEXT NULL,
    smtp_port INTEGER NULL CHECK (smtp_port IS NULL OR (smtp_port BETWEEN 1 AND 65535)),
    smtp_tls_mode TEXT NOT NULL DEFAULT 'starttls'
        CHECK (smtp_tls_mode IN ('starttls', 'implicit_tls', 'none_local_test')),
    smtp_username TEXT NULL,
    credential_ciphertext BYTEA NULL,
    credential_hint TEXT NULL CHECK (credential_hint IS NULL OR char_length(credential_hint) <= 32),
    key_version SMALLINT NOT NULL DEFAULT 1 CHECK (key_version >= 1),
    api_endpoint_url TEXT NULL,
    notify_order_confirmed BOOLEAN NOT NULL DEFAULT true,
    notify_fulfillment_shipped BOOLEAN NOT NULL DEFAULT true,
    notify_refund_succeeded BOOLEAN NOT NULL DEFAULT true,
    last_tested_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id),
    UNIQUE (store_id, id),
    CONSTRAINT store_email_configs_active_provider_check CHECK (
        NOT enabled OR (
            provider_kind <> 'disabled'
            AND (provider_kind NOT IN ('smtp', 'resend_https') OR credential_ciphertext IS NOT NULL)
            AND (provider_kind <> 'smtp' OR (smtp_host IS NOT NULL AND smtp_port IS NOT NULL))
        )
    )
);

CREATE TABLE IF NOT EXISTS email_deliveries (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    outbox_event_id UUID NULL,
    template_key TEXT NOT NULL CHECK (
        template_key IN (
            'order_confirmed',
            'fulfillment_shipped',
            'refund_succeeded',
            'staff_invite',
            'password_reset',
            'admin_test'
        )
    ),
    locale TEXT NOT NULL DEFAULT 'en-US' CHECK (char_length(locale) BETWEEN 2 AND 35),
    recipient_email_sha256 CHAR(64) NOT NULL CHECK (recipient_email_sha256 ~ '^[0-9a-f]{64}$'),
    recipient_email_ciphertext BYTEA NOT NULL,
    subject TEXT NOT NULL CHECK (char_length(btrim(subject)) BETWEEN 1 AND 255),
    template_vars_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    status TEXT NOT NULL DEFAULT 'queued' CHECK (
        status IN ('queued', 'retry_scheduled', 'sent', 'dead_lettered', 'suppressed_tombstone')
    ),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts INTEGER NOT NULL DEFAULT 6 CHECK (max_attempts BETWEEN 1 AND 20),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    provider_message_id TEXT NULL,
    last_error_sanitized TEXT NULL,
    sent_at TIMESTAMPTZ NULL,
    dead_lettered_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_email_deliveries_outbox_template
    ON email_deliveries (store_id, outbox_event_id, template_key)
    WHERE outbox_event_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_email_deliveries_due
    ON email_deliveries (next_attempt_at ASC)
    WHERE status IN ('queued', 'retry_scheduled');

CREATE INDEX IF NOT EXISTS idx_email_deliveries_store_created
    ON email_deliveries (store_id, created_at DESC);

CREATE TABLE IF NOT EXISTS store_onboarding_states (
    store_id UUID PRIMARY KEY REFERENCES stores(id) ON DELETE CASCADE,
    acknowledged_steps_json JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(acknowledged_steps_json) = 'array'),
    dismissed_at TIMESTAMPTZ NULL,
    completed_at TIMESTAMPTZ NULL,
    updated_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
            ON TABLE store_email_configs, email_deliveries, store_onboarding_states
            TO ferqora_runtime_role;
    END IF;
END
$$;

-- Exact SHA-256 of "0019_phase5_transactional_email_and_onboarding_v1"
INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
    19,
    '0019_phase5_transactional_email_and_onboarding',
    '6015af5da9b3f2fd9d38ee407e5d3abd98805b3f326a3481b84727710b8b08dd'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
