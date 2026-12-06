-- =============================================================================
-- FERQORA Schema Migration 0028: Enterprise SSO, SCIM 2.0, E-Invoicing & SIEM (M3.6)
-- =============================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS enterprise_sso_providers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    provider_kind TEXT NOT NULL CHECK (provider_kind IN ('oidc', 'saml')),
    slug TEXT NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
    issuer_url TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_secret_ciphertext BYTEA NULL,
    secret_hint TEXT NULL CHECK (secret_hint IS NULL OR char_length(secret_hint) <= 32),
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled BOOLEAN NOT NULL DEFAULT false,
    updated_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, slug),
    UNIQUE (store_id, id)
);

CREATE TABLE IF NOT EXISTS scim_directory_users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    external_id TEXT NOT NULL CHECK (char_length(btrim(external_id)) BETWEEN 1 AND 128),
    email TEXT NOT NULL,
    full_name TEXT NOT NULL,
    role_slug TEXT NOT NULL CHECK (role_slug IN ('owner', 'store_admin', 'catalog_manager', 'orders_agent', 'finance_auditor', 'support_agent')),
    active BOOLEAN NOT NULL DEFAULT true,
    linked_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, external_id),
    UNIQUE (store_id, email)
);

CREATE TABLE IF NOT EXISTS einvoice_submissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    order_id UUID NOT NULL,
    standard TEXT NOT NULL CHECK (standard IN ('vn_decree_70', 'eu_peppol_ubl_2_1')),
    invoice_number TEXT NOT NULL CHECK (char_length(btrim(invoice_number)) BETWEEN 3 AND 64),
    currency CHAR(3) NOT NULL REFERENCES currencies(code),
    total_minor BIGINT NOT NULL CHECK (total_minor >= 0),
    tax_minor BIGINT NOT NULL CHECK (tax_minor >= 0),
    payload_xml TEXT NOT NULL,
    payload_sha256 CHAR(64) NOT NULL CHECK (payload_sha256 ~ '^[0-9a-f]{64}$'),
    status TEXT NOT NULL DEFAULT 'validated' CHECK (status IN ('validated', 'queued', 'accepted', 'rejected')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, invoice_number),
    FOREIGN KEY (store_id, order_id) REFERENCES orders(store_id, id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS siem_sink_configs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    sink_kind TEXT NOT NULL CHECK (sink_kind IN ('webhook_ndjson', 'syslog_tls', 's3_audit')),
    endpoint_url TEXT NOT NULL,
    auth_token_ciphertext BYTEA NULL,
    token_hint TEXT NULL CHECK (token_hint IS NULL OR char_length(token_hint) <= 32),
    enabled BOOLEAN NOT NULL DEFAULT false,
    updated_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, sink_kind)
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
            ON TABLE enterprise_sso_providers, scim_directory_users, einvoice_submissions, siem_sink_configs
            TO ferqora_runtime_role;
    END IF;
END
$$;

-- Exact SHA-256 of "0028_wave3_enterprise_sso_scim_einvoicing_siem_v1"
INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
    28,
    '0028_wave3_enterprise_sso_scim_einvoicing_siem',
    '1b238292c4975205a2b236bd07fd12d4567aa978d8b58f9f36c1a76ac1546a98'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
