-- =============================================================================
-- FERQORA Schema Migration 0024: B2B Organizations, Credit Terms & Quotes (M3.1)
-- =============================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS b2b_organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    slug TEXT NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
    name TEXT NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 200),
    tax_id TEXT NULL,
    payment_terms TEXT NOT NULL DEFAULT 'net_30'
        CHECK (payment_terms IN ('net_0', 'net_15', 'net_30', 'net_60')),
    credit_limit_minor BIGINT NOT NULL DEFAULT 0 CHECK (credit_limit_minor >= 0),
    credit_used_minor BIGINT NOT NULL DEFAULT 0 CHECK (credit_used_minor >= 0 AND credit_used_minor <= credit_limit_minor),
    currency CHAR(3) NOT NULL REFERENCES currencies(code),
    price_list_id UUID NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'pending_review')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, slug),
    UNIQUE (store_id, id)
);

CREATE TABLE IF NOT EXISTS b2b_organization_members (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL,
    organization_id UUID NOT NULL,
    customer_id UUID NOT NULL,
    role TEXT NOT NULL DEFAULT 'buyer' CHECK (role IN ('buyer', 'approver', 'admin')),
    approval_limit_minor BIGINT NULL CHECK (approval_limit_minor IS NULL OR approval_limit_minor >= 0),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, organization_id, customer_id),
    FOREIGN KEY (store_id, organization_id) REFERENCES b2b_organizations(store_id, id) ON DELETE CASCADE,
    FOREIGN KEY (store_id, customer_id) REFERENCES customers(store_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS b2b_quotes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    organization_id UUID NOT NULL,
    quote_number TEXT NOT NULL CHECK (char_length(btrim(quote_number)) BETWEEN 3 AND 64),
    currency CHAR(3) NOT NULL REFERENCES currencies(code),
    subtotal_minor BIGINT NOT NULL DEFAULT 0 CHECK (subtotal_minor >= 0),
    tax_minor BIGINT NOT NULL DEFAULT 0 CHECK (tax_minor >= 0),
    total_minor BIGINT NOT NULL DEFAULT 0 CHECK (total_minor = subtotal_minor + tax_minor),
    status TEXT NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft', 'submitted', 'approved', 'converted', 'rejected', 'expired')),
    valid_until TIMESTAMPTZ NULL,
    converted_order_id UUID NULL,
    notes TEXT NULL,
    created_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    approved_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, quote_number),
    UNIQUE (store_id, id),
    FOREIGN KEY (store_id, organization_id) REFERENCES b2b_organizations(store_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (store_id, converted_order_id) REFERENCES orders(store_id, id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS b2b_quote_lines (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL,
    quote_id UUID NOT NULL,
    variant_id UUID NOT NULL,
    sku_snapshot TEXT NOT NULL,
    title_snapshot TEXT NOT NULL,
    quantity INTEGER NOT NULL CHECK (quantity > 0),
    unit_price_minor BIGINT NOT NULL CHECK (unit_price_minor >= 0),
    line_total_minor BIGINT NOT NULL CHECK (line_total_minor = quantity::bigint * unit_price_minor),
    FOREIGN KEY (store_id, quote_id) REFERENCES b2b_quotes(store_id, id) ON DELETE CASCADE,
    FOREIGN KEY (store_id, variant_id) REFERENCES product_variants(store_id, id) ON DELETE RESTRICT
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
            ON TABLE b2b_organizations, b2b_organization_members, b2b_quotes, b2b_quote_lines
            TO ferqora_runtime_role;
    END IF;
END
$$;

-- Exact SHA-256 of "0024_wave3_b2b_organizations_quotes_v1"
INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
    24,
    '0024_wave3_b2b_organizations_quotes',
    '7784899f0184a3fa03fbfdf47378f9048effaf38e84edfbc2baf1984b958368d'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
