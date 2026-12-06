-- =============================================================================
-- FERQORA Schema Migration 0022: Gift Cards, Store Credit Ledger & Bulk Jobs (M2.3)
-- =============================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS gift_cards (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    code_sha256 CHAR(64) NOT NULL CHECK (code_sha256 ~ '^[0-9a-f]{64}$'),
    last_four CHAR(4) NOT NULL CHECK (char_length(last_four) = 4),
    currency CHAR(3) NOT NULL REFERENCES currencies(code),
    initial_amount_minor BIGINT NOT NULL CHECK (initial_amount_minor > 0),
    balance_minor BIGINT NOT NULL CHECK (balance_minor >= 0 AND balance_minor <= initial_amount_minor),
    customer_id UUID NULL,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled', 'depleted', 'expired')),
    expires_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, code_sha256),
    UNIQUE (store_id, id),
    FOREIGN KEY (store_id, customer_id) REFERENCES customers(store_id, id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS gift_card_transactions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL,
    gift_card_id UUID NOT NULL,
    entry_kind TEXT NOT NULL CHECK (entry_kind IN ('issue', 'redeem', 'refund_restore', 'adjustment')),
    amount_delta_minor BIGINT NOT NULL CHECK (amount_delta_minor <> 0),
    balance_after_minor BIGINT NOT NULL CHECK (balance_after_minor >= 0),
    currency CHAR(3) NOT NULL REFERENCES currencies(code),
    idempotency_key TEXT NOT NULL CHECK (char_length(btrim(idempotency_key)) BETWEEN 1 AND 255),
    order_id UUID NULL,
    note TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, gift_card_id, idempotency_key),
    FOREIGN KEY (store_id, gift_card_id) REFERENCES gift_cards(store_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (store_id, order_id) REFERENCES orders(store_id, id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS customer_store_credit_ledgers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL,
    customer_id UUID NOT NULL,
    entry_kind TEXT NOT NULL CHECK (entry_kind IN ('grant', 'redeem', 'refund_credit', 'expire', 'adjustment')),
    currency CHAR(3) NOT NULL REFERENCES currencies(code),
    amount_delta_minor BIGINT NOT NULL CHECK (amount_delta_minor <> 0),
    balance_after_minor BIGINT NOT NULL CHECK (balance_after_minor >= 0),
    idempotency_key TEXT NOT NULL CHECK (char_length(btrim(idempotency_key)) BETWEEN 1 AND 255),
    order_id UUID NULL,
    note TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, customer_id, currency, idempotency_key),
    FOREIGN KEY (store_id, customer_id) REFERENCES customers(store_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (store_id, order_id) REFERENCES orders(store_id, id) ON DELETE SET NULL
);

CREATE OR REPLACE FUNCTION forbid_wave2_ledger_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'Append-only ledger table % forbids %', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'check_violation';
END;
$$;

CREATE TRIGGER trg_gift_card_transactions_append_only
    BEFORE UPDATE OR DELETE ON gift_card_transactions
    FOR EACH ROW EXECUTE FUNCTION forbid_wave2_ledger_mutation();

CREATE TRIGGER trg_customer_store_credit_ledgers_append_only
    BEFORE UPDATE OR DELETE ON customer_store_credit_ledgers
    FOR EACH ROW EXECUTE FUNCTION forbid_wave2_ledger_mutation();

CREATE TABLE IF NOT EXISTS bulk_import_export_jobs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    job_kind TEXT NOT NULL CHECK (job_kind IN ('catalog_import', 'inventory_import', 'customer_import', 'catalog_export')),
    format TEXT NOT NULL DEFAULT 'csv' CHECK (format IN ('csv', 'json')),
    status TEXT NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'processing', 'completed', 'completed_with_errors', 'failed')),
    input_payload TEXT NOT NULL DEFAULT '',
    output_payload TEXT NULL,
    total_rows INTEGER NOT NULL DEFAULT 0 CHECK (total_rows >= 0),
    processed_rows INTEGER NOT NULL DEFAULT 0 CHECK (processed_rows >= 0),
    succeeded_rows INTEGER NOT NULL DEFAULT 0 CHECK (succeeded_rows >= 0),
    failed_rows INTEGER NOT NULL DEFAULT 0 CHECK (failed_rows >= 0),
    error_report_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    started_at TIMESTAMPTZ NULL,
    finished_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, id)
);

CREATE INDEX IF NOT EXISTS idx_bulk_import_export_jobs_due
    ON bulk_import_export_jobs (created_at ASC)
    WHERE status = 'queued';

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
            ON TABLE gift_cards, gift_card_transactions, customer_store_credit_ledgers, bulk_import_export_jobs
            TO ferqora_runtime_role;
    END IF;
END
$$;

-- Exact SHA-256 of "0022_wave2_gift_cards_credit_bulk_jobs_v1"
INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
    22,
    '0022_wave2_gift_cards_credit_bulk_jobs',
    '21e4197eff1adc945dce95c5dbb92452cfc4677ca25fa78f2f6fe1e5858807cd'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
