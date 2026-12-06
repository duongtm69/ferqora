-- =============================================================================
-- FERQORA Schema Migration 0027: POS Channel, Shifts & Offline Sync (M3.4)
-- =============================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS pos_registers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    location_id UUID NOT NULL,
    code TEXT NOT NULL CHECK (code ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
    name TEXT NOT NULL CHECK (char_length(btrim(name)) BETWEEN 1 AND 128),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'inactive')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, code),
    UNIQUE (store_id, id),
    FOREIGN KEY (store_id, location_id) REFERENCES inventory_locations(store_id, id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS pos_shifts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    register_id UUID NOT NULL,
    staff_user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    currency CHAR(3) NOT NULL REFERENCES currencies(code),
    opening_float_minor BIGINT NOT NULL CHECK (opening_float_minor >= 0),
    expected_cash_minor BIGINT NOT NULL DEFAULT 0 CHECK (expected_cash_minor >= 0),
    counted_cash_minor BIGINT NULL CHECK (counted_cash_minor IS NULL OR counted_cash_minor >= 0),
    variance_minor BIGINT NULL,
    status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed')),
    opened_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at TIMESTAMPTZ NULL,
    UNIQUE (store_id, id),
    FOREIGN KEY (store_id, register_id) REFERENCES pos_registers(store_id, id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS pos_offline_transactions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL,
    shift_id UUID NOT NULL,
    register_id UUID NOT NULL,
    client_idempotency_key TEXT NOT NULL CHECK (char_length(btrim(client_idempotency_key)) BETWEEN 4 AND 255),
    order_id UUID NULL,
    payment_method TEXT NOT NULL CHECK (payment_method IN ('cash', 'card_present')),
    currency CHAR(3) NOT NULL REFERENCES currencies(code),
    total_minor BIGINT NOT NULL CHECK (total_minor >= 0),
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    synced_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, register_id, client_idempotency_key),
    FOREIGN KEY (store_id, shift_id) REFERENCES pos_shifts(store_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (store_id, register_id) REFERENCES pos_registers(store_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (store_id, order_id) REFERENCES orders(store_id, id) ON DELETE SET NULL
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
            ON TABLE pos_registers, pos_shifts, pos_offline_transactions
            TO ferqora_runtime_role;
    END IF;
END
$$;

-- Exact SHA-256 of "0027_wave3_pos_channel_v1"
INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
    27,
    '0027_wave3_pos_channel',
    '65656de99346ed6791c46666962ae136b0229564912ee0fdd38330c32df835d1'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
