-- =============================================================================
-- FERQORA Schema Migration 0026: Sandboxed WASM Extension Policy Hooks (M3.3)
-- =============================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS wasm_policy_hooks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    hook_point TEXT NOT NULL
        CHECK (hook_point IN ('checkout_discount_cap', 'tax_override_guard', 'shipping_filter', 'b2b_credit_guard')),
    name TEXT NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
    wasm_sha256 CHAR(64) NOT NULL CHECK (wasm_sha256 ~ '^[0-9a-f]{64}$'),
    wasm_bytecode BYTEA NOT NULL CHECK (octet_length(wasm_bytecode) BETWEEN 8 AND 1048576),
    fuel_budget BIGINT NOT NULL DEFAULT 50000 CHECK (fuel_budget BETWEEN 1000 AND 1000000),
    max_memory_pages INTEGER NOT NULL DEFAULT 16 CHECK (max_memory_pages BETWEEN 1 AND 256),
    enabled BOOLEAN NOT NULL DEFAULT true,
    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
    created_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, hook_point, name),
    UNIQUE (store_id, id)
);

CREATE TABLE IF NOT EXISTS wasm_policy_executions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL,
    hook_id UUID NOT NULL,
    hook_point TEXT NOT NULL,
    fuel_consumed BIGINT NOT NULL CHECK (fuel_consumed >= 0),
    duration_micros INTEGER NOT NULL CHECK (duration_micros >= 0),
    outcome TEXT NOT NULL CHECK (outcome IN ('allow', 'deny', 'error', 'fuel_exhausted')),
    decision_code TEXT NOT NULL,
    executed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (store_id, hook_id) REFERENCES wasm_policy_hooks(store_id, id) ON DELETE CASCADE
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
            ON TABLE wasm_policy_hooks, wasm_policy_executions
            TO ferqora_runtime_role;
    END IF;
END
$$;

-- Exact SHA-256 of "0026_wave3_wasm_policy_hooks_v1"
INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
    26,
    '0026_wave3_wasm_policy_hooks',
    'e2aff4202a3d6c37e1ff2d41613c3b03f4198a8f29c1e4e6a750c0d4903f146f'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
