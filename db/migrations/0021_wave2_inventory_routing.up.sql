-- =============================================================================
-- FERQORA Schema Migration 0021: Multi-Location Inventory Routing & Split Shipments (M2.2)
-- =============================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS inventory_routing_policies (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    strategy TEXT NOT NULL DEFAULT 'fewest_splits'
        CHECK (strategy IN ('fewest_splits', 'nearest_region', 'priority_order')),
    allow_split_shipments BOOLEAN NOT NULL DEFAULT true,
    max_splits_per_order INTEGER NOT NULL DEFAULT 5 CHECK (max_splits_per_order BETWEEN 1 AND 20),
    prefer_single_location_when_possible BOOLEAN NOT NULL DEFAULT true,
    updated_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id),
    UNIQUE (store_id, id)
);

CREATE TABLE IF NOT EXISTS order_fulfillment_splits (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL,
    order_id UUID NULL,
    reference_key TEXT NOT NULL CHECK (char_length(btrim(reference_key)) BETWEEN 1 AND 128),
    location_id UUID NOT NULL,
    variant_id UUID NOT NULL,
    quantity INTEGER NOT NULL CHECK (quantity > 0),
    allocated_shipping_minor BIGINT NOT NULL DEFAULT 0 CHECK (allocated_shipping_minor >= 0),
    allocated_tax_minor BIGINT NOT NULL DEFAULT 0 CHECK (allocated_tax_minor >= 0),
    strategy_used TEXT NOT NULL CHECK (strategy_used IN ('fewest_splits', 'nearest_region', 'priority_order')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, id),
    FOREIGN KEY (store_id, location_id) REFERENCES inventory_locations(store_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (store_id, variant_id) REFERENCES product_variants(store_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (store_id, order_id) REFERENCES orders(store_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_order_fulfillment_splits_ref
    ON order_fulfillment_splits (store_id, reference_key, created_at DESC);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
            ON TABLE inventory_routing_policies, order_fulfillment_splits
            TO ferqora_runtime_role;
    END IF;
END
$$;

-- Exact SHA-256 of "0021_wave2_inventory_routing_v1"
INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
    21,
    '0021_wave2_inventory_routing',
    '299b390e5dc170da5600326dbad8ca7e9b599f936a199947df7283c3393259d5'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
