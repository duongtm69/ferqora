-- =============================================================================
-- FERQORA Schema Migration 0025: Composite Products, Bundles & Kits (M3.2)
-- =============================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS product_bundles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    parent_product_id UUID NOT NULL,
    parent_variant_id UUID NOT NULL,
    bundle_kind TEXT NOT NULL DEFAULT 'fixed_bundle'
        CHECK (bundle_kind IN ('fixed_bundle', 'grouped_kit')),
    pricing_mode TEXT NOT NULL DEFAULT 'fixed_bundle_price'
        CHECK (pricing_mode IN ('fixed_bundle_price', 'sum_of_components')),
    active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, parent_variant_id),
    UNIQUE (store_id, id),
    FOREIGN KEY (store_id, parent_product_id) REFERENCES products(store_id, id) ON DELETE CASCADE,
    FOREIGN KEY (store_id, parent_variant_id) REFERENCES product_variants(store_id, id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS product_bundle_components (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL,
    bundle_id UUID NOT NULL,
    component_variant_id UUID NOT NULL,
    quantity_per_unit INTEGER NOT NULL CHECK (quantity_per_unit > 0),
    position INTEGER NOT NULL DEFAULT 0,
    UNIQUE (store_id, bundle_id, component_variant_id),
    FOREIGN KEY (store_id, bundle_id) REFERENCES product_bundles(store_id, id) ON DELETE CASCADE,
    FOREIGN KEY (store_id, component_variant_id) REFERENCES product_variants(store_id, id) ON DELETE RESTRICT
);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
            ON TABLE product_bundles, product_bundle_components
            TO ferqora_runtime_role;
    END IF;
END
$$;

-- Exact SHA-256 of "0025_wave3_composite_products_bundles_v1"
INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
    25,
    '0025_wave3_composite_products_bundles',
    '52d4482d2d936726642b222a829082017ce3490a50f616ff57561608ed2f22c9'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
