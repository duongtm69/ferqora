-- =============================================================================
-- FERQORA Schema Migration 0020: Visual Drag-and-Drop Theme Section Editor (M2.1)
-- =============================================================================

BEGIN;

CREATE TABLE IF NOT EXISTS theme_page_layouts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
    page_key TEXT NOT NULL CHECK (page_key ~ '^[a-z0-9_-]{2,64}$'),
    draft_sections_json JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(draft_sections_json) = 'array'),
    published_sections_json JSONB NULL
        CHECK (published_sections_json IS NULL OR jsonb_typeof(published_sections_json) = 'array'),
    published_version INTEGER NOT NULL DEFAULT 0 CHECK (published_version >= 0),
    published_etag TEXT NULL,
    draft_updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    published_at TIMESTAMPTZ NULL,
    updated_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    UNIQUE (store_id, page_key),
    UNIQUE (store_id, id)
);

CREATE TABLE IF NOT EXISTS theme_layout_revisions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    store_id UUID NOT NULL,
    layout_id UUID NOT NULL,
    page_key TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version >= 1),
    sections_json JSONB NOT NULL CHECK (jsonb_typeof(sections_json) = 'array'),
    etag TEXT NOT NULL CHECK (char_length(etag) >= 16),
    published_by UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, layout_id, version),
    FOREIGN KEY (store_id, layout_id) REFERENCES theme_page_layouts(store_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_theme_layout_revisions_lookup
    ON theme_layout_revisions (store_id, page_key, version DESC);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
            ON TABLE theme_page_layouts, theme_layout_revisions
            TO ferqora_runtime_role;
    END IF;
END
$$;

-- Exact SHA-256 of "0020_wave2_visual_theme_editor_v1"
INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
    20,
    '0020_wave2_visual_theme_editor',
    'b02096d17a9bf45206e72139a3fdeac0c7297a7412b0407b36c525771f8ffa62'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
