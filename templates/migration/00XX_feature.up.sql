-- Forward-only schema migration template (register in crates/ferqora-foundation/src/lib.rs).
-- Always enforce tenant isolation via composite (store_id, id) UNIQUE constraints and FKs.
CREATE TABLE IF NOT EXISTS example_records (
    id          UUID PRIMARY KEY,
    store_id    UUID NOT NULL REFERENCES stores(id) ON DELETE RESTRICT,
    code        TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (store_id, id),
    UNIQUE (store_id, code)
);
