-- =============================================================================
-- Migration 0010: Phase 4-02 Storefront Theme Engine, Extension Apps & Outbound Webhooks
-- Additive-only schema upgrades for:
-- 1. FQMF2 AEAD format tracking on `mfa_factors`.
-- 2. Versioned theme manifests, ETag digests, layout/navigation/component/asset/responsive
--    configurations, private admin draft metadata, and single-live-theme-per-channel index
--    on `theme_instances` and `theme_settings`.
-- 3. Extension app manifest metadata, API key binding, FQMF2 AEAD webhook secret rotation
--    columns on `installed_apps` and `api_keys`.
-- 4. Webhook subscription secret rotation, endpoint verification, failure counters,
--    durable `webhook_deliveries` queue, and idempotent `webhook_delivery_attempts`.
-- =============================================================================

BEGIN;

-- 1. Track FQMF1 vs FQMF2 AEAD format on mfa_factors
ALTER TABLE mfa_factors
  ADD COLUMN IF NOT EXISTS secret_encryption_format text NOT NULL DEFAULT 'FQMF2'
    CHECK (secret_encryption_format IN ('FQMF1', 'FQMF2'));

-- 2. Extend theme_instances and theme_settings for P4-02-01 / P4-02-02
ALTER TABLE theme_instances
  ADD COLUMN IF NOT EXISTS name text NOT NULL DEFAULT 'FERQORA Editorial Default',
  ADD COLUMN IF NOT EXISTS compatibility_version text NOT NULL DEFAULT '^1.0.0',
  ADD COLUMN IF NOT EXISTS manifest_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS published_at timestamptz,
  ADD COLUMN IF NOT EXISTS etag_sha256 text;

CREATE UNIQUE INDEX IF NOT EXISTS idx_theme_instances_one_live_per_channel
  ON theme_instances(store_id, channel_id)
  WHERE role = 'live';

ALTER TABLE theme_settings
  ADD COLUMN IF NOT EXISTS layout_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS navigation_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS components_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS assets_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS responsive_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS private_metadata_json jsonb NOT NULL DEFAULT '{}'::jsonb;

-- 3. Extend installed_apps & api_keys for P4-02-03 / P4-02-04
ALTER TABLE installed_apps
  ADD COLUMN IF NOT EXISTS description text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS publisher text NOT NULL DEFAULT 'Merchant First-Party',
  ADD COLUMN IF NOT EXISTS manifest_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS supported_events text[] NOT NULL DEFAULT '{}'::text[],
  ADD COLUMN IF NOT EXISTS admin_extensions_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS theme_extensions_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  ADD COLUMN IF NOT EXISTS api_key_id uuid REFERENCES api_keys(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS secret_encryption_format text NOT NULL DEFAULT 'FQMF2'
    CHECK (secret_encryption_format IN ('FQMF1', 'FQMF2')),
  ADD COLUMN IF NOT EXISTS secret_key_version smallint NOT NULL DEFAULT 1
    CHECK (secret_key_version >= 1),
  ADD COLUMN IF NOT EXISTS previous_webhook_secret_ciphertext bytea,
  ADD COLUMN IF NOT EXISTS previous_secret_key_version smallint,
  ADD COLUMN IF NOT EXISTS previous_secret_expires_at timestamptz,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE api_keys
  ADD COLUMN IF NOT EXISTS installed_app_id uuid;

ALTER TABLE api_keys
  DROP CONSTRAINT IF EXISTS fk_api_keys_installed_app;

ALTER TABLE api_keys
  ADD CONSTRAINT fk_api_keys_installed_app
  FOREIGN KEY (store_id, installed_app_id)
  REFERENCES installed_apps(store_id, id)
  ON DELETE CASCADE;

-- 4. Extend webhook_subscriptions, create webhook_deliveries, and extend webhook_delivery_attempts
ALTER TABLE webhook_subscriptions
  ADD COLUMN IF NOT EXISTS description text,
  ADD COLUMN IF NOT EXISTS signing_secret_ciphertext bytea,
  ADD COLUMN IF NOT EXISTS secret_encryption_format text NOT NULL DEFAULT 'FQMF2'
    CHECK (secret_encryption_format IN ('FQMF1', 'FQMF2')),
  ADD COLUMN IF NOT EXISTS secret_key_version smallint NOT NULL DEFAULT 1
    CHECK (secret_key_version >= 1),
  ADD COLUMN IF NOT EXISTS previous_signing_secret_ciphertext bytea,
  ADD COLUMN IF NOT EXISTS previous_secret_key_version smallint,
  ADD COLUMN IF NOT EXISTS previous_secret_expires_at timestamptz,
  ADD COLUMN IF NOT EXISTS verification_challenge_sha256 text,
  ADD COLUMN IF NOT EXISTS verified_at timestamptz DEFAULT now(),
  ADD COLUMN IF NOT EXISTS consecutive_failures integer NOT NULL DEFAULT 0
    CHECK (consecutive_failures >= 0),
  ADD COLUMN IF NOT EXISTS last_delivery_status text
    CHECK (last_delivery_status IN ('pending', 'succeeded', 'retrying', 'failed', 'dead_lettered')),
  ADD COLUMN IF NOT EXISTS last_delivery_at timestamptz,
  ADD COLUMN IF NOT EXISTS last_error_message text,
  ADD COLUMN IF NOT EXISTS suspended_at timestamptz,
  ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();

CREATE INDEX IF NOT EXISTS idx_webhook_subscriptions_store_event_active
  ON webhook_subscriptions(store_id, event_type)
  WHERE active = true AND suspended_at IS NULL;

CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  store_id uuid NOT NULL,
  subscription_id uuid NOT NULL,
  outbox_event_id uuid NOT NULL,
  event_type text NOT NULL,
  event_payload jsonb NOT NULL,
  status text NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'processing', 'succeeded', 'retrying', 'failed', 'dead_lettered')),
  attempt_count smallint NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
  max_attempts smallint NOT NULL DEFAULT 6 CHECK (max_attempts >= 1 AND max_attempts <= 20),
  next_retry_at timestamptz NOT NULL DEFAULT now(),
  last_http_status smallint,
  last_error text,
  delivered_at timestamptz,
  dead_lettered_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (subscription_id, outbox_event_id),
  UNIQUE (store_id, id),
  FOREIGN KEY (store_id, subscription_id) REFERENCES webhook_subscriptions(store_id, id) ON DELETE CASCADE,
  FOREIGN KEY (store_id, outbox_event_id) REFERENCES outbox_events(store_id, id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_due
  ON webhook_deliveries(next_retry_at, created_at, id)
  WHERE status IN ('pending', 'retrying');

CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_store_status
  ON webhook_deliveries(store_id, status, created_at DESC);

ALTER TABLE webhook_delivery_attempts
  ADD COLUMN IF NOT EXISTS delivery_id uuid,
  ADD COLUMN IF NOT EXISTS response_body_excerpt text,
  ADD COLUMN IF NOT EXISTS retryable boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS next_retry_at timestamptz;

ALTER TABLE webhook_delivery_attempts
  DROP CONSTRAINT IF EXISTS fk_webhook_attempts_delivery;

ALTER TABLE webhook_delivery_attempts
  ADD CONSTRAINT fk_webhook_attempts_delivery
  FOREIGN KEY (store_id, delivery_id)
  REFERENCES webhook_deliveries(store_id, id)
  ON DELETE CASCADE;

CREATE UNIQUE INDEX IF NOT EXISTS idx_webhook_delivery_attempts_unique_logical
  ON webhook_delivery_attempts(subscription_id, outbox_event_id, attempt_number);

INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
  10,
  '0010_phase4_themes_apps_webhooks',
  encode(digest('0010_phase4_themes_apps_webhooks_v1', 'sha256'), 'hex')
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
