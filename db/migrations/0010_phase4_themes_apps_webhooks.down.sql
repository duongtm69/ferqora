-- =============================================================================
-- Rollback Migration 0010: Phase 4-02 Storefront Theme Engine, Extension Apps & Outbound Webhooks
-- =============================================================================

BEGIN;

DROP INDEX IF EXISTS idx_webhook_delivery_attempts_unique_logical;
ALTER TABLE webhook_delivery_attempts
  DROP CONSTRAINT IF EXISTS fk_webhook_attempts_delivery,
  DROP COLUMN IF EXISTS next_retry_at,
  DROP COLUMN IF EXISTS retryable,
  DROP COLUMN IF EXISTS response_body_excerpt,
  DROP COLUMN IF EXISTS delivery_id;

DROP INDEX IF EXISTS idx_webhook_deliveries_store_status;
DROP INDEX IF EXISTS idx_webhook_deliveries_due;
DROP TABLE IF EXISTS webhook_deliveries;

DROP INDEX IF EXISTS idx_webhook_subscriptions_store_event_active;
ALTER TABLE webhook_subscriptions
  DROP COLUMN IF EXISTS updated_at,
  DROP COLUMN IF EXISTS suspended_at,
  DROP COLUMN IF EXISTS last_error_message,
  DROP COLUMN IF EXISTS last_delivery_at,
  DROP COLUMN IF EXISTS last_delivery_status,
  DROP COLUMN IF EXISTS consecutive_failures,
  DROP COLUMN IF EXISTS verified_at,
  DROP COLUMN IF EXISTS verification_challenge_sha256,
  DROP COLUMN IF EXISTS previous_secret_expires_at,
  DROP COLUMN IF EXISTS previous_secret_key_version,
  DROP COLUMN IF EXISTS previous_signing_secret_ciphertext,
  DROP COLUMN IF EXISTS secret_key_version,
  DROP COLUMN IF EXISTS secret_encryption_format,
  DROP COLUMN IF EXISTS signing_secret_ciphertext,
  DROP COLUMN IF EXISTS description;

ALTER TABLE api_keys
  DROP CONSTRAINT IF EXISTS fk_api_keys_installed_app,
  DROP COLUMN IF EXISTS installed_app_id;

ALTER TABLE installed_apps
  DROP COLUMN IF EXISTS updated_at,
  DROP COLUMN IF EXISTS previous_secret_expires_at,
  DROP COLUMN IF EXISTS previous_secret_key_version,
  DROP COLUMN IF EXISTS previous_webhook_secret_ciphertext,
  DROP COLUMN IF EXISTS secret_key_version,
  DROP COLUMN IF EXISTS secret_encryption_format,
  DROP COLUMN IF EXISTS api_key_id,
  DROP COLUMN IF EXISTS theme_extensions_json,
  DROP COLUMN IF EXISTS admin_extensions_json,
  DROP COLUMN IF EXISTS supported_events,
  DROP COLUMN IF EXISTS manifest_json,
  DROP COLUMN IF EXISTS publisher,
  DROP COLUMN IF EXISTS description;

ALTER TABLE theme_settings
  DROP COLUMN IF EXISTS private_metadata_json,
  DROP COLUMN IF EXISTS responsive_json,
  DROP COLUMN IF EXISTS assets_json,
  DROP COLUMN IF EXISTS components_json,
  DROP COLUMN IF EXISTS navigation_json,
  DROP COLUMN IF EXISTS layout_json;

DROP INDEX IF EXISTS idx_theme_instances_one_live_per_channel;
ALTER TABLE theme_instances
  DROP COLUMN IF EXISTS etag_sha256,
  DROP COLUMN IF EXISTS published_at,
  DROP COLUMN IF EXISTS manifest_json,
  DROP COLUMN IF EXISTS compatibility_version,
  DROP COLUMN IF EXISTS name;

ALTER TABLE mfa_factors
  DROP COLUMN IF EXISTS secret_encryption_format;

DELETE FROM schema_version WHERE version = 10;

COMMIT;
