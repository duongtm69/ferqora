-- =============================================================================
-- Rollback Migration 0009: Phase 4-01 Staff Authentication, TOTP MFA & Initial Admin Bootstrap
-- =============================================================================

BEGIN;

DROP TABLE IF EXISTS platform_bootstrap_state;

ALTER TABLE sessions
  DROP COLUMN IF EXISTS revocation_reason,
  DROP COLUMN IF EXISTS rotated_from_session_id,
  DROP COLUMN IF EXISTS last_used_at;

DROP INDEX IF EXISTS idx_admin_auth_challenges_user_expiry;
DROP INDEX IF EXISTS idx_admin_auth_challenges_active_lookup;
DROP TABLE IF EXISTS admin_auth_challenges;

DROP INDEX IF EXISTS idx_mfa_recovery_codes_user_unused;
DROP TABLE IF EXISTS mfa_recovery_codes;

DROP INDEX IF EXISTS idx_mfa_factors_user_active_totp;
ALTER TABLE mfa_factors
  DROP COLUMN IF EXISTS revoked_at,
  DROP COLUMN IF EXISTS last_accepted_time_step,
  DROP COLUMN IF EXISTS encryption_key_version;

ALTER TABLE users
  DROP COLUMN IF EXISTS is_platform_admin,
  DROP COLUMN IF EXISTS password_changed_at,
  DROP COLUMN IF EXISTS password_hash_version,
  DROP COLUMN IF EXISTS email_verified_at;

UPDATE users SET status = 'disabled' WHERE status IN ('suspended', 'unverified');

ALTER TABLE users
  DROP CONSTRAINT IF EXISTS users_status_check;

ALTER TABLE users
  ADD CONSTRAINT users_status_check
  CHECK (status IN ('active', 'locked', 'disabled'));

DELETE FROM schema_version WHERE version = 9;

COMMIT;
