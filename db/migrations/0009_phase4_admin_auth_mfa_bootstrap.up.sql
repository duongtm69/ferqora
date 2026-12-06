-- =============================================================================
-- Migration 0009: Phase 4-01 Staff Authentication, TOTP MFA & Initial Admin Bootstrap
-- Additive-only schema upgrades for password versioning, encrypted TOTP factors,
-- replay protection, single-use recovery codes, pre-auth MFA challenges,
-- session rotation/activity tracking, and singleton initial admin bootstrap state.
-- =============================================================================

BEGIN;

-- 1. Extend users table with identity verification, suspension status, password hash version & platform admin flag
ALTER TABLE users
  DROP CONSTRAINT IF EXISTS users_status_check;

ALTER TABLE users
  ADD CONSTRAINT users_status_check
  CHECK (status IN ('active', 'suspended', 'locked', 'disabled', 'unverified'));

ALTER TABLE users
  ADD COLUMN IF NOT EXISTS email_verified_at timestamptz DEFAULT now(),
  ADD COLUMN IF NOT EXISTS password_hash_version smallint NOT NULL DEFAULT 2 CHECK (password_hash_version >= 1),
  ADD COLUMN IF NOT EXISTS password_changed_at timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN IF NOT EXISTS is_platform_admin boolean NOT NULL DEFAULT false;

-- 2. Extend mfa_factors with key versioning, RFC 6238 replay-prevention counter & revocation timestamp
ALTER TABLE mfa_factors
  ADD COLUMN IF NOT EXISTS encryption_key_version smallint NOT NULL DEFAULT 1 CHECK (encryption_key_version >= 1),
  ADD COLUMN IF NOT EXISTS last_accepted_time_step bigint,
  ADD COLUMN IF NOT EXISTS revoked_at timestamptz;

CREATE UNIQUE INDEX IF NOT EXISTS idx_mfa_factors_user_active_totp
  ON mfa_factors(user_id)
  WHERE factor_type = 'totp' AND revoked_at IS NULL;

-- 3. Single-use hashed MFA recovery codes
CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_sha256 text NOT NULL UNIQUE,
  used_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_mfa_recovery_codes_user_unused
  ON mfa_recovery_codes(user_id)
  WHERE used_at IS NULL;

-- 4. Short-lived pre-authentication MFA challenges (issued by POST /admin/auth/login, consumed by POST /admin/auth/mfa/verify)
CREATE TABLE IF NOT EXISTS admin_auth_challenges (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  store_id uuid NOT NULL REFERENCES stores(id) ON DELETE CASCADE,
  challenge_token_sha256 text NOT NULL UNIQUE,
  ip_hash text,
  user_agent text,
  failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0 AND failed_attempts <= 10),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_admin_auth_challenges_active_lookup
  ON admin_auth_challenges(challenge_token_sha256, expires_at)
  WHERE consumed_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_admin_auth_challenges_user_expiry
  ON admin_auth_challenges(user_id, expires_at);

-- 5. Extend sessions with last_used_at, rotation lineage & revocation reason
ALTER TABLE sessions
  ADD COLUMN IF NOT EXISTS last_used_at timestamptz,
  ADD COLUMN IF NOT EXISTS rotated_from_session_id uuid REFERENCES sessions(id) ON DELETE SET NULL,
  ADD COLUMN IF NOT EXISTS revocation_reason text;

-- 6. Singleton initial administrator bootstrap state
CREATE TABLE IF NOT EXISTS platform_bootstrap_state (
  singleton_key text PRIMARY KEY DEFAULT 'initial_admin_bootstrap'
    CHECK (singleton_key = 'initial_admin_bootstrap'),
  bootstrapped_user_id uuid NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  bootstrapped_store_id uuid NOT NULL REFERENCES stores(id) ON DELETE RESTRICT,
  bootstrapped_at timestamptz NOT NULL DEFAULT now(),
  bootstrap_method text NOT NULL DEFAULT 'cli_operator'
);

INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
  9,
  '0009_phase4_admin_auth_mfa_bootstrap',
  encode(digest('0009_phase4_admin_auth_mfa_bootstrap_v1', 'sha256'), 'hex')
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
