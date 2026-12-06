-- =============================================================================
-- FERQORA Migration 0015 — P5-12D Global Privacy & Data Governance
-- =============================================================================
-- Additive schema v15 migration introducing:
--   1. privacy_dsar_requests           (auditable DSAR lifecycle + idempotency)
--   2. privacy_export_artifacts        (AEAD-encrypted JSON/CSV export + expiry)
--   3. privacy_erasure_tombstones      (durable post-restore anti-resurrection)
--   4. privacy_retention_policies      (policy-driven retention; 0 destructive defaults)
--   5. privacy_legal_holds             (legal/dispute/fraud hold blocking erasure)
--   6. privacy_data_region_policies    (cross-border/residency governance; 0 approved)
--   7. privacy_events_audit            (data-minimized privacy audit ledger)
--   8. customer_consents extensions    (lawful_basis, communication_class, withdrawal)
--
-- Governance invariants:
--   - ZERO production consents seeded.
--   - ZERO destructive default retention policies seeded.
--   - ZERO approved/active data residency regions seeded (ACTIVE_DATA_RESIDENCY_REGIONS = 0).
--   - ZERO countries activated (COUNTRIES_MARKED_SUPPORTED = 0).
-- =============================================================================

BEGIN;

-- 1. Extend customer_consents with lawful basis, communication class, status & withdrawal history
ALTER TABLE customer_consents
  ADD COLUMN IF NOT EXISTS lawful_basis TEXT NOT NULL DEFAULT 'consent',
  ADD COLUMN IF NOT EXISTS communication_class TEXT NOT NULL DEFAULT 'optional_marketing',
  ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'granted',
  ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'storefront_portal',
  ADD COLUMN IF NOT EXISTS collection_context_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  ADD COLUMN IF NOT EXISTS withdrawn_at TIMESTAMPTZ;

ALTER TABLE customer_consents
  DROP CONSTRAINT IF EXISTS customer_consents_lawful_basis_check,
  ADD CONSTRAINT customer_consents_lawful_basis_check
    CHECK (lawful_basis IN ('consent', 'contract', 'legal_obligation', 'legitimate_interest'));

ALTER TABLE customer_consents
  DROP CONSTRAINT IF EXISTS customer_consents_communication_class_check,
  ADD CONSTRAINT customer_consents_communication_class_check
    CHECK (communication_class IN ('required_service_comm', 'optional_marketing', 'analytics_cookies', 'other'));

ALTER TABLE customer_consents
  DROP CONSTRAINT IF EXISTS customer_consents_status_check,
  ADD CONSTRAINT customer_consents_status_check
    CHECK (status IN ('granted', 'withdrawn'));

CREATE INDEX IF NOT EXISTS idx_customer_consents_store_customer_recorded
  ON customer_consents (store_id, customer_id, recorded_at DESC);

-- 2. Auditable DSAR requests
CREATE TABLE IF NOT EXISTS privacy_dsar_requests (
  id UUID PRIMARY KEY,
  store_id UUID NOT NULL REFERENCES stores(id) ON DELETE RESTRICT,
  request_type TEXT NOT NULL
    CHECK (request_type IN ('access', 'export', 'rectification', 'erasure', 'restriction', 'objection')),
  status TEXT NOT NULL
    CHECK (status IN (
      'received',
      'identity_verification_required',
      'verified',
      'in_progress',
      'partially_completed',
      'blocked_legal_hold',
      'rejected',
      'completed',
      'closed'
    )),
  subject_type TEXT NOT NULL
    CHECK (subject_type IN ('customer', 'guest_order_subject', 'staff_user')),
  subject_customer_id UUID REFERENCES customers(id) ON DELETE RESTRICT,
  subject_email_sha256 TEXT NOT NULL,
  requester_channel TEXT NOT NULL
    CHECK (requester_channel IN ('storefront_customer', 'storefront_guest', 'merchant_admin', 'platform_admin', 'api')),
  verification_method TEXT NOT NULL
    CHECK (verification_method IN ('authenticated_session', 'email_challenge_token', 'staff_verified', 'pending')),
  verification_status TEXT NOT NULL
    CHECK (verification_status IN ('pending', 'verified', 'failed')),
  verification_token_sha256 TEXT,
  verified_at TIMESTAMPTZ,
  idempotency_key TEXT NOT NULL,
  correlation_id UUID NOT NULL,
  policy_version TEXT NOT NULL DEFAULT 'privacy-policy-v1',
  per_system_status_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  external_dependencies_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  resolution_summary TEXT,
  reason_code TEXT,
  requested_by_actor_type TEXT NOT NULL,
  requested_by_actor_id TEXT,
  processed_by UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  completed_at TIMESTAMPTZ,
  UNIQUE (store_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_privacy_dsar_store_status
  ON privacy_dsar_requests (store_id, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_privacy_dsar_store_subject
  ON privacy_dsar_requests (store_id, subject_customer_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_privacy_dsar_store_email_hash
  ON privacy_dsar_requests (store_id, subject_email_sha256);

-- 3. Encrypted, expiring DSAR export artifacts
CREATE TABLE IF NOT EXISTS privacy_export_artifacts (
  id UUID PRIMARY KEY,
  store_id UUID NOT NULL REFERENCES stores(id) ON DELETE RESTRICT,
  dsar_request_id UUID NOT NULL REFERENCES privacy_dsar_requests(id) ON DELETE RESTRICT,
  subject_customer_id UUID REFERENCES customers(id) ON DELETE RESTRICT,
  format TEXT NOT NULL CHECK (format IN ('json', 'csv')),
  status TEXT NOT NULL CHECK (status IN ('pending', 'ready', 'expired', 'revoked', 'failed')),
  manifest_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  payload_sha256 TEXT NOT NULL,
  payload_ciphertext BYTEA NOT NULL,
  encryption_format TEXT NOT NULL DEFAULT 'fqmf2_aead',
  encryption_key_version SMALLINT NOT NULL DEFAULT 1,
  byte_size INTEGER NOT NULL CHECK (byte_size >= 0),
  download_token_sha256 TEXT NOT NULL,
  download_count INTEGER NOT NULL DEFAULT 0 CHECK (download_count >= 0),
  expires_at TIMESTAMPTZ NOT NULL,
  last_downloaded_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_privacy_exports_store_dsar
  ON privacy_export_artifacts (store_id, dsar_request_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_privacy_exports_status_expiry
  ON privacy_export_artifacts (status, expires_at);

-- 4. Durable erasure / anonymization tombstones (post-restore anti-resurrection)
CREATE TABLE IF NOT EXISTS privacy_erasure_tombstones (
  id UUID PRIMARY KEY,
  store_id UUID NOT NULL REFERENCES stores(id) ON DELETE RESTRICT,
  dsar_request_id UUID REFERENCES privacy_dsar_requests(id) ON DELETE RESTRICT,
  subject_type TEXT NOT NULL CHECK (subject_type IN ('customer', 'guest_order_subject')),
  subject_id UUID,
  subject_email_sha256 TEXT NOT NULL,
  erasure_scope_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  scrubbed_tables TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  retained_financial_refs_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  policy_version TEXT NOT NULL DEFAULT 'privacy-policy-v1',
  reason_code TEXT NOT NULL,
  tombstone_sha256 TEXT NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_reapplied_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (store_id, subject_type, subject_email_sha256)
);

CREATE INDEX IF NOT EXISTS idx_privacy_tombstones_store_subject
  ON privacy_erasure_tombstones (store_id, subject_id);

-- 5. Policy-driven retention registry (ZERO destructive defaults seeded)
CREATE TABLE IF NOT EXISTS privacy_retention_policies (
  id UUID PRIMARY KEY,
  store_id UUID REFERENCES stores(id) ON DELETE RESTRICT,
  data_category TEXT NOT NULL
    CHECK (data_category IN (
      'public',
      'internal',
      'personal',
      'sensitive_personal',
      'financial_accounting',
      'auth_security_secret',
      'operational_telemetry'
    )),
  record_type TEXT NOT NULL,
  purpose TEXT NOT NULL,
  ownership TEXT NOT NULL CHECK (ownership IN ('platform', 'merchant', 'shared_boundary')),
  policy_reference TEXT NOT NULL,
  start_event TEXT NOT NULL,
  retention_days INTEGER CHECK (retention_days IS NULL OR retention_days > 0),
  action TEXT NOT NULL CHECK (action IN ('delete', 'anonymize', 'review_only', 'retain_financial')),
  active BOOLEAN NOT NULL DEFAULT false,
  policy_version INTEGER NOT NULL DEFAULT 1 CHECK (policy_version >= 1),
  effective_from TIMESTAMPTZ,
  effective_until TIMESTAMPTZ,
  updated_by UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_privacy_retention_policy_scope
  ON privacy_retention_policies (
    COALESCE(store_id, '00000000-0000-0000-0000-000000000000'::uuid),
    data_category,
    record_type,
    purpose
  );

-- 6. Legal / dispute / fraud holds (overrides automated retention and DSAR erasure)
CREATE TABLE IF NOT EXISTS privacy_legal_holds (
  id UUID PRIMARY KEY,
  store_id UUID NOT NULL REFERENCES stores(id) ON DELETE RESTRICT,
  subject_customer_id UUID REFERENCES customers(id) ON DELETE RESTRICT,
  order_id UUID REFERENCES orders(id) ON DELETE RESTRICT,
  scope_type TEXT NOT NULL CHECK (scope_type IN ('customer', 'order', 'store')),
  reason_code TEXT NOT NULL,
  authority_reference TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'released')),
  placed_by UUID REFERENCES users(id) ON DELETE SET NULL,
  placed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  released_by UUID REFERENCES users(id) ON DELETE SET NULL,
  released_at TIMESTAMPTZ,
  notes TEXT
);

CREATE INDEX IF NOT EXISTS idx_privacy_legal_holds_store_active
  ON privacy_legal_holds (store_id, status, subject_customer_id, order_id);

-- 7. Cross-border data transfer & residency governance (0 approved regions seeded)
CREATE TABLE IF NOT EXISTS privacy_data_region_policies (
  id UUID PRIMARY KEY,
  store_id UUID REFERENCES stores(id) ON DELETE RESTRICT,
  region_code TEXT NOT NULL,
  country_code CHAR(2) REFERENCES countries(code) ON DELETE RESTRICT,
  data_location TEXT NOT NULL,
  processing_location TEXT NOT NULL,
  residency_constraint TEXT NOT NULL
    CHECK (residency_constraint IN ('none_configured', 'regional_preference', 'strict_in_region_required')),
  transfer_status TEXT NOT NULL
    CHECK (transfer_status IN ('not_assessed', 'pending_review', 'conditional', 'approved', 'blocked')),
  subprocessor_category TEXT,
  legal_basis_ref TEXT,
  owner_authorization_ref TEXT,
  specialist_clearance_ref TEXT,
  policy_version INTEGER NOT NULL DEFAULT 1 CHECK (policy_version >= 1),
  updated_by UUID REFERENCES users(id) ON DELETE SET NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT privacy_region_approved_requires_clearances CHECK (
    transfer_status <> 'approved'
    OR (
      owner_authorization_ref IS NOT NULL
      AND length(trim(owner_authorization_ref)) > 0
      AND specialist_clearance_ref IS NOT NULL
      AND length(trim(specialist_clearance_ref)) > 0
    )
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_privacy_data_region_policy_scope
  ON privacy_data_region_policies (
    COALESCE(store_id, '00000000-0000-0000-0000-000000000000'::uuid),
    region_code
  );

-- 8. Data-minimized privacy audit ledger (zero raw PII / zero secrets)
CREATE TABLE IF NOT EXISTS privacy_events_audit (
  id UUID PRIMARY KEY,
  store_id UUID REFERENCES stores(id) ON DELETE RESTRICT,
  dsar_request_id UUID REFERENCES privacy_dsar_requests(id) ON DELETE SET NULL,
  event_kind TEXT NOT NULL,
  actor_type TEXT NOT NULL,
  actor_id TEXT,
  target_type TEXT NOT NULL,
  target_id TEXT,
  outcome TEXT NOT NULL,
  reason_code TEXT,
  policy_version TEXT,
  correlation_id UUID NOT NULL,
  metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb,
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_privacy_events_audit_store_time
  ON privacy_events_audit (store_id, occurred_at DESC);

-- Register schema version 15 (exact SHA-256 of "0015_phase5_global_privacy_data_governance_v1")
INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
  15,
  '0015_phase5_global_privacy_data_governance',
  '61db26eb9aac1d7c415c488dbc9ff7fd7a9ee40d3bea17b8dcc748f3a53f3c4c'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
