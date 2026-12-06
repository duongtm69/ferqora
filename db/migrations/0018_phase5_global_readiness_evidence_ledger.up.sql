-- =============================================================================
-- FERQORA Migration 0018: Global Readiness Evidence Ledger & Owner Approval
--                         Provenance Enforcement (Phase 5-12G-01)
-- =============================================================================
-- EXACTLY THREE NEW TABLES:
--   1. `owner_approval_records`    — Append-only read-only projection of written
--                                    repository-owner decisions (A3..A7, AUTH-01..09).
--   2. `readiness_evidence_records`— Authoritative scope-isolated evidence ledger
--                                    (`platform_country`, `store_market`,
--                                    `platform_release_governance`) with immutable
--                                    identity/artifact metadata and audited
--                                    `superseded` replacement lifecycle.
--   3. `readiness_evidence_audits` — Append-only zero-PII lifecycle audit ledger
--                                    recorded atomically in the same transaction
--                                    as every evidence/approval/promotion mutation.
--
-- EXPLICIT NON-ACTIVATION & SCOPE INVARIANTS:
--   - ZERO 4th sanctions-feed table; ZERO synthetic sanctions metadata or fake timestamps.
--   - ZERO verified country promotion gate clearances seeded (`0` rows).
--   - ZERO countries marked `supported` (`COUNTRIES_MARKED_SUPPORTED = 0`).
--   - `platform_country_readiness.gate_evidence_json` remains a legacy read-only
--     compatibility projection and is NEVER authoritative promotion proof.
--   - `owner_approval_records` preserves date-only precision via `approved_on DATE`
--     (`approved_at TIMESTAMPTZ` remains NULL unless the source contains an exact
--     timestamp) and leaves `approver_ref` NULL on pending / `not_authorized` records.
--   - Single globally serialized transaction-level advisory lock acquired via
--     `BEFORE STATEMENT` triggers on all 4 governance tables eliminates deadlocks
--     and race conditions across concurrent promotions, revocations, supersessions,
--     and platform hard-block insertions.
--   - Pure `STABLE` read-only `is_platform_country_evidence_currently_valid(CHAR(2), TIMESTAMPTZ)`
--     enables real-time expiry/revocation/hard-block enforcement without hidden writes on GET.
-- =============================================================================

BEGIN;

-- =============================================================================
-- 1. Unified Transaction-Level Governance Serialization Lock (Section 4.5)
-- =============================================================================
CREATE OR REPLACE FUNCTION acquire_global_readiness_governance_xact_lock()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    -- Single globally serialized transaction-level advisory lock across all 4
    -- readiness governance tables (`platform_country_readiness`, `platform_hard_blocks`,
    -- `readiness_evidence_records`, `owner_approval_records`).
    -- Prevents lock-order inversion and race conditions between concurrent promotions,
    -- evidence revocations/supersessions, approval revocations, and hard-block inserts.
    PERFORM pg_advisory_xact_lock(hashtextextended('ferqora_global_readiness_governance_v1', 0));
    RETURN NULL;
END;
$$;

-- =============================================================================
-- 2. New Table 1: `owner_approval_records` (Append-Only Read-Only Projection)
-- =============================================================================
CREATE TABLE IF NOT EXISTS owner_approval_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    decision_id TEXT NOT NULL CHECK (length(trim(decision_id)) > 0),
    auth_id TEXT NULL CHECK (auth_id IS NULL OR auth_id ~ '^AUTH-0[1-9]$'),
    country_code CHAR(2) NULL REFERENCES countries(code) ON DELETE RESTRICT,
    scope_code TEXT NOT NULL CHECK (length(trim(scope_code)) > 0),
    event_kind TEXT NOT NULL CHECK (
        event_kind IN (
            'initial_state',
            'owner_direction_recorded',
            'owner_approval_recorded',
            'superseded',
            'revoked',
            'expired_recorded'
        )
    ),
    status TEXT NOT NULL CHECK (
        status IN (
            'not_authorized',
            'pending_owner_approval',
            'pending_country_readiness',
            'owner_direction_confirmed',
            'owner_approved',
            'superseded',
            'revoked',
            'expired'
        )
    ),
    permitted_actions_json JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(permitted_actions_json) = 'array'),
    prohibited_actions_json JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(prohibited_actions_json) = 'array'),
    approver_ref TEXT NULL CHECK (approver_ref IS NULL OR length(trim(approver_ref)) > 0),
    approved_on DATE NULL,
    approved_at TIMESTAMPTZ NULL,
    expires_at TIMESTAMPTZ NULL,
    source_doc_path TEXT NOT NULL CHECK (length(trim(source_doc_path)) > 0),
    source_commit_sha CHAR(40) NOT NULL CHECK (source_commit_sha ~ '^[0-9a-f]{40}$'),
    source_doc_sha256 CHAR(64) NOT NULL CHECK (source_doc_sha256 ~ '^[0-9a-f]{64}$'),
    supersedes_record_id UUID NULL REFERENCES owner_approval_records(id) ON DELETE RESTRICT,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT owner_approval_no_self_supersede CHECK (
        supersedes_record_id IS NULL OR supersedes_record_id <> id
    ),
    CONSTRAINT owner_approval_event_status_alignment CHECK (
        (
            event_kind = 'initial_state'
            AND status IN ('not_authorized', 'pending_owner_approval', 'pending_country_readiness')
            AND supersedes_record_id IS NULL
        )
        OR (
            event_kind = 'owner_direction_recorded'
            AND status = 'owner_direction_confirmed'
        )
        OR (
            event_kind = 'owner_approval_recorded'
            AND status = 'owner_approved'
        )
        OR (
            event_kind = 'superseded'
            AND status = 'superseded'
            AND supersedes_record_id IS NOT NULL
        )
        OR (
            event_kind = 'revoked'
            AND status = 'revoked'
            AND supersedes_record_id IS NOT NULL
        )
        OR (
            event_kind = 'expired_recorded'
            AND status = 'expired'
            AND supersedes_record_id IS NOT NULL
        )
    ),
    CONSTRAINT owner_approval_approver_and_precision_check CHECK (
        (
            status IN ('not_authorized', 'pending_owner_approval', 'pending_country_readiness')
            AND approver_ref IS NULL
            AND approved_on IS NULL
            AND approved_at IS NULL
            AND permitted_actions_json = '[]'::jsonb
        )
        OR (
            status IN ('owner_approved', 'owner_direction_confirmed')
            AND approver_ref IS NOT NULL
            AND (approved_on IS NOT NULL OR approved_at IS NOT NULL)
        )
        OR (
            status IN ('superseded', 'revoked')
            AND approver_ref IS NOT NULL
            AND permitted_actions_json = '[]'::jsonb
        )
        OR (
            status = 'expired'
            AND permitted_actions_json = '[]'::jsonb
        )
    ),
    CONSTRAINT owner_approval_timestamp_date_consistency CHECK (
        (approved_at IS NULL OR approved_on IS NULL OR (approved_at AT TIME ZONE 'UTC')::date = approved_on)
        AND (expires_at IS NULL OR approved_at IS NULL OR expires_at > approved_at)
        AND (expires_at IS NULL OR approved_on IS NULL OR (expires_at AT TIME ZONE 'UTC')::date >= approved_on)
    ),
    CONSTRAINT owner_approval_a6b_requires_country CHECK (
        decision_id <> 'A6-B'
        OR status <> 'owner_approved'
        OR (country_code IS NOT NULL AND auth_id IS NULL AND scope_code = 'platform_country_commercial_activation')
    ),
    CONSTRAINT owner_approval_non_implication_scopes CHECK (
        (
            scope_code <> 'github_governance_strategy_option_a'
            OR (decision_id = 'A4' AND auth_id IS NULL AND country_code IS NULL)
        )
        AND (
            scope_code <> 'global_first_product_strategy'
            OR (decision_id = 'A6-A' AND auth_id IS NULL AND country_code IS NULL)
        )
        AND (
            auth_id IS NULL
            OR (
                scope_code <> 'github_governance_strategy_option_a'
                AND scope_code <> 'global_first_product_strategy'
                AND scope_code <> 'platform_country_commercial_activation'
            )
        )
    )
);

CREATE INDEX IF NOT EXISTS idx_owner_approval_decision_recorded
    ON owner_approval_records (decision_id, auth_id, country_code, recorded_at DESC);

CREATE INDEX IF NOT EXISTS idx_owner_approval_scope_status
    ON owner_approval_records (scope_code, country_code, status);

CREATE UNIQUE INDEX IF NOT EXISTS uq_owner_approval_supersedes
    ON owner_approval_records (supersedes_record_id)
    WHERE supersedes_record_id IS NOT NULL;

-- Append-only immutability trigger on `owner_approval_records`
CREATE OR REPLACE FUNCTION enforce_owner_approval_append_only()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'OWNER_APPROVAL_LEDGER_IMMUTABLE: % on owner_approval_records is prohibited; append a superseding or revoking row instead', TG_OP
        USING ERRCODE = 'P0001';
END;
$$;

-- Supersession-chain, anti-cycle, anti-fork, and identity consistency trigger on INSERT
CREATE OR REPLACE FUNCTION validate_owner_approval_insert()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    v_parent owner_approval_records%ROWTYPE;
    v_cycle_detected BOOLEAN;
    v_conflict_active_id UUID;
    v_bad_action_elem BOOLEAN;
    v_contradictory_action TEXT;
BEGIN
    IF NEW.approved_at IS NOT NULL AND NEW.approved_at > now() THEN
        RAISE EXCEPTION 'OWNER_APPROVAL_FUTURE_TIMESTAMP: approved_at=% cannot be in the future', NEW.approved_at
            USING ERRCODE = 'check_violation';
    END IF;

    -- Structural validation: permitted_actions_json and prohibited_actions_json MUST contain
    -- only non-empty JSON strings and MUST NOT contradict each other on the same action.
    SELECT EXISTS (
        SELECT 1
          FROM jsonb_array_elements(NEW.permitted_actions_json) AS elem
         WHERE jsonb_typeof(elem) <> 'string' OR length(trim(elem #>> '{}')) = 0
        UNION ALL
        SELECT 1
          FROM jsonb_array_elements(NEW.prohibited_actions_json) AS elem
         WHERE jsonb_typeof(elem) <> 'string' OR length(trim(elem #>> '{}')) = 0
    ) INTO v_bad_action_elem;

    IF v_bad_action_elem THEN
        RAISE EXCEPTION 'OWNER_APPROVAL_INVALID_ACTION_ELEMENT: permitted_actions_json and prohibited_actions_json must contain only non-empty strings'
            USING ERRCODE = 'check_violation';
    END IF;

    SELECT p_act
      INTO v_contradictory_action
      FROM jsonb_array_elements_text(NEW.permitted_actions_json) AS p_act
      JOIN jsonb_array_elements_text(NEW.prohibited_actions_json) AS b_act
        ON b_act = p_act
     LIMIT 1;

    IF v_contradictory_action IS NOT NULL THEN
        RAISE EXCEPTION 'OWNER_APPROVAL_CONTRADICTORY_ACTION_SCOPE: action=% appears in both permitted_actions_json and prohibited_actions_json',
            v_contradictory_action
            USING ERRCODE = 'check_violation';
    END IF;

    IF NEW.supersedes_record_id IS NOT NULL THEN
        SELECT *
          INTO v_parent
          FROM owner_approval_records
         WHERE id = NEW.supersedes_record_id
         FOR SHARE;

        IF NOT FOUND THEN
            RAISE EXCEPTION 'OWNER_APPROVAL_SUPERSESSION_PARENT_MISSING: supersedes_record_id=%', NEW.supersedes_record_id
                USING ERRCODE = 'foreign_key_violation';
        END IF;

        -- Preserve exact decision/auth/country/scope identity across a supersession chain
        IF v_parent.decision_id <> NEW.decision_id
           OR v_parent.auth_id IS DISTINCT FROM NEW.auth_id
           OR v_parent.country_code IS DISTINCT FROM NEW.country_code
           OR v_parent.scope_code <> NEW.scope_code THEN
            RAISE EXCEPTION 'OWNER_APPROVAL_SUPERSESSION_IDENTITY_MISMATCH: parent=(%,%,%,%) new=(%,%,%,%)',
                v_parent.decision_id, v_parent.auth_id, v_parent.country_code, v_parent.scope_code,
                NEW.decision_id, NEW.auth_id, NEW.country_code, NEW.scope_code
                USING ERRCODE = 'check_violation';
        END IF;

        -- Validate allowed chain transitions from parent status
        IF NEW.event_kind = 'revoked' AND v_parent.status NOT IN ('owner_approved', 'owner_direction_confirmed') THEN
            RAISE EXCEPTION 'OWNER_APPROVAL_INVALID_REVOCATION_TARGET: cannot revoke parent in status=%', v_parent.status
                USING ERRCODE = 'check_violation';
        END IF;

        IF NEW.event_kind = 'expired_recorded' AND v_parent.status NOT IN ('owner_approved', 'owner_direction_confirmed') THEN
            RAISE EXCEPTION 'OWNER_APPROVAL_INVALID_EXPIRY_TARGET: cannot mark expired parent in status=%', v_parent.status
                USING ERRCODE = 'check_violation';
        END IF;

        IF NEW.event_kind = 'superseded' AND v_parent.status IN ('superseded', 'revoked', 'expired') THEN
            RAISE EXCEPTION 'OWNER_APPROVAL_INVALID_SUPERSESSION_TARGET: parent already terminal status=%', v_parent.status
                USING ERRCODE = 'check_violation';
        END IF;

        -- Reject supersession forks explicitly (also backed by uq_owner_approval_supersedes)
        IF EXISTS (
            SELECT 1
              FROM owner_approval_records s
             WHERE s.supersedes_record_id = NEW.supersedes_record_id
        ) THEN
            RAISE EXCEPTION 'OWNER_APPROVAL_SUPERSESSION_FORK: record=% is already superseded', NEW.supersedes_record_id
                USING ERRCODE = 'unique_violation';
        END IF;

        -- Explicit anti-cycle walk
        WITH RECURSIVE chain(curr_id, depth) AS (
            SELECT v_parent.supersedes_record_id, 1
            UNION ALL
            SELECT p.supersedes_record_id, c.depth + 1
              FROM chain c
              JOIN owner_approval_records p ON p.id = c.curr_id
             WHERE c.curr_id IS NOT NULL
               AND c.depth < 100
        )
        SELECT EXISTS (SELECT 1 FROM chain WHERE curr_id = NEW.id)
          INTO v_cycle_detected;

        IF v_cycle_detected THEN
            RAISE EXCEPTION 'OWNER_APPROVAL_SUPERSESSION_CYCLE: cycle detected for id=%', NEW.id
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    -- Prevent multiple concurrent active (non-superseded) `owner_approved` or
    -- `owner_direction_confirmed` rows for the exact same (decision_id, auth_id, country_code, scope_code)
    IF NEW.status IN ('owner_approved', 'owner_direction_confirmed') THEN
        SELECT r.id
          INTO v_conflict_active_id
          FROM owner_approval_records r
         WHERE r.decision_id = NEW.decision_id
           AND r.auth_id IS NOT DISTINCT FROM NEW.auth_id
           AND r.country_code IS NOT DISTINCT FROM NEW.country_code
           AND r.scope_code = NEW.scope_code
           AND r.status IN ('owner_approved', 'owner_direction_confirmed')
           AND r.id <> NEW.id
           AND r.id IS DISTINCT FROM NEW.supersedes_record_id
           AND NOT EXISTS (
               SELECT 1
                 FROM owner_approval_records s
                WHERE s.supersedes_record_id = r.id
           )
         LIMIT 1;

        IF v_conflict_active_id IS NOT NULL THEN
            RAISE EXCEPTION 'OWNER_APPROVAL_ACTIVE_RECORD_MUST_BE_SUPERSEDED: active record=% exists for (%,%,%,%)',
                v_conflict_active_id, NEW.decision_id, NEW.auth_id, NEW.country_code, NEW.scope_code
                USING ERRCODE = 'unique_violation';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

-- =============================================================================
-- 3. New Table 2: `readiness_evidence_records` (Scope-Isolated Evidence Ledger)
-- =============================================================================
CREATE TABLE IF NOT EXISTS readiness_evidence_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    evidence_code TEXT NOT NULL UNIQUE CHECK (length(trim(evidence_code)) > 0),
    readiness_scope TEXT NOT NULL CHECK (
        readiness_scope IN ('platform_country', 'store_market', 'platform_release_governance')
    ),
    store_id UUID NULL REFERENCES stores(id) ON DELETE CASCADE,
    domain_id TEXT NOT NULL CHECK (length(trim(domain_id)) > 0),
    country_code CHAR(2) NULL REFERENCES countries(code) ON DELETE RESTRICT,
    gate_id TEXT NULL CHECK (
        gate_id IS NULL OR gate_id IN (
            'sanctions_and_export_clearance',
            'tax_and_invoicing_clearance',
            'privacy_consumer_law_and_legal_clearance',
            'currency_and_precision_verification',
            'payment_rail_availability',
            'shipping_address_and_localization_baseline',
            'security_and_operational_readiness'
        )
    ),
    external_gate_id TEXT NULL CHECK (external_gate_id IS NULL OR length(trim(external_gate_id)) > 0),
    evidence_kind TEXT NOT NULL CHECK (
        evidence_kind IN (
            'country_promotion_gate',
            'external_specialist_opinion',
            'external_pentest_report',
            'provider_live_verification',
            'technical_verification',
            'sanctions_feed_attestation',
            'release_governance_evidence'
        )
    ),
    status TEXT NOT NULL CHECK (
        status IN (
            'pending',
            'verified',
            'conditional',
            'expired',
            'revoked',
            'rejected',
            'superseded'
        )
    ),
    reviewer_role TEXT NOT NULL CHECK (length(trim(reviewer_role)) > 0),
    reviewer_identifier TEXT NOT NULL CHECK (length(trim(reviewer_identifier)) > 0),
    artifact_uri_or_ref TEXT NOT NULL CHECK (length(trim(artifact_uri_or_ref)) > 0),
    artifact_sha256 CHAR(64) NULL CHECK (artifact_sha256 IS NULL OR artifact_sha256 ~ '^[0-9a-f]{64}$'),
    conditions_json JSONB NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(conditions_json) = 'array'),
    verified_at TIMESTAMPTZ NULL,
    expires_at TIMESTAMPTZ NULL,
    revoked_at TIMESTAMPTZ NULL,
    superseded_at TIMESTAMPTZ NULL,
    supersedes_evidence_id UUID NULL REFERENCES readiness_evidence_records(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    -- Section 4.1: Strict three-scope isolation (platform_country / store_market / platform_release_governance)
    CONSTRAINT evidence_scope_isolation_check CHECK (
        (
            readiness_scope = 'platform_country'
            AND country_code IS NOT NULL
            AND store_id IS NULL
        )
        OR (
            readiness_scope = 'store_market'
            AND country_code IS NOT NULL
            AND store_id IS NOT NULL
            AND gate_id IS NULL
        )
        OR (
            readiness_scope = 'platform_release_governance'
            AND country_code IS NULL
            AND store_id IS NULL
            AND gate_id IS NULL
        )
    ),
    CONSTRAINT evidence_no_self_supersede CHECK (
        supersedes_evidence_id IS NULL OR supersedes_evidence_id <> id
    ),
    CONSTRAINT evidence_kind_gate_alignment CHECK (
        evidence_kind <> 'country_promotion_gate'
        OR (readiness_scope = 'platform_country' AND gate_id IS NOT NULL)
    ),
    CONSTRAINT evidence_status_timestamps_check CHECK (
        (status <> 'verified' OR (verified_at IS NOT NULL AND revoked_at IS NULL AND superseded_at IS NULL))
        AND (status <> 'revoked' OR revoked_at IS NOT NULL)
        AND (status <> 'superseded' OR superseded_at IS NOT NULL)
        AND (status <> 'pending' OR (verified_at IS NULL AND revoked_at IS NULL AND superseded_at IS NULL))
    ),
    CONSTRAINT evidence_expiry_order CHECK (
        expires_at IS NULL OR verified_at IS NULL OR expires_at > verified_at
    ),
    -- R1 Section 1.1: Strict 7-gate reviewer_role allowlist + mandatory SHA-256 & expires_at on verified gates
    CONSTRAINT evidence_gate_role_matrix_check CHECK (
        gate_id IS NULL
        OR (
            (
                (gate_id = 'sanctions_and_export_clearance'
                    AND reviewer_role IN ('independent_legal_counsel', 'independent_sanctions_counsel'))
                OR (gate_id = 'tax_and_invoicing_clearance'
                    AND reviewer_role = 'independent_tax_advisor')
                OR (gate_id = 'privacy_consumer_law_and_legal_clearance'
                    AND reviewer_role = 'independent_legal_counsel')
                OR (gate_id = 'currency_and_precision_verification'
                    AND reviewer_role = 'platform_engineering_verifier')
                OR (gate_id = 'payment_rail_availability'
                    AND reviewer_role IN ('payment_rail_verifier', 'authorized_merchant_kyc_verifier'))
                OR (gate_id = 'shipping_address_and_localization_baseline'
                    AND reviewer_role IN ('platform_engineering_verifier', 'independent_legal_counsel'))
                OR (gate_id = 'security_and_operational_readiness'
                    AND reviewer_role IN ('independent_pentest_provider', 'platform_operations_owner'))
            )
            AND (
                status <> 'verified'
                OR (artifact_sha256 IS NOT NULL AND expires_at IS NOT NULL)
            )
        )
    )
);

-- Linear, non-forking supersession index (each old evidence record may be superseded at most once)
CREATE UNIQUE INDEX IF NOT EXISTS uq_readiness_evidence_supersedes
    ON readiness_evidence_records (supersedes_evidence_id)
    WHERE supersedes_evidence_id IS NOT NULL;

-- Scope-reconciled active verified uniqueness indexes (Section 4.1 & 4.2)
-- 1. Platform-country promotion gate: at most one active verified record per (country_code, gate_id).
--    Replacing an active record requires transitioning the old record `verified -> superseded` first.
CREATE UNIQUE INDEX IF NOT EXISTS uq_readiness_evidence_active_platform_gate
    ON readiness_evidence_records (country_code, gate_id)
    WHERE readiness_scope = 'platform_country'
      AND gate_id IS NOT NULL
      AND status = 'verified'
      AND revoked_at IS NULL
      AND superseded_at IS NULL;

-- 2. Platform-country non-gate evidence: at most one active verified record per (country_code, domain_id, evidence_kind)
CREATE UNIQUE INDEX IF NOT EXISTS uq_readiness_evidence_active_platform_non_gate
    ON readiness_evidence_records (country_code, domain_id, evidence_kind)
    WHERE readiness_scope = 'platform_country'
      AND gate_id IS NULL
      AND status = 'verified'
      AND revoked_at IS NULL
      AND superseded_at IS NULL;

-- 3. Store-market evidence: strictly isolated by `store_id` so Store A & Store B never collide
CREATE UNIQUE INDEX IF NOT EXISTS uq_readiness_evidence_active_store_market
    ON readiness_evidence_records (store_id, country_code, domain_id, evidence_kind)
    WHERE readiness_scope = 'store_market'
      AND status = 'verified'
      AND revoked_at IS NULL
      AND superseded_at IS NULL;

-- 4. Platform release-governance evidence: unique active verified record per (domain_id, external_gate_id, evidence_kind)
CREATE UNIQUE INDEX IF NOT EXISTS uq_readiness_evidence_active_release_gov
    ON readiness_evidence_records (domain_id, COALESCE(external_gate_id, ''), evidence_kind)
    WHERE readiness_scope = 'platform_release_governance'
      AND status = 'verified'
      AND revoked_at IS NULL
      AND superseded_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_readiness_evidence_scope_domain
    ON readiness_evidence_records (readiness_scope, domain_id, country_code, status);

CREATE INDEX IF NOT EXISTS idx_readiness_evidence_store_scope
    ON readiness_evidence_records (store_id, country_code, status)
    WHERE store_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_readiness_evidence_expiry
    ON readiness_evidence_records (expires_at)
    WHERE status = 'verified' AND expires_at IS NOT NULL;

-- Prevent historical evidence deletion
CREATE OR REPLACE FUNCTION prevent_readiness_evidence_delete()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'READINESS_EVIDENCE_DELETE_PROHIBITED: historical readiness evidence cannot be deleted; revoke or supersede instead'
        USING ERRCODE = 'P0001';
END;
$$;

-- Validate INSERT on `readiness_evidence_records` (future verified_at, supersession scope/cycle/status)
CREATE OR REPLACE FUNCTION validate_readiness_evidence_insert()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    v_parent readiness_evidence_records%ROWTYPE;
    v_cycle_detected BOOLEAN;
BEGIN
    IF NEW.status = 'verified' AND NEW.verified_at > now() THEN
        RAISE EXCEPTION 'READINESS_EVIDENCE_FUTURE_VERIFIED_AT: verified_at=% cannot be in the future', NEW.verified_at
            USING ERRCODE = 'check_violation';
    END IF;

    IF NEW.supersedes_evidence_id IS NOT NULL THEN
        SELECT *
          INTO v_parent
          FROM readiness_evidence_records
         WHERE id = NEW.supersedes_evidence_id
         FOR SHARE;

        IF NOT FOUND THEN
            RAISE EXCEPTION 'READINESS_EVIDENCE_SUPERSESSION_PARENT_MISSING: supersedes_evidence_id=%', NEW.supersedes_evidence_id
                USING ERRCODE = 'foreign_key_violation';
        END IF;

        -- Parent MUST already be retired (`superseded`, `revoked`, `expired`, or `conditional`)
        -- so active-verified replacement always follows an explicit audited lifecycle transition.
        IF v_parent.status NOT IN ('superseded', 'revoked', 'expired', 'conditional') THEN
            RAISE EXCEPTION 'READINESS_EVIDENCE_PARENT_NOT_RETIRED: parent=% has status=%; transition parent to superseded/revoked/expired before inserting replacement',
                v_parent.id, v_parent.status
                USING ERRCODE = 'check_violation';
        END IF;

        -- Reject cross-scope, cross-store, cross-country, cross-domain, or cross-gate supersession
        IF v_parent.readiness_scope <> NEW.readiness_scope
           OR v_parent.store_id IS DISTINCT FROM NEW.store_id
           OR v_parent.country_code IS DISTINCT FROM NEW.country_code
           OR v_parent.domain_id <> NEW.domain_id
           OR v_parent.gate_id IS DISTINCT FROM NEW.gate_id
           OR v_parent.evidence_kind <> NEW.evidence_kind THEN
            RAISE EXCEPTION 'READINESS_EVIDENCE_SUPERSESSION_SCOPE_MISMATCH: parent=(%,%,%,%,%,%) new=(%,%,%,%,%,%)',
                v_parent.readiness_scope, v_parent.store_id, v_parent.country_code, v_parent.domain_id, v_parent.gate_id, v_parent.evidence_kind,
                NEW.readiness_scope, NEW.store_id, NEW.country_code, NEW.domain_id, NEW.gate_id, NEW.evidence_kind
                USING ERRCODE = 'check_violation';
        END IF;

        -- Reject forks explicitly (also enforced by uq_readiness_evidence_supersedes)
        IF EXISTS (
            SELECT 1
              FROM readiness_evidence_records s
             WHERE s.supersedes_evidence_id = NEW.supersedes_evidence_id
        ) THEN
            RAISE EXCEPTION 'READINESS_EVIDENCE_SUPERSESSION_FORK: evidence=% is already superseded', NEW.supersedes_evidence_id
                USING ERRCODE = 'unique_violation';
        END IF;

        -- Explicit anti-cycle walk
        WITH RECURSIVE chain(curr_id, depth) AS (
            SELECT v_parent.supersedes_evidence_id, 1
            UNION ALL
            SELECT p.supersedes_evidence_id, c.depth + 1
              FROM chain c
              JOIN readiness_evidence_records p ON p.id = c.curr_id
             WHERE c.curr_id IS NOT NULL
               AND c.depth < 100
        )
        SELECT EXISTS (SELECT 1 FROM chain WHERE curr_id = NEW.id)
          INTO v_cycle_detected;

        IF v_cycle_detected THEN
            RAISE EXCEPTION 'READINESS_EVIDENCE_SUPERSESSION_CYCLE: cycle detected for id=%', NEW.id
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

-- Enforce evidence identity/artifact immutability & strict lifecycle transitions on UPDATE
CREATE OR REPLACE FUNCTION enforce_readiness_evidence_lifecycle_and_immutability()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    -- 1. Identity, scope, reviewer, artifact metadata, and lineage are strictly IMMUTABLE
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.evidence_code IS DISTINCT FROM OLD.evidence_code
       OR NEW.readiness_scope IS DISTINCT FROM OLD.readiness_scope
       OR NEW.store_id IS DISTINCT FROM OLD.store_id
       OR NEW.domain_id IS DISTINCT FROM OLD.domain_id
       OR NEW.country_code IS DISTINCT FROM OLD.country_code
       OR NEW.gate_id IS DISTINCT FROM OLD.gate_id
       OR NEW.external_gate_id IS DISTINCT FROM OLD.external_gate_id
       OR NEW.evidence_kind IS DISTINCT FROM OLD.evidence_kind
       OR NEW.reviewer_role IS DISTINCT FROM OLD.reviewer_role
       OR NEW.reviewer_identifier IS DISTINCT FROM OLD.reviewer_identifier
       OR NEW.artifact_uri_or_ref IS DISTINCT FROM OLD.artifact_uri_or_ref
       OR NEW.artifact_sha256 IS DISTINCT FROM OLD.artifact_sha256
       OR NEW.supersedes_evidence_id IS DISTINCT FROM OLD.supersedes_evidence_id
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'READINESS_EVIDENCE_IDENTITY_IMMUTABLE: identity, scope, reviewer, artifact, and lineage fields cannot be mutated; supersede with a new record instead'
            USING ERRCODE = 'P0001';
    END IF;

    -- 2. verified_at cannot be modified once set; future verified_at is forbidden
    IF OLD.verified_at IS NOT NULL AND NEW.verified_at IS DISTINCT FROM OLD.verified_at THEN
        RAISE EXCEPTION 'READINESS_EVIDENCE_VERIFIED_AT_IMMUTABLE: verified_at cannot be modified once recorded'
            USING ERRCODE = 'P0001';
    END IF;

    IF NEW.status = 'verified' AND NEW.verified_at > now() THEN
        RAISE EXCEPTION 'READINESS_EVIDENCE_FUTURE_VERIFIED_AT: verified_at=% cannot be in the future', NEW.verified_at
            USING ERRCODE = 'check_violation';
    END IF;

    -- 3. Cannot extend expires_at on an already-verified record
    IF OLD.status = 'verified' AND OLD.expires_at IS NOT NULL AND NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
        IF NEW.expires_at IS NULL OR NEW.expires_at > OLD.expires_at THEN
            RAISE EXCEPTION 'READINESS_EVIDENCE_EXPIRY_EXTENSION_PROHIBITED: cannot extend expires_at on a verified record; supersede with fresh evidence instead'
                USING ERRCODE = 'P0001';
        END IF;
    END IF;

    -- 4. Validate lifecycle state transitions (terminal states cannot exit)
    IF OLD.status IN ('expired', 'revoked', 'rejected', 'superseded') THEN
        RAISE EXCEPTION 'READINESS_EVIDENCE_INVALID_TRANSITION: cannot transition out of terminal status=%', OLD.status
            USING ERRCODE = 'check_violation';
    END IF;

    IF OLD.status = NEW.status THEN
        RAISE EXCEPTION 'READINESS_EVIDENCE_NOOP_OR_INPLACE_MUTATION_PROHIBITED: status=% must transition via an explicit lifecycle state change', OLD.status
            USING ERRCODE = 'check_violation';
    END IF;

    IF OLD.status = 'pending' AND NEW.status NOT IN ('verified', 'conditional', 'rejected', 'revoked') THEN
        RAISE EXCEPTION 'READINESS_EVIDENCE_INVALID_TRANSITION: pending -> % is not permitted', NEW.status
            USING ERRCODE = 'check_violation';
    END IF;

    IF OLD.status = 'conditional' AND NEW.status NOT IN ('verified', 'expired', 'revoked', 'rejected', 'superseded') THEN
        RAISE EXCEPTION 'READINESS_EVIDENCE_INVALID_TRANSITION: conditional -> % is not permitted', NEW.status
            USING ERRCODE = 'check_violation';
    END IF;

    IF OLD.status = 'verified' AND NEW.status NOT IN ('expired', 'revoked', 'superseded') THEN
        RAISE EXCEPTION 'READINESS_EVIDENCE_INVALID_TRANSITION: verified -> % is not permitted', NEW.status
            USING ERRCODE = 'check_violation';
    END IF;

    IF NEW.status = 'revoked' AND NEW.revoked_at IS NULL THEN
        NEW.revoked_at := now();
    END IF;

    IF NEW.status = 'superseded' AND NEW.superseded_at IS NULL THEN
        NEW.superseded_at := now();
    END IF;

    NEW.updated_at := now();
    RETURN NEW;
END;
$$;

-- =============================================================================
-- 4. New Table 3: `readiness_evidence_audits` (Append-Only Lifecycle Audit Log)
-- =============================================================================
CREATE TABLE IF NOT EXISTS readiness_evidence_audits (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_kind TEXT NOT NULL CHECK (
        event_kind IN (
            'evidence_recorded',
            'evidence_verified',
            'evidence_conditional',
            'evidence_expired',
            'evidence_revoked',
            'evidence_rejected',
            'evidence_superseded',
            'approval_projected',
            'approval_recorded',
            'approval_superseded',
            'approval_revoked',
            'approval_expired',
            'country_promotion_attempted',
            'country_promotion_rejected',
            'country_promotion_succeeded'
        )
    ),
    evidence_id UUID NULL REFERENCES readiness_evidence_records(id) ON DELETE RESTRICT,
    owner_approval_id UUID NULL REFERENCES owner_approval_records(id) ON DELETE RESTRICT,
    store_id UUID NULL REFERENCES stores(id) ON DELETE CASCADE,
    country_code CHAR(2) NULL REFERENCES countries(code) ON DELETE RESTRICT,
    actor_type TEXT NOT NULL CHECK (
        actor_type IN (
            'system_migration',
            'platform_admin',
            'owner_governance_sync',
            'compliance_reviewer',
            'database_trigger',
            'synthetic_test_harness'
        )
    ),
    actor_ref TEXT NOT NULL CHECK (length(trim(actor_ref)) > 0),
    outcome TEXT NOT NULL CHECK (
        outcome IN (
            'recorded',
            'verified',
            'conditional',
            'expired',
            'revoked',
            'rejected',
            'superseded',
            'succeeded',
            'blocked'
        )
    ),
    reason_code TEXT NULL,
    correlation_id UUID NOT NULL,
    metadata_json JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(metadata_json) = 'object'),
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_readiness_audits_time
    ON readiness_evidence_audits (occurred_at DESC);

CREATE INDEX IF NOT EXISTS idx_readiness_audits_country
    ON readiness_evidence_audits (country_code, occurred_at DESC)
    WHERE country_code IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_readiness_audits_evidence
    ON readiness_evidence_audits (evidence_id, occurred_at DESC)
    WHERE evidence_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_readiness_audits_approval
    ON readiness_evidence_audits (owner_approval_id, occurred_at DESC)
    WHERE owner_approval_id IS NOT NULL;

-- Append-only immutability trigger on `readiness_evidence_audits`
CREATE OR REPLACE FUNCTION enforce_readiness_audit_append_only()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'READINESS_AUDIT_LOG_IMMUTABLE: % on readiness_evidence_audits is prohibited', TG_OP
        USING ERRCODE = 'P0001';
END;
$$;

-- Scope consistency & zero-PII / zero-secret metadata enforcement on audit INSERT
CREATE OR REPLACE FUNCTION validate_readiness_evidence_audit_insert()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    v_ev readiness_evidence_records%ROWTYPE;
    v_ap owner_approval_records%ROWTYPE;
    v_forbidden_key TEXT;
BEGIN
    -- 1. Reject PII or secret keys anywhere inside metadata_json
    WITH RECURSIVE walk(val) AS (
        SELECT NEW.metadata_json
        UNION ALL
        SELECT child
          FROM walk,
          LATERAL (
              SELECT value AS child FROM jsonb_each(walk.val) WHERE jsonb_typeof(walk.val) = 'object'
              UNION ALL
              SELECT elem AS child FROM jsonb_array_elements(walk.val) AS elem WHERE jsonb_typeof(walk.val) = 'array'
          ) sub
    )
    SELECT k
      INTO v_forbidden_key
      FROM walk,
      LATERAL jsonb_object_keys(walk.val) AS k
     WHERE jsonb_typeof(walk.val) = 'object'
       AND lower(k) IN (
           'email', 'customer_email', 'phone', 'phone_number', 'street', 'street_address',
           'address', 'recipient_name', 'customer_name', 'full_name', 'password',
           'password_hash', 'secret', 'client_secret', 'webhook_secret', 'token',
           'access_token', 'refresh_token', 'api_key', 'private_key', 'authorization',
           'cookie', 'ssn', 'passport', 'credit_card', 'card_number', 'cvv', 'iban'
       )
     LIMIT 1;

    IF v_forbidden_key IS NOT NULL THEN
        RAISE EXCEPTION 'READINESS_AUDIT_PII_OR_SECRET_FORBIDDEN: forbidden metadata key=%', v_forbidden_key
            USING ERRCODE = 'check_violation';
    END IF;

    -- 2. Enforce event-kind to referenced-record scope consistency
    IF NEW.event_kind LIKE 'evidence_%' THEN
        IF NEW.evidence_id IS NULL THEN
            RAISE EXCEPTION 'READINESS_AUDIT_SCOPE_MISMATCH: event_kind=% requires evidence_id', NEW.event_kind
                USING ERRCODE = 'check_violation';
        END IF;
        SELECT * INTO v_ev FROM readiness_evidence_records WHERE id = NEW.evidence_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'READINESS_AUDIT_EVIDENCE_MISSING: evidence_id=%', NEW.evidence_id
                USING ERRCODE = 'foreign_key_violation';
        END IF;
        IF NEW.country_code IS DISTINCT FROM v_ev.country_code
           OR NEW.store_id IS DISTINCT FROM v_ev.store_id THEN
            RAISE EXCEPTION 'READINESS_AUDIT_SCOPE_MISMATCH: audit scope (country=%, store=%) != evidence scope (country=%, store=%)',
                NEW.country_code, NEW.store_id, v_ev.country_code, v_ev.store_id
                USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.event_kind LIKE 'approval_%' THEN
        IF NEW.owner_approval_id IS NULL OR NEW.store_id IS NOT NULL THEN
            RAISE EXCEPTION 'READINESS_AUDIT_SCOPE_MISMATCH: event_kind=% requires owner_approval_id and store_id IS NULL', NEW.event_kind
                USING ERRCODE = 'check_violation';
        END IF;
        SELECT * INTO v_ap FROM owner_approval_records WHERE id = NEW.owner_approval_id;
        IF NOT FOUND THEN
            RAISE EXCEPTION 'READINESS_AUDIT_APPROVAL_MISSING: owner_approval_id=%', NEW.owner_approval_id
                USING ERRCODE = 'foreign_key_violation';
        END IF;
        IF NEW.country_code IS DISTINCT FROM v_ap.country_code THEN
            RAISE EXCEPTION 'READINESS_AUDIT_SCOPE_MISMATCH: audit country=% != approval country=%',
                NEW.country_code, v_ap.country_code
                USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.event_kind LIKE 'country_promotion_%' THEN
        IF NEW.country_code IS NULL OR NEW.store_id IS NOT NULL THEN
            RAISE EXCEPTION 'READINESS_AUDIT_SCOPE_MISMATCH: event_kind=% requires country_code and store_id IS NULL', NEW.event_kind
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.owner_approval_id IS NOT NULL THEN
            SELECT * INTO v_ap FROM owner_approval_records WHERE id = NEW.owner_approval_id;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'READINESS_AUDIT_APPROVAL_MISSING: owner_approval_id=%', NEW.owner_approval_id
                    USING ERRCODE = 'foreign_key_violation';
            END IF;
            IF v_ap.country_code IS NOT NULL AND v_ap.country_code <> NEW.country_code THEN
                RAISE EXCEPTION 'READINESS_AUDIT_SCOPE_MISMATCH: promotion country=% != approval country=%',
                    NEW.country_code, v_ap.country_code
                    USING ERRCODE = 'check_violation';
            END IF;
        END IF;
    END IF;

    RETURN NEW;
END;
$$;

-- Automatic same-transaction lifecycle audit triggers (never triggered by GET / SELECT)
CREATE OR REPLACE FUNCTION audit_owner_approval_insert()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    v_actor_type TEXT;
    v_actor_ref TEXT;
    v_corr_str TEXT;
    v_corr_id UUID;
    v_event_kind TEXT;
    v_outcome TEXT;
BEGIN
    v_actor_type := COALESCE(NULLIF(trim(current_setting('ferqora.audit_actor_type', true)), ''), 'database_trigger');
    v_actor_ref := COALESCE(NULLIF(trim(current_setting('ferqora.audit_actor_ref', true)), ''), 'pg_user:' || current_user);
    v_corr_str := NULLIF(trim(current_setting('ferqora.audit_correlation_id', true)), '');
    v_corr_id := COALESCE(v_corr_str::uuid, gen_random_uuid());

    IF v_actor_type = 'system_migration' OR NEW.event_kind = 'initial_state' THEN
        v_event_kind := 'approval_projected';
        v_outcome := 'recorded';
    ELSIF NEW.event_kind IN ('owner_direction_recorded', 'owner_approval_recorded') THEN
        v_event_kind := 'approval_recorded';
        v_outcome := 'recorded';
    ELSIF NEW.event_kind = 'superseded' THEN
        v_event_kind := 'approval_superseded';
        v_outcome := 'superseded';
    ELSIF NEW.event_kind = 'revoked' THEN
        v_event_kind := 'approval_revoked';
        v_outcome := 'revoked';
    ELSE
        v_event_kind := 'approval_expired';
        v_outcome := 'expired';
    END IF;

    INSERT INTO readiness_evidence_audits (
        event_kind,
        owner_approval_id,
        store_id,
        country_code,
        actor_type,
        actor_ref,
        outcome,
        reason_code,
        correlation_id,
        metadata_json
    ) VALUES (
        v_event_kind,
        NEW.id,
        NULL,
        NEW.country_code,
        v_actor_type,
        v_actor_ref,
        v_outcome,
        NEW.status,
        v_corr_id,
        jsonb_build_object(
            'decision_id', NEW.decision_id,
            'auth_id', NEW.auth_id,
            'scope_code', NEW.scope_code,
            'approval_event_kind', NEW.event_kind,
            'status', NEW.status,
            'supersedes_record_id', NEW.supersedes_record_id
        )
    );

    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION audit_readiness_evidence_lifecycle()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    v_actor_type TEXT;
    v_actor_ref TEXT;
    v_corr_str TEXT;
    v_corr_id UUID;
    v_event_kind TEXT;
    v_outcome TEXT;
    v_prev_status TEXT;
BEGIN
    v_actor_type := COALESCE(NULLIF(trim(current_setting('ferqora.audit_actor_type', true)), ''), 'database_trigger');
    v_actor_ref := COALESCE(NULLIF(trim(current_setting('ferqora.audit_actor_ref', true)), ''), 'pg_user:' || current_user);
    v_corr_str := NULLIF(trim(current_setting('ferqora.audit_correlation_id', true)), '');
    v_corr_id := COALESCE(v_corr_str::uuid, gen_random_uuid());

    IF TG_OP = 'INSERT' THEN
        v_prev_status := NULL;
        IF NEW.status = 'verified' THEN
            v_event_kind := 'evidence_verified';
            v_outcome := 'verified';
        ELSIF NEW.status = 'conditional' THEN
            v_event_kind := 'evidence_conditional';
            v_outcome := 'conditional';
        ELSIF NEW.status = 'revoked' THEN
            v_event_kind := 'evidence_revoked';
            v_outcome := 'revoked';
        ELSIF NEW.status = 'rejected' THEN
            v_event_kind := 'evidence_rejected';
            v_outcome := 'rejected';
        ELSIF NEW.status = 'expired' THEN
            v_event_kind := 'evidence_expired';
            v_outcome := 'expired';
        ELSIF NEW.status = 'superseded' THEN
            v_event_kind := 'evidence_superseded';
            v_outcome := 'superseded';
        ELSE
            v_event_kind := 'evidence_recorded';
            v_outcome := 'recorded';
        END IF;
    ELSE
        v_prev_status := OLD.status;
        IF NEW.status = 'verified' THEN
            v_event_kind := 'evidence_verified';
            v_outcome := 'verified';
        ELSIF NEW.status = 'conditional' THEN
            v_event_kind := 'evidence_conditional';
            v_outcome := 'conditional';
        ELSIF NEW.status = 'expired' THEN
            v_event_kind := 'evidence_expired';
            v_outcome := 'expired';
        ELSIF NEW.status = 'revoked' THEN
            v_event_kind := 'evidence_revoked';
            v_outcome := 'revoked';
        ELSIF NEW.status = 'rejected' THEN
            v_event_kind := 'evidence_rejected';
            v_outcome := 'rejected';
        ELSIF NEW.status = 'superseded' THEN
            v_event_kind := 'evidence_superseded';
            v_outcome := 'superseded';
        ELSE
            v_event_kind := 'evidence_recorded';
            v_outcome := 'recorded';
        END IF;
    END IF;

    INSERT INTO readiness_evidence_audits (
        event_kind,
        evidence_id,
        store_id,
        country_code,
        actor_type,
        actor_ref,
        outcome,
        reason_code,
        correlation_id,
        metadata_json
    ) VALUES (
        v_event_kind,
        NEW.id,
        NEW.store_id,
        NEW.country_code,
        v_actor_type,
        v_actor_ref,
        v_outcome,
        NEW.status,
        v_corr_id,
        jsonb_build_object(
            'evidence_code', NEW.evidence_code,
            'readiness_scope', NEW.readiness_scope,
            'domain_id', NEW.domain_id,
            'gate_id', NEW.gate_id,
            'evidence_kind', NEW.evidence_kind,
            'previous_status', v_prev_status,
            'new_status', NEW.status,
            'supersedes_evidence_id', NEW.supersedes_evidence_id
        )
    );

    RETURN NEW;
END;
$$;

-- =============================================================================
-- 5. Additive Backward-Compatible Foreign Keys on Existing Governance Tables
-- =============================================================================
-- Preserves 100% of existing v1..v17 commerce, customer, order, payment, and
-- financial rows; preserves `platform_country_readiness.gate_evidence_json`
-- solely as a legacy read-only compatibility projection.

ALTER TABLE platform_country_readiness
    ADD COLUMN IF NOT EXISTS owner_approval_id UUID NULL
        REFERENCES owner_approval_records(id) ON DELETE RESTRICT;

ALTER TABLE platform_country_readiness
    DROP CONSTRAINT IF EXISTS platform_country_supported_requires_approval,
    ADD CONSTRAINT platform_country_supported_requires_approval CHECK (
        readiness_state <> 'supported'
        OR (
            owner_approval_id IS NOT NULL
            AND owner_authorization_ref IS NOT NULL
            AND length(trim(owner_authorization_ref)) > 0
        )
    );

ALTER TABLE tax_jurisdiction_configs
    ADD COLUMN IF NOT EXISTS specialist_evidence_id UUID NULL
        REFERENCES readiness_evidence_records(id) ON DELETE RESTRICT,
    ADD COLUMN IF NOT EXISTS owner_approval_id UUID NULL
        REFERENCES owner_approval_records(id) ON DELETE RESTRICT;

ALTER TABLE tax_provider_configs
    ADD COLUMN IF NOT EXISTS specialist_evidence_id UUID NULL
        REFERENCES readiness_evidence_records(id) ON DELETE RESTRICT,
    ADD COLUMN IF NOT EXISTS owner_approval_id UUID NULL
        REFERENCES owner_approval_records(id) ON DELETE RESTRICT;

ALTER TABLE payment_provider_configs
    ADD COLUMN IF NOT EXISTS specialist_evidence_id UUID NULL
        REFERENCES readiness_evidence_records(id) ON DELETE RESTRICT,
    ADD COLUMN IF NOT EXISTS owner_approval_id UUID NULL
        REFERENCES owner_approval_records(id) ON DELETE RESTRICT;

ALTER TABLE privacy_data_region_policies
    ADD COLUMN IF NOT EXISTS specialist_evidence_id UUID NULL
        REFERENCES readiness_evidence_records(id) ON DELETE RESTRICT,
    ADD COLUMN IF NOT EXISTS owner_approval_id UUID NULL
        REFERENCES owner_approval_records(id) ON DELETE RESTRICT;

ALTER TABLE fx_provider_configs
    ADD COLUMN IF NOT EXISTS specialist_evidence_id UUID NULL
        REFERENCES readiness_evidence_records(id) ON DELETE RESTRICT,
    ADD COLUMN IF NOT EXISTS owner_approval_id UUID NULL
        REFERENCES owner_approval_records(id) ON DELETE RESTRICT;

-- =============================================================================
-- 6. Fail-Closed Country Promotion Trigger, Immutable country_code & Read-Only
--    Live Validity Helpers (Sections 2, 3, 4.4, 4.5, 4.6)
-- =============================================================================

-- Section 2 (R1): Prevent country_code reassignment on any existing platform_country_readiness row.
CREATE OR REPLACE FUNCTION enforce_platform_country_readiness_immutable_code()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.country_code IS DISTINCT FROM OLD.country_code THEN
        RAISE EXCEPTION 'PLATFORM_COUNTRY_READINESS_CODE_IMMUTABLE: country_code cannot be reassigned from % to %',
            OLD.country_code, NEW.country_code
            USING ERRCODE = 'P0001';
    END IF;
    RETURN NEW;
END;
$$;

-- Section 3 (R1): Canonical, deterministic authorization semantics shared by BOTH
-- the promotion trigger AND the real-time read-only validity evaluator.
-- Canonical action identifier: `platform_country_promote_supported`.
CREATE OR REPLACE FUNCTION is_owner_approval_authorized_for_country_promotion(
    p_approval_id UUID,
    p_country_code CHAR(2),
    p_at TIMESTAMPTZ DEFAULT now()
)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
AS $$
    SELECT EXISTS (
        SELECT 1
          FROM owner_approval_records oa
         WHERE oa.id = p_approval_id
           AND oa.decision_id = 'A6-B'
           AND oa.auth_id IS NULL
           AND oa.country_code = p_country_code
           AND oa.scope_code = 'platform_country_commercial_activation'
           AND oa.status = 'owner_approved'
           AND oa.approver_ref IS NOT NULL
           AND length(trim(oa.approver_ref)) > 0
           AND (oa.approved_on IS NOT NULL OR oa.approved_at IS NOT NULL)
           AND (oa.approved_at IS NULL OR oa.approved_at <= p_at)
           AND (oa.expires_at IS NULL OR oa.expires_at > p_at)
           AND oa.permitted_actions_json @> '["platform_country_promote_supported"]'::jsonb
           AND NOT (oa.prohibited_actions_json @> '["platform_country_promote_supported"]'::jsonb)
           AND NOT EXISTS (
               SELECT 1
                 FROM owner_approval_records s
                WHERE s.supersedes_record_id = oa.id
           )
    );
$$;

-- Section 4.4 & 4.5: Locks individual rows in deterministic order (NEVER uses
-- `FOR SHARE` on an aggregate query) under the unified governance xact lock.
CREATE OR REPLACE FUNCTION enforce_platform_country_supported_promotion()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    v_approval owner_approval_records%ROWTYPE;
    v_locked_evidence_ids UUID[];
    v_total_valid_rows INTEGER;
    v_distinct_valid_gates INTEGER;
BEGIN
    -- Belt-and-suspenders re-entrant acquisition of unified governance lock
    PERFORM pg_advisory_xact_lock(hashtextextended('ferqora_global_readiness_governance_v1', 0));

    -- 1. Require non-null owner approval FK and authorization ref
    IF NEW.owner_approval_id IS NULL
       OR NEW.owner_authorization_ref IS NULL
       OR length(trim(NEW.owner_authorization_ref)) = 0 THEN
        RAISE EXCEPTION 'COUNTRY_PROMOTION_MISSING_OWNER_APPROVAL: country=% requires owner_approval_id and owner_authorization_ref',
            NEW.country_code
            USING ERRCODE = 'check_violation';
    END IF;

    -- 2. Lock & reject if any active country-level platform hard block exists
    PERFORM id
      FROM platform_hard_blocks
     WHERE country_code = NEW.country_code
       AND subdivision_code IS NULL
       AND active = true
       AND effective_from <= now()
       AND (effective_until IS NULL OR effective_until > now())
     ORDER BY id ASC
     FOR SHARE;

    IF FOUND THEN
        RAISE EXCEPTION 'COUNTRY_PROMOTION_BLOCKED_BY_HARD_BLOCK: country=% has an active platform_hard_blocks entry',
            NEW.country_code
            USING ERRCODE = 'check_violation';
    END IF;

    -- 3. Lock & verify exact country-scoped, non-expired, non-superseded A6-B owner approval
    --    carrying explicit canonical action `platform_country_promote_supported`
    SELECT *
      INTO v_approval
      FROM owner_approval_records
     WHERE id = NEW.owner_approval_id
     FOR SHARE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'COUNTRY_PROMOTION_APPROVAL_NOT_FOUND: owner_approval_id=%', NEW.owner_approval_id
            USING ERRCODE = 'foreign_key_violation';
    END IF;

    IF v_approval.decision_id <> 'A6-B'
       OR v_approval.auth_id IS NOT NULL
       OR v_approval.country_code IS DISTINCT FROM NEW.country_code
       OR v_approval.scope_code <> 'platform_country_commercial_activation'
       OR v_approval.status <> 'owner_approved'
       OR v_approval.approver_ref IS NULL
       OR length(trim(v_approval.approver_ref)) = 0
       OR (v_approval.approved_on IS NULL AND v_approval.approved_at IS NULL)
       OR (v_approval.approved_at IS NOT NULL AND v_approval.approved_at > now())
       OR (v_approval.expires_at IS NOT NULL AND v_approval.expires_at <= now()) THEN
        RAISE EXCEPTION 'COUNTRY_PROMOTION_INVALID_OWNER_APPROVAL: country=% approval_id=% (decision=%, auth=%, country=%, scope=%, status=%) is not an active country-bound A6-B approval',
            NEW.country_code, v_approval.id, v_approval.decision_id, v_approval.auth_id, v_approval.country_code, v_approval.scope_code, v_approval.status
            USING ERRCODE = 'check_violation';
    END IF;

    IF v_approval.prohibited_actions_json @> '["platform_country_promote_supported"]'::jsonb THEN
        RAISE EXCEPTION 'COUNTRY_PROMOTION_ACTION_PROHIBITED: approval_id=% explicitly prohibits platform_country_promote_supported',
            v_approval.id
            USING ERRCODE = 'check_violation';
    END IF;

    IF NOT (v_approval.permitted_actions_json @> '["platform_country_promote_supported"]'::jsonb) THEN
        RAISE EXCEPTION 'COUNTRY_PROMOTION_ACTION_NOT_PERMITTED: approval_id=% permitted_actions_json does not include canonical action platform_country_promote_supported',
            v_approval.id
            USING ERRCODE = 'check_violation';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM owner_approval_records s
         WHERE s.supersedes_record_id = v_approval.id
    ) THEN
        RAISE EXCEPTION 'COUNTRY_PROMOTION_APPROVAL_SUPERSEDED_OR_REVOKED: approval_id=% is no longer current',
            v_approval.id
            USING ERRCODE = 'check_violation';
    END IF;

    IF NOT is_owner_approval_authorized_for_country_promotion(v_approval.id, NEW.country_code, now()) THEN
        RAISE EXCEPTION 'COUNTRY_PROMOTION_AUTHORIZATION_CHECK_FAILED: country=% approval_id=%',
            NEW.country_code, v_approval.id
            USING ERRCODE = 'check_violation';
    END IF;

    -- 4. Lock candidate evidence rows individually in deterministic `id ASC` order (NO aggregate FOR SHARE)
    SELECT ARRAY(
        SELECT e.id
          FROM readiness_evidence_records e
         WHERE e.readiness_scope = 'platform_country'
           AND e.store_id IS NULL
           AND e.country_code = NEW.country_code
           AND e.gate_id IS NOT NULL
           AND e.status = 'verified'
           AND e.revoked_at IS NULL
           AND e.superseded_at IS NULL
           AND e.verified_at IS NOT NULL
           AND e.verified_at <= now()
           AND e.expires_at IS NOT NULL
           AND e.expires_at > now()
           AND e.artifact_sha256 IS NOT NULL
         ORDER BY e.id ASC
         FOR SHARE
    ) INTO v_locked_evidence_ids;

    -- 5. Compute exact 7-gate cardinality from the locked rows (rejecting superseded/missing/duplicate gates)
    SELECT COUNT(*)::integer, COUNT(DISTINCT e.gate_id)::integer
      INTO v_total_valid_rows, v_distinct_valid_gates
      FROM readiness_evidence_records e
     WHERE e.id = ANY(COALESCE(v_locked_evidence_ids, ARRAY[]::uuid[]))
       AND NOT EXISTS (
           SELECT 1
             FROM readiness_evidence_records s
            WHERE s.supersedes_evidence_id = e.id
       );

    IF v_distinct_valid_gates <> 7 OR v_total_valid_rows <> 7 THEN
        RAISE EXCEPTION 'COUNTRY_PROMOTION_INCOMPLETE_EVIDENCE: country=% has % distinct verified unexpired gates (% rows); exact 7 required',
            NEW.country_code, v_distinct_valid_gates, v_total_valid_rows
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END;
$$;

-- Same-transaction promotion audit trigger
CREATE OR REPLACE FUNCTION audit_platform_country_supported_promotion()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    v_actor_type TEXT;
    v_actor_ref TEXT;
    v_corr_str TEXT;
    v_corr_id UUID;
BEGIN
    v_actor_type := COALESCE(NULLIF(trim(current_setting('ferqora.audit_actor_type', true)), ''), 'database_trigger');
    v_actor_ref := COALESCE(NULLIF(trim(current_setting('ferqora.audit_actor_ref', true)), ''), 'pg_user:' || current_user);
    v_corr_str := NULLIF(trim(current_setting('ferqora.audit_correlation_id', true)), '');
    v_corr_id := COALESCE(v_corr_str::uuid, gen_random_uuid());

    INSERT INTO readiness_evidence_audits (
        event_kind,
        owner_approval_id,
        store_id,
        country_code,
        actor_type,
        actor_ref,
        outcome,
        reason_code,
        correlation_id,
        metadata_json
    ) VALUES (
        'country_promotion_succeeded',
        NEW.owner_approval_id,
        NULL,
        NEW.country_code,
        v_actor_type,
        v_actor_ref,
        'succeeded',
        'PROMOTED_WITH_SEVEN_VERIFIED_GATES_AND_A6B_APPROVAL',
        v_corr_id,
        jsonb_build_object(
            'policy_version', NEW.policy_version,
            'policy_source', NEW.policy_source,
            'owner_authorization_ref', NEW.owner_authorization_ref
        )
    );

    RETURN NEW;
END;
$$;

-- Section 4.6 & R1 Section 3: Pure read-only STABLE SQL evaluator contract sharing
-- the exact same A6-B canonical action authorization semantics as the promotion trigger.
CREATE OR REPLACE FUNCTION is_platform_country_evidence_currently_valid(
    p_country_code CHAR(2),
    p_at TIMESTAMPTZ DEFAULT now()
)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
AS $$
    SELECT EXISTS (
        SELECT 1
          FROM platform_country_readiness pcr
         WHERE pcr.country_code = p_country_code
           AND pcr.readiness_state = 'supported'
           AND pcr.owner_approval_id IS NOT NULL
           AND pcr.owner_authorization_ref IS NOT NULL
           AND length(trim(pcr.owner_authorization_ref)) > 0
           AND is_owner_approval_authorized_for_country_promotion(
               pcr.owner_approval_id,
               p_country_code,
               p_at
           )
           AND NOT EXISTS (
               SELECT 1
                 FROM platform_hard_blocks phb
                WHERE phb.country_code = p_country_code
                  AND phb.subdivision_code IS NULL
                  AND phb.active = true
                  AND phb.effective_from <= p_at
                  AND (phb.effective_until IS NULL OR phb.effective_until > p_at)
           )
           AND (
               SELECT COUNT(DISTINCT e.gate_id) = 7 AND COUNT(*) = 7
                 FROM readiness_evidence_records e
                WHERE e.readiness_scope = 'platform_country'
                  AND e.store_id IS NULL
                  AND e.country_code = p_country_code
                  AND e.gate_id IS NOT NULL
                  AND e.status = 'verified'
                  AND e.revoked_at IS NULL
                  AND e.superseded_at IS NULL
                  AND e.verified_at IS NOT NULL
                  AND e.verified_at <= p_at
                  AND e.expires_at IS NOT NULL
                  AND e.expires_at > p_at
                  AND e.artifact_sha256 IS NOT NULL
                  AND NOT EXISTS (
                      SELECT 1
                        FROM readiness_evidence_records s
                       WHERE s.supersedes_evidence_id = e.id
                  )
           )
    );
$$;

-- =============================================================================
-- 7. Attach All Governance Lock, Immutability, Validation & Audit Triggers
-- =============================================================================

-- 7a. Unified BEFORE STATEMENT governance advisory lock on all 4 governance tables
DROP TRIGGER IF EXISTS trg_00_lock_platform_country_readiness ON platform_country_readiness;
CREATE TRIGGER trg_00_lock_platform_country_readiness
    BEFORE INSERT OR UPDATE OR DELETE ON platform_country_readiness
    FOR EACH STATEMENT
    EXECUTE FUNCTION acquire_global_readiness_governance_xact_lock();

DROP TRIGGER IF EXISTS trg_00_lock_platform_hard_blocks ON platform_hard_blocks;
CREATE TRIGGER trg_00_lock_platform_hard_blocks
    BEFORE INSERT OR UPDATE OR DELETE ON platform_hard_blocks
    FOR EACH STATEMENT
    EXECUTE FUNCTION acquire_global_readiness_governance_xact_lock();

DROP TRIGGER IF EXISTS trg_00_lock_readiness_evidence_records ON readiness_evidence_records;
CREATE TRIGGER trg_00_lock_readiness_evidence_records
    BEFORE INSERT OR UPDATE OR DELETE ON readiness_evidence_records
    FOR EACH STATEMENT
    EXECUTE FUNCTION acquire_global_readiness_governance_xact_lock();

DROP TRIGGER IF EXISTS trg_00_lock_owner_approval_records ON owner_approval_records;
CREATE TRIGGER trg_00_lock_owner_approval_records
    BEFORE INSERT OR UPDATE OR DELETE ON owner_approval_records
    FOR EACH STATEMENT
    EXECUTE FUNCTION acquire_global_readiness_governance_xact_lock();

-- 7b. `owner_approval_records` immutability, insert validation & audit triggers
DROP TRIGGER IF EXISTS trg_owner_approval_append_only ON owner_approval_records;
CREATE TRIGGER trg_owner_approval_append_only
    BEFORE UPDATE OR DELETE ON owner_approval_records
    FOR EACH ROW
    EXECUTE FUNCTION enforce_owner_approval_append_only();

DROP TRIGGER IF EXISTS trg_owner_approval_validate_insert ON owner_approval_records;
CREATE TRIGGER trg_owner_approval_validate_insert
    BEFORE INSERT ON owner_approval_records
    FOR EACH ROW
    EXECUTE FUNCTION validate_owner_approval_insert();

DROP TRIGGER IF EXISTS trg_owner_approval_audit_insert ON owner_approval_records;
CREATE TRIGGER trg_owner_approval_audit_insert
    AFTER INSERT ON owner_approval_records
    FOR EACH ROW
    EXECUTE FUNCTION audit_owner_approval_insert();

-- 7c. `readiness_evidence_records` immutability, lifecycle, insert validation & audit triggers
DROP TRIGGER IF EXISTS trg_readiness_evidence_no_delete ON readiness_evidence_records;
CREATE TRIGGER trg_readiness_evidence_no_delete
    BEFORE DELETE ON readiness_evidence_records
    FOR EACH ROW
    EXECUTE FUNCTION prevent_readiness_evidence_delete();

DROP TRIGGER IF EXISTS trg_readiness_evidence_validate_insert ON readiness_evidence_records;
CREATE TRIGGER trg_readiness_evidence_validate_insert
    BEFORE INSERT ON readiness_evidence_records
    FOR EACH ROW
    EXECUTE FUNCTION validate_readiness_evidence_insert();

DROP TRIGGER IF EXISTS trg_readiness_evidence_lifecycle_update ON readiness_evidence_records;
CREATE TRIGGER trg_readiness_evidence_lifecycle_update
    BEFORE UPDATE ON readiness_evidence_records
    FOR EACH ROW
    EXECUTE FUNCTION enforce_readiness_evidence_lifecycle_and_immutability();

DROP TRIGGER IF EXISTS trg_readiness_evidence_audit_lifecycle ON readiness_evidence_records;
CREATE TRIGGER trg_readiness_evidence_audit_lifecycle
    AFTER INSERT OR UPDATE ON readiness_evidence_records
    FOR EACH ROW
    EXECUTE FUNCTION audit_readiness_evidence_lifecycle();

-- 7d. `readiness_evidence_audits` append-only & validation triggers
DROP TRIGGER IF EXISTS trg_readiness_audit_append_only ON readiness_evidence_audits;
CREATE TRIGGER trg_readiness_audit_append_only
    BEFORE UPDATE OR DELETE ON readiness_evidence_audits
    FOR EACH ROW
    EXECUTE FUNCTION enforce_readiness_audit_append_only();

DROP TRIGGER IF EXISTS trg_readiness_audit_validate_insert ON readiness_evidence_audits;
CREATE TRIGGER trg_readiness_audit_validate_insert
    BEFORE INSERT ON readiness_evidence_audits
    FOR EACH ROW
    EXECUTE FUNCTION validate_readiness_evidence_audit_insert();

-- 7e. `platform_country_readiness` immutable country_code + full-row fail-closed promotion & audit triggers
DROP TRIGGER IF EXISTS trg_01_platform_country_immutable_code ON platform_country_readiness;
CREATE TRIGGER trg_01_platform_country_immutable_code
    BEFORE UPDATE ON platform_country_readiness
    FOR EACH ROW
    EXECUTE FUNCTION enforce_platform_country_readiness_immutable_code();

DROP TRIGGER IF EXISTS trg_platform_country_enforce_supported ON platform_country_readiness;
CREATE TRIGGER trg_platform_country_enforce_supported
    BEFORE INSERT OR UPDATE
    ON platform_country_readiness
    FOR EACH ROW
    WHEN (NEW.readiness_state = 'supported')
    EXECUTE FUNCTION enforce_platform_country_supported_promotion();

DROP TRIGGER IF EXISTS trg_platform_country_audit_supported ON platform_country_readiness;
CREATE TRIGGER trg_platform_country_audit_supported
    AFTER INSERT OR UPDATE OF readiness_state, owner_approval_id, owner_authorization_ref
    ON platform_country_readiness
    FOR EACH ROW
    WHEN (NEW.readiness_state = 'supported')
    EXECUTE FUNCTION audit_platform_country_supported_promotion();

-- =============================================================================
-- 8. Factual Owner Approval Baseline Projection Seeds (A3..A7 & AUTH-01..09)
-- =============================================================================
-- Exact offline-verified provenance against the 5 repository decision documents.
-- Date-only approvals (`A4 Option A`: 2026-11-26; `A6-A`: 2026-11-23) preserve
-- exact date-only precision via `approved_on DATE` with `approved_at = NULL`.
-- All pending and `not_authorized` records keep `approver_ref = NULL`.
-- ZERO countries activated; ZERO verified country gates seeded; ZERO synthetic
-- sanctions or provider rows seeded.

SELECT
    set_config('ferqora.audit_actor_type', 'system_migration', true),
    set_config('ferqora.audit_actor_ref', 'migration:0018_phase5_global_readiness_evidence_ledger', true),
    set_config('ferqora.audit_correlation_id', '00000018-0000-4000-8000-000000000000', true);

INSERT INTO owner_approval_records (
    id, decision_id, auth_id, country_code, scope_code, event_kind, status,
    permitted_actions_json, prohibited_actions_json,
    approver_ref, approved_on, approved_at, expires_at,
    source_doc_path, source_commit_sha, source_doc_sha256, supersedes_record_id
) VALUES
    -- A3: Production RPO/RTO Targets (pending owner approval)
    (
        '00000018-0000-4000-8000-000000000001'::uuid,
        'A3', NULL, NULL, 'production_rpo_rto_targets',
        'initial_state', 'pending_owner_approval',
        '[]'::jsonb,
        '["claim_production_sla_compliance", "public_beta_launch"]'::jsonb,
        NULL, NULL, NULL, NULL,
        'reports/phase-5/P5-11D-owner-decision-register.md',
        'fee6428fa66d9f492ffed6d98a8f1faeb100e0cb',
        '2cddf136b297c7b037921e07131a52e075e50802838f6e899beaf89857edb21b',
        NULL
    ),
    -- A4 Option A: GitHub Governance Strategy Only (owner_approved on 2026-11-26, date-only precision)
    (
        '00000018-0000-4000-8000-000000000002'::uuid,
        'A4', NULL, NULL, 'github_governance_strategy_option_a',
        'owner_approval_recorded', 'owner_approved',
        '["keep_private_github_free_strategy_only"]'::jsonb,
        '["git_push", "github_settings_mutation", "github_plan_upgrade", "public_dev_repo", "org_creation_or_transfer", "oidc_keyless_release_signing", "rekor_public_transparency_disclosure", "github_release_publication", "oci_container_publication", "auth_01_to_auth_09"]'::jsonb,
        'repository_owner:duongtm69', DATE '2026-11-26', NULL, NULL,
        'reports/phase-5/P5-13B-A4-owner-approval.md',
        '1799ed94606148b9fab3d448b4442f28d87db09c',
        'aa514e60c706b6997cd3abb3cd98f591bdb8aff4de5c088a3d54ddb6a62e0bf6',
        NULL
    ),
    -- A5-A: OIDC Keyless Release Signing (pending owner approval)
    (
        '00000018-0000-4000-8000-000000000003'::uuid,
        'A5-A', NULL, NULL, 'oidc_keyless_release_signing',
        'initial_state', 'pending_owner_approval',
        '[]'::jsonb,
        '["oidc_token_minting", "fulcio_certificate_issuance", "cosign_signing", "rekor_public_publication", "github_release_publication", "oci_container_publication"]'::jsonb,
        NULL, NULL, NULL, NULL,
        'reports/phase-5/P5-11D-owner-decision-register.md',
        'fee6428fa66d9f492ffed6d98a8f1faeb100e0cb',
        '2cddf136b297c7b037921e07131a52e075e50802838f6e899beaf89857edb21b',
        NULL
    ),
    -- A5-B: Rekor Public Transparency Disclosure (pending owner approval)
    (
        '00000018-0000-4000-8000-000000000004'::uuid,
        'A5-B', NULL, NULL, 'rekor_public_transparency_disclosure',
        'initial_state', 'pending_owner_approval',
        '[]'::jsonb,
        '["rekor_tlog_upload", "ct_public_disclosure", "github_release_publication", "oci_container_publication"]'::jsonb,
        NULL, NULL, NULL, NULL,
        'reports/phase-5/P5-11D-owner-decision-register.md',
        'fee6428fa66d9f492ffed6d98a8f1faeb100e0cb',
        '2cddf136b297c7b037921e07131a52e075e50802838f6e899beaf89857edb21b',
        NULL
    ),
    -- A6-A: Global-First Product Strategy (owner_direction_confirmed on 2026-11-23, date-only precision)
    (
        '00000018-0000-4000-8000-000000000005'::uuid,
        'A6-A', NULL, NULL, 'global_first_product_strategy',
        'owner_direction_recorded', 'owner_direction_confirmed',
        '["global_first_engineering_architecture", "worldwide_oss_positioning"]'::jsonb,
        '["platform_country_commercial_activation", "stripe_live_mode_activation", "tax_legal_ip_specialist_engagement", "oidc_signing_execution", "rekor_public_publication", "public_beta_launch"]'::jsonb,
        'repository_owner:duongtm69', DATE '2026-11-23', NULL, NULL,
        'reports/phase-5/P5-11D-A1-global-first-strategy-decision.md',
        '6463226a857ae4d9ff248db902134e1b8c8debbf',
        'fa8ada8680ec804e5799595519b321713149c5ef2ab225dc2f759fd58015f921',
        NULL
    ),
    -- A6-B: Platform Country Commercial Activation Baseline (pending_country_readiness, 0 countries)
    (
        '00000018-0000-4000-8000-000000000006'::uuid,
        'A6-B', NULL, NULL, 'platform_country_commercial_activation',
        'initial_state', 'pending_country_readiness',
        '[]'::jsonb,
        '["mark_any_country_supported_without_7_gates_and_country_a6b_approval"]'::jsonb,
        NULL, NULL, NULL, NULL,
        'reports/phase-5/P5-11D-A1-country-readiness-framework.md',
        '6463226a857ae4d9ff248db902134e1b8c8debbf',
        '3034aba1f1b3035a4bc8b8fd19217c179a5de87841762c4ff7382134d5ba2464',
        NULL
    ),
    -- A7: Stripe Live Mode Activation (pending owner approval)
    (
        '00000018-0000-4000-8000-000000000007'::uuid,
        'A7', NULL, NULL, 'stripe_live_mode_activation',
        'initial_state', 'pending_owner_approval',
        '[]'::jsonb,
        '["stripe_live_key_provisioning", "stripe_live_api_calls", "real_charges_or_payouts"]'::jsonb,
        NULL, NULL, NULL, NULL,
        'reports/phase-5/P5-11D-owner-decision-register.md',
        'fee6428fa66d9f492ffed6d98a8f1faeb100e0cb',
        '2cddf136b297c7b037921e07131a52e075e50802838f6e899beaf89857edb21b',
        NULL
    ),
    -- AUTH-01 through AUTH-09: Exact verbatim NOT_AUTHORIZED boundaries
    (
        '00000018-0000-4000-8000-000000000008'::uuid,
        'A4', 'AUTH-01', NULL, 'github_settings_mutation',
        'initial_state', 'not_authorized',
        '[]'::jsonb,
        '["github_ruleset_mutation", "github_environment_mutation", "github_secret_mutation", "github_visibility_mutation", "github_billing_mutation"]'::jsonb,
        NULL, NULL, NULL, NULL,
        'reports/phase-5/P5-11D-authorization-boundaries.md',
        '73855d56cb0938b9b44fcd42c607fc3e60d40f0f',
        'ae66cfadc250437794da04754c15015ba8be07112742d66ab8947fca6e0712d9',
        NULL
    ),
    (
        '00000018-0000-4000-8000-000000000009'::uuid,
        'A5-A', 'AUTH-02', NULL, 'oidc_signing_execution',
        'initial_state', 'not_authorized',
        '[]'::jsonb,
        '["live_oidc_token_issuance", "fulcio_signing", "cosign_signing_execution"]'::jsonb,
        NULL, NULL, NULL, NULL,
        'reports/phase-5/P5-11D-authorization-boundaries.md',
        '73855d56cb0938b9b44fcd42c607fc3e60d40f0f',
        'ae66cfadc250437794da04754c15015ba8be07112742d66ab8947fca6e0712d9',
        NULL
    ),
    (
        '00000018-0000-4000-8000-000000000010'::uuid,
        'A5-B', 'AUTH-03', NULL, 'rekor_public_publication',
        'initial_state', 'not_authorized',
        '[]'::jsonb,
        '["rekor_public_log_submission", "ct_public_disclosure"]'::jsonb,
        NULL, NULL, NULL, NULL,
        'reports/phase-5/P5-11D-authorization-boundaries.md',
        '73855d56cb0938b9b44fcd42c607fc3e60d40f0f',
        'ae66cfadc250437794da04754c15015ba8be07112742d66ab8947fca6e0712d9',
        NULL
    ),
    (
        '00000018-0000-4000-8000-000000000011'::uuid,
        'EXT-SIGNING-01', 'AUTH-04', NULL, 'github_release_publication',
        'initial_state', 'not_authorized',
        '[]'::jsonb,
        '["github_release_creation", "github_release_asset_publication"]'::jsonb,
        NULL, NULL, NULL, NULL,
        'reports/phase-5/P5-11D-authorization-boundaries.md',
        '73855d56cb0938b9b44fcd42c607fc3e60d40f0f',
        'ae66cfadc250437794da04754c15015ba8be07112742d66ab8947fca6e0712d9',
        NULL
    ),
    (
        '00000018-0000-4000-8000-000000000012'::uuid,
        'EXT-SIGNING-01', 'AUTH-05', NULL, 'oci_container_publication',
        'initial_state', 'not_authorized',
        '[]'::jsonb,
        '["ghcr_push", "docker_hub_push", "oci_registry_publication"]'::jsonb,
        NULL, NULL, NULL, NULL,
        'reports/phase-5/P5-11D-authorization-boundaries.md',
        '73855d56cb0938b9b44fcd42c607fc3e60d40f0f',
        'ae66cfadc250437794da04754c15015ba8be07112742d66ab8947fca6e0712d9',
        NULL
    ),
    (
        '00000018-0000-4000-8000-000000000013'::uuid,
        'A7', 'AUTH-06', NULL, 'stripe_live_credentials_and_api',
        'initial_state', 'not_authorized',
        '[]'::jsonb,
        '["stripe_live_credential_provisioning", "stripe_live_api_execution"]'::jsonb,
        NULL, NULL, NULL, NULL,
        'reports/phase-5/P5-11D-authorization-boundaries.md',
        '73855d56cb0938b9b44fcd42c607fc3e60d40f0f',
        'ae66cfadc250437794da04754c15015ba8be07112742d66ab8947fca6e0712d9',
        NULL
    ),
    (
        '00000018-0000-4000-8000-000000000014'::uuid,
        'A6-B', 'AUTH-07', NULL, 'tax_legal_ip_specialist_engagement',
        'initial_state', 'not_authorized',
        '[]'::jsonb,
        '["external_tax_specialist_contracting", "external_legal_counsel_contracting", "external_ip_specialist_contracting"]'::jsonb,
        NULL, NULL, NULL, NULL,
        'reports/phase-5/P5-11D-authorization-boundaries.md',
        '73855d56cb0938b9b44fcd42c607fc3e60d40f0f',
        'ae66cfadc250437794da04754c15015ba8be07112742d66ab8947fca6e0712d9',
        NULL
    ),
    (
        '00000018-0000-4000-8000-000000000015'::uuid,
        'EXT-PENTEST-01', 'AUTH-08', NULL, 'independent_pentest_engagement',
        'initial_state', 'not_authorized',
        '[]'::jsonb,
        '["external_pentest_vendor_engagement", "intrusive_security_testing"]'::jsonb,
        NULL, NULL, NULL, NULL,
        'reports/phase-5/P5-11D-authorization-boundaries.md',
        '73855d56cb0938b9b44fcd42c607fc3e60d40f0f',
        'ae66cfadc250437794da04754c15015ba8be07112742d66ab8947fca6e0712d9',
        NULL
    ),
    (
        '00000018-0000-4000-8000-000000000016'::uuid,
        'PUBLIC_BETA', 'AUTH-09', NULL, 'public_beta_launch',
        'initial_state', 'not_authorized',
        '[]'::jsonb,
        '["public_beta_merchant_onboarding", "commercial_public_beta_launch"]'::jsonb,
        NULL, NULL, NULL, NULL,
        'reports/phase-5/P5-11D-authorization-boundaries.md',
        '73855d56cb0938b9b44fcd42c607fc3e60d40f0f',
        'ae66cfadc250437794da04754c15015ba8be07112742d66ab8947fca6e0712d9',
        NULL
    )
ON CONFLICT (id) DO NOTHING;

-- =============================================================================
-- 9. Least-Privilege Governance Role Separation (P5-12G-01-R1 Section 4)
-- =============================================================================
-- Creates two non-superuser NOLOGIN group roles (idempotent on shared PG16 clusters):
--   - `ferqora_runtime_role`: Runtime API/Worker privilege set. Can SELECT
--     `owner_approval_records` and `schema_version`, but CANNOT INSERT, UPDATE,
--     DELETE, or TRUNCATE `owner_approval_records` or `schema_version`, and CANNOT
--     UPDATE/DELETE `readiness_evidence_audits` or DELETE `readiness_evidence_records`.
--   - `ferqora_owner_projection_role`: Narrowly scoped controlled offline projection
--     role permitted to append verified owner decision rows & audit events.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role') THEN
        CREATE ROLE ferqora_runtime_role NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_owner_projection_role') THEN
        CREATE ROLE ferqora_owner_projection_role NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
    END IF;
END
$$;

REVOKE ALL ON TABLE owner_approval_records FROM PUBLIC;
REVOKE ALL ON TABLE readiness_evidence_records FROM PUBLIC;
REVOKE ALL ON TABLE readiness_evidence_audits FROM PUBLIC;

GRANT USAGE ON SCHEMA public TO ferqora_runtime_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO ferqora_runtime_role;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO ferqora_runtime_role;

-- Runtime role MUST NEVER write to owner_approval_records or schema_version
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE owner_approval_records FROM ferqora_runtime_role;
GRANT SELECT ON TABLE owner_approval_records TO ferqora_runtime_role;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE schema_version FROM ferqora_runtime_role;
GRANT SELECT ON TABLE schema_version TO ferqora_runtime_role;
-- Runtime role MUST NEVER mutate/delete append-only audit logs or delete evidence
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE readiness_evidence_audits FROM ferqora_runtime_role;
REVOKE DELETE, TRUNCATE ON TABLE readiness_evidence_records FROM ferqora_runtime_role;
GRANT EXECUTE ON FUNCTION is_platform_country_evidence_currently_valid(CHAR(2), TIMESTAMPTZ) TO ferqora_runtime_role;
GRANT EXECUTE ON FUNCTION is_owner_approval_authorized_for_country_promotion(UUID, CHAR(2), TIMESTAMPTZ) TO ferqora_runtime_role;

-- Controlled offline owner-decision projection role
GRANT USAGE ON SCHEMA public TO ferqora_owner_projection_role;
GRANT SELECT, INSERT ON TABLE owner_approval_records TO ferqora_owner_projection_role;
GRANT SELECT, INSERT ON TABLE readiness_evidence_audits TO ferqora_owner_projection_role;
GRANT SELECT ON TABLE countries, platform_country_readiness TO ferqora_owner_projection_role;

-- =============================================================================
-- 10. Register Schema Version 18
--     Exact SHA-256 of "0018_phase5_global_readiness_evidence_ledger_v1"
-- =============================================================================
INSERT INTO schema_version (version, name, checksum_sha256)
VALUES (
    18,
    '0018_phase5_global_readiness_evidence_ledger',
    'b6915f6602f6290ca6df9443bad4e9a9a5e63b99468b96f03a8c4f64c5a51d2c'
)
ON CONFLICT (version) DO NOTHING;

COMMIT;
