"""Disposable E2E test-DB synthetic readiness fixture SQL helper (`P5-12G-01`).

Migration `0018` enforces 7-gate verified evidence + country-bound `A6-B` owner approval
via PostgreSQL triggers with ZERO bypasses. Isolated E2E drills use this helper to seed
valid synthetic fixtures in their disposable container DBs without weakening production SQL.
"""

from typing import Iterable


def synthetic_supported_countries_sql(
    countries: Iterable[str],
    policy_source: str = "synthetic_e2e_drill_fixture_only",
) -> str:
    country_list = ", ".join(f"'{c.strip().upper()}'" for c in countries)
    return f"""
DO $syn$
DECLARE
    v_cc CHAR(2);
    v_ap_id UUID;
    v_gate RECORD;
BEGIN
    PERFORM set_config('ferqora.audit_actor_type', 'synthetic_test_harness', true);
    PERFORM set_config('ferqora.audit_actor_ref', '{policy_source}', true);
    PERFORM set_config('ferqora.audit_correlation_id', gen_random_uuid()::text, true);

    FOR v_cc IN SELECT unnest(ARRAY[{country_list}]::char(2)[]) LOOP
        IF is_platform_country_evidence_currently_valid(v_cc, now()) THEN
            CONTINUE;
        END IF;

        v_ap_id := gen_random_uuid();
        INSERT INTO owner_approval_records (
            id, decision_id, auth_id, country_code, scope_code, event_kind, status,
            permitted_actions_json, prohibited_actions_json,
            approver_ref, approved_on, approved_at, expires_at,
            source_doc_path, source_commit_sha, source_doc_sha256
        ) VALUES (
            v_ap_id, 'A6-B', NULL, v_cc, 'platform_country_commercial_activation',
            'owner_approval_recorded', 'owner_approved',
            '["platform_country_promote_supported", "synthetic_e2e_disposable_db_only"]'::jsonb,
            '["production_commercial_activation"]'::jsonb,
            'synthetic_test_harness:e2e_disposable_db',
            (now() AT TIME ZONE 'UTC')::date,
            NULL,
            now() + interval '180 days',
            'tests/e2e/readiness_fixture.py',
            '0000000000000000000000000000000000000000',
            '0000000000000000000000000000000000000000000000000000000000000000'
        );

        FOR v_gate IN
            SELECT * FROM (VALUES
                ('sanctions_and_export_clearance', 'domain_02_country_sanctions', 'independent_sanctions_counsel', 1),
                ('tax_and_invoicing_clearance', 'domain_04_tax_invoicing', 'independent_tax_advisor', 2),
                ('privacy_consumer_law_and_legal_clearance', 'domain_07_privacy_data_governance', 'independent_legal_counsel', 3),
                ('currency_and_precision_verification', 'domain_06_currency_settlement', 'platform_engineering_verifier', 4),
                ('payment_rail_availability', 'domain_08_payment_rails', 'payment_rail_verifier', 5),
                ('shipping_address_and_localization_baseline', 'domain_05_shipping_localization', 'platform_engineering_verifier', 6),
                ('security_and_operational_readiness', 'domain_10_security_operations', 'independent_pentest_provider', 7)
            ) AS g(gate_id, domain_id, reviewer_role, ord)
        LOOP
            INSERT INTO readiness_evidence_records (
                id, evidence_code, readiness_scope, store_id, domain_id, country_code,
                gate_id, external_gate_id, evidence_kind, status,
                reviewer_role, reviewer_identifier, artifact_uri_or_ref, artifact_sha256,
                verified_at, expires_at
            ) VALUES (
                gen_random_uuid(),
                'SYNTH-E2E-' || trim(v_cc) || '-G' || v_gate.ord || '-' || replace(gen_random_uuid()::text, '-', ''),
                'platform_country', NULL, v_gate.domain_id, v_cc,
                v_gate.gate_id, NULL, 'country_promotion_gate', 'verified',
                v_gate.reviewer_role, 'synthetic_e2e_fixture_reviewer',
                'synthetic://e2e-disposable-db/gate-evidence',
                lpad(v_gate.ord::text, 64, '0'),
                now() - interval '1 minute',
                now() + interval '180 days'
            );
        END LOOP;

        UPDATE platform_country_readiness
           SET readiness_state = 'supported',
               owner_approval_id = v_ap_id,
               owner_authorization_ref = 'synthetic-e2e-a6b-' || trim(v_cc),
               policy_source = '{policy_source}',
               updated_at = now()
         WHERE country_code = v_cc;
    END LOOP;
END $syn$;
""".strip()
