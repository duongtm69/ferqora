//! Test-only synthetic disposable-DB readiness fixtures (`P5-12G-01`).
//!
//! Migration `0018` enforces fail-closed 7-gate evidence + country-bound `A6-B` owner approval
//! via PostgreSQL triggers with ZERO bypasses. Legacy commerce integration tests running against
//! isolated disposable test databases use this helper to seed valid synthetic 7-gate + `A6-B`
//! test fixtures so they exercise the real PostgreSQL enforcement trigger cleanly.
//!
//! NEVER represents real country activation (`COUNTRIES_MARKED_SUPPORTED` remains `0` in all
//! production migrations).

use sqlx::PgPool;
use uuid::Uuid;

pub const SEVEN_SYNTHETIC_GATES: [(&str, &str, &str); 7] = [
    (
        "sanctions_and_export_clearance",
        "domain_02_country_sanctions",
        "independent_sanctions_counsel",
    ),
    (
        "tax_and_invoicing_clearance",
        "domain_04_tax_invoicing",
        "independent_tax_advisor",
    ),
    (
        "privacy_consumer_law_and_legal_clearance",
        "domain_07_privacy_data_governance",
        "independent_legal_counsel",
    ),
    (
        "currency_and_precision_verification",
        "domain_06_currency_settlement",
        "platform_engineering_verifier",
    ),
    (
        "payment_rail_availability",
        "domain_08_payment_rails",
        "payment_rail_verifier",
    ),
    (
        "shipping_address_and_localization_baseline",
        "domain_05_shipping_localization",
        "platform_engineering_verifier",
    ),
    (
        "security_and_operational_readiness",
        "domain_10_security_operations",
        "independent_pentest_provider",
    ),
];

/// Seeds 7 distinct synthetic verified gate evidence records + 1 synthetic `A6-B` owner approval
/// record and promotes each listed country in an isolated disposable test DB through the REAL
/// Migration `0018` PostgreSQL trigger.
#[allow(dead_code)]
pub async fn promote_synthetic_test_countries(
    pool: &PgPool,
    countries: &[&str],
    policy_source: &str,
) {
    let mut tx = pool
        .begin()
        .await
        .expect("begin synthetic readiness fixture tx");

    sqlx::query(
        "SELECT set_config('ferqora.audit_actor_type', 'synthetic_test_harness', true), \
                set_config('ferqora.audit_actor_ref', $1, true), \
                set_config('ferqora.audit_correlation_id', $2, true)",
    )
    .bind(policy_source)
    .bind(Uuid::new_v4().to_string())
    .execute(&mut *tx)
    .await
    .expect("set synthetic audit session context");

    for &cc in countries {
        let already_valid: (bool,) =
            sqlx::query_as("SELECT is_platform_country_evidence_currently_valid($1, now())")
                .bind(cc)
                .fetch_one(&mut *tx)
                .await
                .expect("check synthetic readiness validity");
        if already_valid.0 {
            continue;
        }

        let approval_id = Uuid::new_v4();
        let auth_ref = format!("synthetic-test-a6b-{cc}-{}", approval_id.simple());
        sqlx::query(
            r#"
            INSERT INTO owner_approval_records (
                id, decision_id, auth_id, country_code, scope_code, event_kind, status,
                permitted_actions_json, prohibited_actions_json,
                approver_ref, approved_on, approved_at, expires_at,
                source_doc_path, source_commit_sha, source_doc_sha256
            ) VALUES (
                $1, 'A6-B', NULL, $2, 'platform_country_commercial_activation',
                'owner_approval_recorded', 'owner_approved',
                '["platform_country_promote_supported", "synthetic_disposable_db_test_only"]'::jsonb,
                '["production_commercial_activation"]'::jsonb,
                'synthetic_test_harness:disposable_db_only',
                (now() AT TIME ZONE 'UTC')::date,
                NULL,
                now() + interval '180 days',
                'tests/synthetic_disposable_db_fixture.md',
                '0000000000000000000000000000000000000000',
                '0000000000000000000000000000000000000000000000000000000000000000'
            )
            "#,
        )
        .bind(approval_id)
        .bind(cc)
        .execute(&mut *tx)
        .await
        .expect("insert synthetic test A6-B approval");

        for (idx, (gate_id, domain_id, reviewer_role)) in SEVEN_SYNTHETIC_GATES.iter().enumerate() {
            let ev_id = Uuid::new_v4();
            let ev_code = format!("SYNTH-{cc}-G{}-{}", idx + 1, ev_id.simple());
            let digest = format!("{:064x}", idx + 1);
            sqlx::query(
                r#"
                INSERT INTO readiness_evidence_records (
                    id, evidence_code, readiness_scope, store_id, domain_id, country_code,
                    gate_id, external_gate_id, evidence_kind, status,
                    reviewer_role, reviewer_identifier, artifact_uri_or_ref, artifact_sha256,
                    verified_at, expires_at
                ) VALUES (
                    $1, $2, 'platform_country', NULL, $3, $4,
                    $5, NULL, 'country_promotion_gate', 'verified',
                    $6, 'synthetic_test_fixture_reviewer',
                    'synthetic://disposable-test-db/gate-evidence', $7,
                    now() - interval '1 minute',
                    now() + interval '180 days'
                )
                "#,
            )
            .bind(ev_id)
            .bind(&ev_code)
            .bind(*domain_id)
            .bind(cc)
            .bind(*gate_id)
            .bind(*reviewer_role)
            .bind(&digest)
            .execute(&mut *tx)
            .await
            .expect("insert synthetic test gate evidence");
        }

        sqlx::query(
            r#"
            UPDATE platform_country_readiness
               SET readiness_state = 'supported',
                   owner_approval_id = $1,
                   owner_authorization_ref = $2,
                   policy_source = $3,
                   updated_at = now()
             WHERE country_code = $4
            "#,
        )
        .bind(approval_id)
        .bind(&auth_ref)
        .bind(policy_source)
        .bind(cc)
        .execute(&mut *tx)
        .await
        .expect("promote synthetic test country via real 0018 trigger");
    }

    tx.commit()
        .await
        .expect("commit synthetic readiness fixture tx");
}
