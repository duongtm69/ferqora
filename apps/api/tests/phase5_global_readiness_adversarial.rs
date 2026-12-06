//! FERQORA P5-12G-05 — Targeted Cross-Domain Adversarial Verification Suite.
//!
//! Closes genuine adversarial verification gaps identified during the P5-12G-05 audit
//! without duplicating P5-12G-01/02/03/04 tests:
//! 1. `is_platform_admin = true` WITHOUT `audit.read` -> denied (`403`) on all 6 platform routes.
//! 2. `is_platform_admin = true` WITHOUT `store.manage` -> denied (`403`) on all 6 platform routes.
//! 3. `is_platform_admin = true` WITH BOTH `audit.read` & `store.manage` (`SystemRole::Owner`)
//!    but `sessions.mfa_verified = false` -> denied (`403 MFA_VERIFICATION_REQUIRED`) on all 6 routes.
//! 4. Forged frontend/identity headers (`X-Is-Platform-Admin`, `X-Store-Id`, `X-Role-Slug`)
//!    cannot bypass backend RBAC or StoreMarket tenant isolation.
//! 5. Server-side release governance posture derivation reacts strictly to qualifying persisted
//!    evidence and fails closed on expired, revoked, or superseded `platform_release_governance`
//!    evidence records (and still cannot yield `READY` without `AUTH-01..09`).
//!
//! Always uses disposable isolated PostgreSQL 16 databases and drops them on completion
//! (NEVER drops, resets, truncates, or mutates persistent `ferqora_test`).

use std::{collections::HashMap, env, sync::Arc};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
    Router,
};
use chrono::Utc;
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_foundation::{CurrencyCode, MigrationRunner, RequestId, StoreId};
use ferqora_identity::{
    base32_decode, compute_totp_for_step, sha256_token_hex, PgIdentityRepository,
    ProvisionStaffUserInput, SystemRole,
};
use ferqora_store::PgStoreRepository;
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use tower::ServiceExt;
use uuid::Uuid;

const TEST_MASTER_KEY: &str = "master_key_with_at_least_32_characters_entropy_ok!";

const ALL_SIX_READINESS_ROUTES: [&str; 6] = [
    "/api/v1/admin/readiness/overview",
    "/api/v1/admin/readiness/countries/US",
    "/api/v1/admin/readiness/matrix",
    "/api/v1/admin/readiness/evidence",
    "/api/v1/admin/readiness/approvals",
    "/api/v1/admin/readiness/audits",
];

fn base_db_url() -> String {
    env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test".to_string()
    })
}

fn admin_db_url(base: &str) -> String {
    let (prefix, _) = base
        .rsplit_once('/')
        .expect("DATABASE_URL must contain /dbname");
    format!("{prefix}/postgres")
}

async fn create_isolated_app(prefix_name: &str) -> (String, PgPool, Router) {
    let base = base_db_url();
    let suffix = &Uuid::new_v4().simple().to_string()[..10];
    let db_name = format!("{prefix_name}_{suffix}");
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_db_url(&base))
        .await
        .expect("connect postgres admin db");
    sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
        .execute(&admin_pool)
        .await
        .expect("create isolated db");
    admin_pool.close().await;

    let (url_prefix, _) = base.rsplit_once('/').unwrap();
    let iso_url = format!("{url_prefix}/{db_name}");
    let mut cfg_map = HashMap::new();
    cfg_map.insert("FERQORA_ENV".to_string(), "test".to_string());
    cfg_map.insert("DATABASE_URL".to_string(), iso_url);
    cfg_map.insert(
        "FERQORA_MASTER_KEY".to_string(),
        TEST_MASTER_KEY.to_string(),
    );
    cfg_map.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "session_secret_with_at_least_32_characters_ok!".to_string(),
    );
    let cfg = ApiConfig::from_map(&cfg_map).expect("valid test ApiConfig");
    let pool = cfg
        .db_pool_config()
        .connect_pool()
        .await
        .expect("connect isolated db");
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("apply v1..v18 migrations");

    let state = ApiAppState {
        pool: pool.clone(),
        config: Arc::new(cfg),
    };
    let router = build_api_router(state);
    (db_name, pool, router)
}

async fn drop_isolated_db(db_name: &str, pool: PgPool) {
    pool.close().await;
    let base = base_db_url();
    let admin = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_db_url(&base))
        .await
        .expect("connect postgres admin db for cleanup");
    let _ = sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
    )
    .bind(db_name)
    .execute(&admin)
    .await;
    let _ = sqlx::query(&format!(r#"DROP DATABASE IF EXISTS "{db_name}""#))
        .execute(&admin)
        .await;
    admin.close().await;
}

async fn json_body(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    if bytes.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(&bytes).expect("JSON response")
}

fn totp_now(secret_b32: &str) -> String {
    let secret = base32_decode(secret_b32).expect("valid base32 secret");
    let step = Utc::now().timestamp().div_euclid(30);
    compute_totp_for_step(&secret, step).expect("compute totp")
}

async fn login_staff_with_mfa(
    pool: &PgPool,
    app: &Router,
    store_id: StoreId,
    email: &str,
    role: SystemRole,
    is_platform_admin: bool,
) -> (String, Uuid) {
    let password = "StaffSecurePassword!2026";
    let provisioned = PgIdentityRepository::provision_staff_user(
        pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        RequestId::new(),
        &ProvisionStaffUserInput {
            store_id,
            email: email.to_string(),
            full_name: format!("Adversarial {role:?}"),
            password: password.to_string(),
            role,
            status: "active".to_string(),
            email_verified: true,
            mfa_enforced: true,
            enroll_totp: true,
            membership_active: true,
            is_platform_admin,
            legacy_v1_iterations: None,
        },
    )
    .await
    .expect("provision staff user");

    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "email": email,
                        "password": password,
                        "store_id": store_id.as_uuid()
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let challenge = json_body(login_resp).await["mfa_challenge_token"]
        .as_str()
        .unwrap()
        .to_string();

    let code = totp_now(provisioned.totp_secret_base32.as_deref().unwrap());
    let mfa_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/mfa/verify")
                .header("authorization", format!("Bearer {challenge}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({ "totp_code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mfa_resp.status(), StatusCode::OK);
    let access_token = json_body(mfa_resp).await["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    (access_token, provisioned.user_id.as_uuid())
}

async fn get_json(
    app: &Router,
    uri: &str,
    bearer: &str,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header("authorization", format!("Bearer {bearer}"));
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let body = json_body(resp).await;
    (status, body)
}

/// Verifies exact 4-condition conjunction (`is_platform_admin && mfa_verified && audit.read && store.manage`)
/// at the authoritative Rust/Axum boundary, plus forged frontend/tenant header resistance.
#[tokio::test]
async fn p5_12g_05_adversarial_platform_admin_partial_permissions_unverified_mfa_and_forged_headers(
) {
    let (db_name, pool, app) = create_isolated_app("fq_p512g05_adv1").await;

    let (store_a, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        "p512g05-store-a",
        "Adv Store A",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let (store_b, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        "p512g05-store-b",
        "Adv Store B",
        CurrencyCode::EUR,
    )
    .await
    .unwrap();

    // Case 1: Platform Admin (`is_platform_admin = true`) missing `store.manage` (StoreAdmin has audit.read, no store.manage)
    let (plat_no_store_manage_tok, _) = login_staff_with_mfa(
        &pool,
        &app,
        store_a,
        "plat-no-store-manage@ferqora.app",
        SystemRole::StoreAdmin,
        true,
    )
    .await;

    // Case 2: Platform Admin (`is_platform_admin = true`) missing `audit.read` (CatalogManager has neither, then grant store.manage ONLY)
    let (plat_no_audit_read_tok, plat_no_audit_uid) = login_staff_with_mfa(
        &pool,
        &app,
        store_a,
        "plat-no-audit-read@ferqora.app",
        SystemRole::CatalogManager,
        true,
    )
    .await;
    sqlx::query(
        r#"
        INSERT INTO role_permissions (role_id, permission_scope)
        SELECT sm.role_id, 'store.manage'
          FROM staff_memberships sm
         WHERE sm.user_id = $1 AND sm.store_id = $2
        ON CONFLICT DO NOTHING
        "#,
    )
    .bind(plat_no_audit_uid)
    .bind(store_a.as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    // Case 3: Platform Admin (`is_platform_admin = true`) with BOTH `audit.read` & `store.manage` (Owner)
    //         but `sessions.mfa_verified = false`
    let (plat_unverified_mfa_tok, _) = login_staff_with_mfa(
        &pool,
        &app,
        store_a,
        "plat-unverified-mfa@ferqora.app",
        SystemRole::Owner,
        true,
    )
    .await;
    let tok_hash = sha256_token_hex(&plat_unverified_mfa_tok);
    sqlx::query("UPDATE sessions SET mfa_verified = false WHERE token_sha256 = $1")
        .bind(&tok_hash)
        .execute(&pool)
        .await
        .unwrap();

    // Case 4: Non-platform Owner (`is_platform_admin = false`) sending forged identity & tenant headers
    let (non_plat_owner_tok, _) = login_staff_with_mfa(
        &pool,
        &app,
        store_a,
        "non-plat-owner@ferqora.app",
        SystemRole::Owner,
        false,
    )
    .await;

    // Case 5: Full valid Platform Admin (`is_platform_admin = true`, `mfa_verified = true`, `audit.read` + `store.manage`)
    let (valid_plat_tok, _) = login_staff_with_mfa(
        &pool,
        &app,
        store_a,
        "valid-plat-owner@ferqora.app",
        SystemRole::Owner,
        true,
    )
    .await;

    let forged_headers = [
        ("x-is-platform-admin", "true"),
        ("x-ferqora-platform-admin", "true"),
        ("x-role-slug", "owner"),
        ("x-mfa-verified", "true"),
        ("x-store-id", &store_b.as_uuid().to_string()),
    ];

    // Verify all 6 platform routes reject Cases 1, 2, 3, and 4 with 403
    for route in ALL_SIX_READINESS_ROUTES {
        let (st1, b1) = get_json(&app, route, &plat_no_store_manage_tok, &forged_headers).await;
        assert_eq!(st1, StatusCode::FORBIDDEN, "no store.manage on {route}");
        assert_eq!(b1["code"], json!("PLATFORM_GOVERNANCE_READ_REQUIRED"));

        let (st2, b2) = get_json(&app, route, &plat_no_audit_read_tok, &forged_headers).await;
        assert_eq!(st2, StatusCode::FORBIDDEN, "no audit.read on {route}");
        assert_eq!(b2["code"], json!("INSUFFICIENT_PERMISSION_SCOPE"));

        let (st3, b3) = get_json(&app, route, &plat_unverified_mfa_tok, &forged_headers).await;
        assert_eq!(st3, StatusCode::FORBIDDEN, "unverified MFA on {route}");
        assert_eq!(b3["code"], json!("MFA_VERIFICATION_REQUIRED"));

        let (st4, b4) = get_json(&app, route, &non_plat_owner_tok, &forged_headers).await;
        assert_eq!(st4, StatusCode::FORBIDDEN, "forged headers on {route}");
        assert_eq!(b4["code"], json!("PLATFORM_GOVERNANCE_READ_REQUIRED"));

        let (st5, _) = get_json(&app, route, &valid_plat_tok, &[]).await;
        assert_eq!(st5, StatusCode::OK, "valid platform admin on {route}");
    }

    // Forged X-Store-Id header on StoreMarket route MUST NOT override principal.store_id()
    let (sm_st, sm_body) = get_json(
        &app,
        "/api/v1/admin/readiness/countries/US?scope=store_market",
        &non_plat_owner_tok,
        &[("x-store-id", &store_b.as_uuid().to_string())],
    )
    .await;
    assert_eq!(sm_st, StatusCode::OK);
    assert_eq!(
        sm_body["evaluation"]["scope"]["store_id"],
        json!(store_a.as_uuid())
    );

    drop_isolated_db(&db_name, pool).await;
}

/// Verifies server-side release governance posture derivation strictly respects status,
/// expiration, revocation, and supersession — and NEVER makes release actions `READY`
/// without independent owner approvals (`AUTH-01..09`).
#[tokio::test]
async fn p5_12g_05_adversarial_server_side_release_posture_lifecycle_fail_closed() {
    let (db_name, pool, app) = create_isolated_app("fq_p512g05_adv2").await;

    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        "p512g05-rel-store",
        "Release Posture Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let (platform_tok, _) = login_staff_with_mfa(
        &pool,
        &app,
        store_id,
        "plat-release-adv@ferqora.app",
        SystemRole::Owner,
        true,
    )
    .await;

    let sha_a = "1111111111111111111111111111111111111111111111111111111111111111";

    // 1. Insert EXPIRED branch protection, REVOKED env protection, and SUPERSEDED unquarantine evidence
    //    All 3 MUST fail closed!
    sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, domain_id, external_gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at
        ) VALUES (
            'EV-REL-BP-EXPIRED', 'platform_release_governance', 'domain_11_release_governance',
            'GITHUB-BRANCH-PROTECTION', 'release_governance_evidence', 'verified',
            'platform_operations_owner', 'ops-1', 'artifact://rel/bp-expired', $1,
            now() - interval '30 days', now() - interval '1 hour'
        )
        "#,
    )
    .bind(sha_a)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, domain_id, external_gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at, revoked_at
        ) VALUES (
            'EV-REL-ENV-REVOKED', 'platform_release_governance', 'domain_11_release_governance',
            'GITHUB-ENV-PROTECTION', 'release_governance_evidence', 'revoked',
            'platform_operations_owner', 'ops-1', 'artifact://rel/env-revoked', $1,
            now() - interval '10 days', now() + interval '60 days', now() - interval '10 minutes'
        )
        "#,
    )
    .bind(sha_a)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, domain_id, external_gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at, superseded_at
        ) VALUES (
            'EV-REL-UNQ-SUPERSEDED', 'platform_release_governance', 'domain_11_release_governance',
            'RELEASE-WORKFLOW-UNQUARANTINED', 'release_governance_evidence', 'superseded',
            'platform_operations_owner', 'ops-1', 'artifact://rel/unq-superseded', $1,
            now() - interval '10 days', now() + interval '60 days', now() - interval '5 minutes'
        )
        "#,
    )
    .bind(sha_a)
    .execute(&pool)
    .await
    .unwrap();

    let (st1, ov1) = get_json(&app, "/api/v1/admin/readiness/overview", &platform_tok, &[]).await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(
        ov1["release_governance"]["has_server_side_branch_protection"],
        json!(false),
        "expired branch protection evidence MUST fail closed"
    );
    assert_eq!(
        ov1["release_governance"]["has_server_side_env_protection"],
        json!(false),
        "revoked env protection evidence MUST fail closed"
    );
    assert_eq!(
        ov1["release_governance"]["release_workflow_quarantined"],
        json!(true),
        "superseded unquarantine evidence MUST fail closed"
    );

    // 2. Now supersede expired branch protection with a current verified record in isolated DB:
    //    posture reflects ONLY that verified control, while ALL 6 release actions remain non-READY
    //    because AUTH-01..09 remain NOT_AUTHORIZED.
    sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, domain_id, external_gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at
        ) VALUES (
            'EV-REL-ENV-CURRENT', 'platform_release_governance', 'domain_11_release_governance',
            'GITHUB-ENV-PROTECTION', 'release_governance_evidence', 'verified',
            'platform_operations_owner', 'ops-2', 'artifact://rel/env-current', $1,
            now() - interval '1 hour', now() + interval '90 days'
        )
        "#,
    )
    .bind(sha_a)
    .execute(&pool)
    .await
    .unwrap();

    let (st2, ov2) = get_json(&app, "/api/v1/admin/readiness/overview", &platform_tok, &[]).await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(
        ov2["release_governance"]["has_server_side_branch_protection"],
        json!(false)
    );
    assert_eq!(
        ov2["release_governance"]["has_server_side_env_protection"],
        json!(true)
    );
    assert_eq!(
        ov2["release_governance"]["release_workflow_quarantined"],
        json!(true)
    );
    for act in ov2["release_governance"]["actions"].as_array().unwrap() {
        assert_ne!(
            act["overall_status"],
            json!("READY"),
            "no release action may become READY without owner authorization"
        );
    }

    drop_isolated_db(&db_name, pool).await;
}
