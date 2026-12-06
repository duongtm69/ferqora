//! FERQORA P5-12G-03 — Read-Only Global Market Readiness API Security, RBAC,
//! Tenant Isolation & Integration Test Suite (Real PostgreSQL 16 + Production Axum Router).
//!
//! Uses isolated disposable PostgreSQL 16 databases per test (never pollutes `ferqora_test`).
//! Covers all mandatory P5-12G-03 security, RBAC, tenant-isolation, validation, read-only,
//! non-activation, non-conflation, and secret/PII-redaction invariants.

use std::{collections::HashMap, env, sync::Arc};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
    Router,
};
use chrono::{Duration, Utc};
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_foundation::{CurrencyCode, MigrationRunner, RequestId, StoreId};
use ferqora_identity::{
    base32_decode, compute_totp_for_step, PgIdentityRepository, ProvisionStaffUserInput, SystemRole,
};
use ferqora_store::PgStoreRepository;
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use tower::ServiceExt;
use uuid::Uuid;

const TEST_MASTER_KEY: &str = "master_key_with_at_least_32_characters_entropy_ok!";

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
    cfg_map.insert("DATABASE_URL".to_string(), iso_url.clone());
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
    serde_json::from_slice(&bytes).unwrap_or_else(|_| {
        panic!(
            "Expected JSON response, got: {}",
            String::from_utf8_lossy(&bytes)
        )
    })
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
) -> (String, String) {
    let password = "StaffSecurePassword!2026";
    let provisioned = PgIdentityRepository::provision_staff_user(
        pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        RequestId::new(),
        &ProvisionStaffUserInput {
            store_id,
            email: email.to_string(),
            full_name: format!("Test {role:?}"),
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
    let login_json = json_body(login_resp).await;
    let challenge = login_json["mfa_challenge_token"]
        .as_str()
        .expect("mfa_challenge_token")
        .to_string();

    let code = totp_now(
        provisioned
            .totp_secret_base32
            .as_deref()
            .expect("totp secret"),
    );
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
    let mfa_json = json_body(mfa_resp).await;
    let access_token = mfa_json["access_token"]
        .as_str()
        .expect("access_token")
        .to_string();
    (access_token, challenge)
}

async fn get_json(
    app: &Router,
    uri: &str,
    bearer: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(Method::GET).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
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

async fn governance_ledger_snapshot(pool: &PgPool) -> (i64, i64, i64, i64, String) {
    let (ev_cnt, aud_cnt, ap_cnt, sup_cnt): (i64, i64, i64, i64) = sqlx::query_as(
        r#"
        SELECT
            (SELECT COUNT(*) FROM readiness_evidence_records),
            (SELECT COUNT(*) FROM readiness_evidence_audits),
            (SELECT COUNT(*) FROM owner_approval_records),
            (SELECT COUNT(*) FROM platform_country_readiness WHERE readiness_state = 'supported')
        "#,
    )
    .fetch_one(pool)
    .await
    .expect("count governance tables");

    let (digest,): (String,) = sqlx::query_as(
        r#"
        SELECT md5(
            COALESCE((SELECT string_agg(id::text || ':' || status || ':' || COALESCE(revoked_at::text,'') || ':' || COALESCE(superseded_at::text,''), '|' ORDER BY id) FROM readiness_evidence_records), '')
            || '||' ||
            COALESCE((SELECT string_agg(id::text || ':' || event_kind || ':' || outcome, '|' ORDER BY id) FROM readiness_evidence_audits), '')
            || '||' ||
            COALESCE((SELECT string_agg(id::text || ':' || decision_id || ':' || status, '|' ORDER BY id) FROM owner_approval_records), '')
            || '||' ||
            COALESCE((SELECT string_agg(trim(country_code) || ':' || readiness_state, '|' ORDER BY country_code) FROM platform_country_readiness), '')
        )
        "#,
    )
    .fetch_one(pool)
    .await
    .expect("digest governance tables");

    (ev_cnt, aud_cnt, ap_cnt, sup_cnt, digest)
}

// =============================================================================
// TEST 1: Authorized Platform Governance Access, Baseline Non-Activation,
//         Approvals Non-Conflation, Matrix Pagination, Posture Trust Boundary,
//         Zero DB Writes Across All 6 GET Endpoints
// =============================================================================
#[tokio::test]
async fn p5_12g_03_platform_governance_endpoints_baseline_pagination_posture_and_zero_writes() {
    let (db_name, pool, app) = create_isolated_app("fq_p512g03_plat").await;

    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        "p512g03-platform-store",
        "P5-12G-03 Platform Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let (platform_tok, _challenge) = login_staff_with_mfa(
        &pool,
        &app,
        store_id,
        "platform-owner@ferqora.app",
        SystemRole::Owner,
        true,
    )
    .await;

    // 0. Additive /admin/auth/me is_platform_admin flag reflects authoritative DB value
    let (me_st, me_body) = get_json(&app, "/api/v1/admin/auth/me", Some(&platform_tok), &[]).await;
    assert_eq!(me_st, StatusCode::OK);
    assert_eq!(me_body["is_platform_admin"], json!(true));
    assert_eq!(me_body["mfa_verified"], json!(true));

    let snap_before = governance_ledger_snapshot(&pool).await;

    // 1. Overview (plus spoofed release posture headers that MUST be ignored)
    let (st, overview) = get_json(
        &app,
        "/api/v1/admin/readiness/overview",
        Some(&platform_tok),
        &[
            ("x-release-workflow-quarantined", "false"),
            ("x-branch-protection", "true"),
            ("x-env-protection", "true"),
            ("x-override-readiness", "READY"),
        ],
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(overview["contract_version"], json!("p5-12g-03.v1"));
    assert_eq!(overview["read_only_projection"], json!(true));
    assert_eq!(overview["commercial_authorization_granted"], json!(false));
    assert_eq!(
        overview["country_summary"]["total_active_countries"],
        json!(249)
    );
    assert_eq!(
        overview["country_summary"]["stored_supported_count"],
        json!(0)
    );
    assert_eq!(
        overview["country_summary"]["evaluated_status_counts"]["ready"],
        json!(0)
    );
    assert_eq!(overview["domain_summaries"].as_array().unwrap().len(), 11);
    assert_eq!(overview["scope_coverage"].as_array().unwrap().len(), 3);
    assert_eq!(
        overview["non_activation_indicators"]["countries_marked_supported"],
        json!(0)
    );
    assert_eq!(
        overview["non_activation_indicators"]["commercial_activation_permitted"],
        json!(false)
    );
    // Server-derived Release Governance Posture MUST stay quarantined / fail-closed
    assert_eq!(
        overview["release_governance"]["posture_source"],
        json!("server_side_verified_state")
    );
    assert_eq!(
        overview["release_governance"]["has_server_side_branch_protection"],
        json!(false)
    );
    assert_eq!(
        overview["release_governance"]["has_server_side_env_protection"],
        json!(false)
    );
    assert_eq!(
        overview["release_governance"]["release_workflow_quarantined"],
        json!(true)
    );
    let release_actions = overview["release_governance"]["actions"]
        .as_array()
        .unwrap();
    assert_eq!(release_actions.len(), 6);
    for act in release_actions {
        assert_ne!(act["overall_status"], json!("READY"));
        assert_eq!(act["commercial_authorization_granted"], json!(false));
    }

    // 2. Client-supplied release posture query params MUST be rejected with 400
    for spoof_uri in [
        "/api/v1/admin/readiness/overview?has_server_side_branch_protection=true",
        "/api/v1/admin/readiness/overview?has_server_side_env_protection=true",
        "/api/v1/admin/readiness/overview?release_workflow_quarantined=false",
        "/api/v1/admin/readiness/overview?commercial_authorization_granted=true",
        "/api/v1/admin/readiness/countries/US?bypass_gates=true",
    ] {
        let (spoof_st, spoof_body) = get_json(&app, spoof_uri, Some(&platform_tok), &[]).await;
        assert_eq!(spoof_st, StatusCode::BAD_REQUEST, "failed on {spoof_uri}");
        assert_eq!(
            spoof_body["code"],
            json!("CLIENT_SUPPLIED_POSTURE_FORBIDDEN")
        );
    }

    // 3. Country detail across US, DE, GB, SG, VN
    for cc in ["US", "DE", "GB", "SG", "VN"] {
        let (cst, cbody) = get_json(
            &app,
            &format!("/api/v1/admin/readiness/countries/{cc}"),
            Some(&platform_tok),
            &[],
        )
        .await;
        assert_eq!(cst, StatusCode::OK, "country {cc}");
        assert_eq!(cbody["read_only_projection"], json!(true));
        assert_eq!(cbody["does_not_activate_country"], json!(true));
        assert_eq!(cbody["country"]["country_code"], json!(cc));
        assert_eq!(
            cbody["evaluation"]["commercial_authorization_granted"],
            json!(false)
        );
        assert_ne!(cbody["evaluation"]["overall_status"], json!("READY"));
        assert_eq!(cbody["evaluation"]["domains"].as_array().unwrap().len(), 11);
    }

    // 4. Matrix pagination & deterministic sorting (page 1 & page 2, limit=10)
    let (m1_st, m1) = get_json(
        &app,
        "/api/v1/admin/readiness/matrix?page=1&limit=10",
        Some(&platform_tok),
        &[],
    )
    .await;
    assert_eq!(m1_st, StatusCode::OK);
    assert_eq!(m1["pagination"]["total_items"], json!(249));
    assert_eq!(m1["pagination"]["total_pages"], json!(25));
    assert_eq!(m1["pagination"]["has_next_page"], json!(true));
    assert_eq!(m1["pagination"]["has_prev_page"], json!(false));
    let p1_codes: Vec<&str> = m1["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["country_code"].as_str().unwrap())
        .collect();
    assert_eq!(p1_codes.len(), 10);
    let mut p1_sorted = p1_codes.clone();
    p1_sorted.sort();
    assert_eq!(p1_codes, p1_sorted);

    let (m2_st, m2) = get_json(
        &app,
        "/api/v1/admin/readiness/matrix?page=2&limit=10",
        Some(&platform_tok),
        &[],
    )
    .await;
    assert_eq!(m2_st, StatusCode::OK);
    assert_eq!(m2["pagination"]["has_prev_page"], json!(true));
    let p2_codes: Vec<&str> = m2["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["country_code"].as_str().unwrap())
        .collect();
    assert_eq!(p2_codes.len(), 10);
    assert!(p1_codes.last().unwrap() < p2_codes.first().unwrap());

    // Matrix filter by country_code + domain_id
    let (mf_st, mf) = get_json(
        &app,
        "/api/v1/admin/readiness/matrix?country_code=US&domain_id=domain_04_tax_invoicing",
        Some(&platform_tok),
        &[],
    )
    .await;
    assert_eq!(mf_st, StatusCode::OK);
    assert_eq!(mf["pagination"]["total_items"], json!(1));
    assert_eq!(mf["items"][0]["domains"].as_array().unwrap().len(), 1);
    assert_eq!(
        mf["items"][0]["domains"][0]["domain_id"],
        json!("domain_04_tax_invoicing")
    );

    // 5. Evidence queue (missing gates for US)
    let (ev_st, ev_body) = get_json(
        &app,
        "/api/v1/admin/readiness/evidence?scope=platform_country&country_code=US&classification=missing",
        Some(&platform_tok),
        &[],
    )
    .await;
    assert_eq!(ev_st, StatusCode::OK);
    assert_eq!(ev_body["items"].as_array().unwrap().len(), 0);
    assert_eq!(ev_body["total_missing_requirements"], json!(7));

    // 6. Owner approvals history & non-conflation (A3..A7, A4 Option A, A6-A, A6-B, AUTH-01..09)
    let (ap_st, ap_body) = get_json(
        &app,
        "/api/v1/admin/readiness/approvals?limit=100",
        Some(&platform_tok),
        &[],
    )
    .await;
    assert_eq!(ap_st, StatusCode::OK);
    assert_eq!(ap_body["does_not_imply_authorization"], json!(true));
    let notices = ap_body["non_implication_notices"].as_array().unwrap();
    assert!(notices
        .iter()
        .any(|v| v.as_str() == Some("A4_OPTION_A_DOES_NOT_GRANT_AUTH_01_THROUGH_AUTH_09")));
    assert!(notices
        .iter()
        .any(|v| v.as_str()
            == Some("A6_A_GLOBAL_FIRST_STRATEGY_DOES_NOT_GRANT_A6_B_COUNTRY_ACTIVATION")));
    let ap_items = ap_body["items"].as_array().unwrap();
    assert!(
        ap_items.len() >= 14,
        "expected seeded A3..A7 + AUTH-01..09 records"
    );
    let a6a = ap_items
        .iter()
        .find(|r| r["decision_id"] == json!("A6-A"))
        .expect("A6-A record present");
    assert!(a6a["approved_on"].is_string());
    assert!(
        a6a["approved_at"].is_null(),
        "date-only precision preserved"
    );
    let auth01 = ap_items
        .iter()
        .find(|r| r["auth_id"] == json!("AUTH-01"))
        .expect("AUTH-01 record present");
    assert_eq!(auth01["status"], json!("not_authorized"));
    assert_eq!(auth01["effective_active"], json!(false));

    // 7. Governance audits (read-only; seeded approval projections visible, zero new rows inserted)
    let (aud_st, aud_body) = get_json(
        &app,
        "/api/v1/admin/readiness/audits?limit=50",
        Some(&platform_tok),
        &[],
    )
    .await;
    assert_eq!(aud_st, StatusCode::OK);
    assert!(aud_body["pagination"]["total_items"].as_u64().unwrap() >= 1);

    // 8. Exact before/after row count AND content digest equality across all 4 governance tables
    let snap_after = governance_ledger_snapshot(&pool).await;
    assert_eq!(
        snap_before, snap_after,
        "GET readiness endpoints MUST perform ZERO database writes"
    );

    drop_isolated_db(&db_name, pool).await;
}

// =============================================================================
// TEST 2: Strict Auth (401), RBAC (403 for Non-Platform & Merchant Roles),
//         and Tenant Isolation (StoreMarket + Forged Cross-Tenant store_id)
// =============================================================================
#[tokio::test]
async fn p5_12g_03_auth_rbac_and_store_market_tenant_isolation() {
    let (db_name, pool, app) = create_isolated_app("fq_p512g03_rbac").await;

    let (store_a, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        "p512g03-store-a",
        "Store A",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let (store_b, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        "p512g03-store-b",
        "Store B",
        CurrencyCode::EUR,
    )
    .await
    .unwrap();

    let (store_a_admin_tok, store_a_challenge) = login_staff_with_mfa(
        &pool,
        &app,
        store_a,
        "store-admin-a@ferqora.app",
        SystemRole::StoreAdmin,
        false,
    )
    .await;
    let (store_a_non_plat_owner_tok, _) = login_staff_with_mfa(
        &pool,
        &app,
        store_a,
        "merchant-owner-a@ferqora.app",
        SystemRole::Owner,
        false,
    )
    .await;
    let (store_a_catalog_tok, _) = login_staff_with_mfa(
        &pool,
        &app,
        store_a,
        "catalog-a@ferqora.app",
        SystemRole::CatalogManager,
        false,
    )
    .await;
    let (store_a_finance_tok, _) = login_staff_with_mfa(
        &pool,
        &app,
        store_a,
        "finance-a@ferqora.app",
        SystemRole::FinanceAuditor,
        false,
    )
    .await;
    let (store_a_support_tok, _) = login_staff_with_mfa(
        &pool,
        &app,
        store_a,
        "support-a@ferqora.app",
        SystemRole::SupportAgent,
        false,
    )
    .await;
    let (store_b_admin_tok, _) = login_staff_with_mfa(
        &pool,
        &app,
        store_b,
        "store-admin-b@ferqora.app",
        SystemRole::StoreAdmin,
        false,
    )
    .await;

    let all_six_routes = [
        "/api/v1/admin/readiness/overview",
        "/api/v1/admin/readiness/countries/US",
        "/api/v1/admin/readiness/matrix",
        "/api/v1/admin/readiness/evidence",
        "/api/v1/admin/readiness/approvals",
        "/api/v1/admin/readiness/audits",
    ];

    // 1. Unauthenticated, bogus bearer, and pre-auth MFA challenge MUST get 401 on ALL 6 routes
    for route in all_six_routes {
        let (s1, _) = get_json(&app, route, None, &[]).await;
        assert_eq!(s1, StatusCode::UNAUTHORIZED, "missing auth on {route}");
        let (s2, _) = get_json(&app, route, Some("invalid_token_xyz"), &[]).await;
        assert_eq!(s2, StatusCode::UNAUTHORIZED, "invalid auth on {route}");
        let (s3, _) = get_json(&app, route, Some(&store_a_challenge), &[]).await;
        assert_eq!(
            s3,
            StatusCode::UNAUTHORIZED,
            "pre-auth challenge on {route}"
        );
    }

    // 2. Non-platform roles (StoreAdmin, CatalogManager, FinanceAuditor, SupportAgent,
    //    AND non-platform Owner with is_platform_admin=false) MUST get 403 on all 6 platform routes
    //    AND MUST report is_platform_admin=false on /admin/auth/me
    for (role_label, tok) in [
        ("StoreAdmin", &store_a_admin_tok),
        ("NonPlatformOwner", &store_a_non_plat_owner_tok),
        ("CatalogManager", &store_a_catalog_tok),
        ("FinanceAuditor", &store_a_finance_tok),
        ("SupportAgent", &store_a_support_tok),
    ] {
        let (me_st, me_body) = get_json(&app, "/api/v1/admin/auth/me", Some(tok), &[]).await;
        assert_eq!(me_st, StatusCode::OK, "{role_label} /admin/auth/me");
        assert_eq!(
            me_body["is_platform_admin"],
            json!(false),
            "{role_label} must return is_platform_admin=false"
        );
        for route in all_six_routes {
            let (st, err_body) = get_json(&app, route, Some(tok), &[]).await;
            assert_eq!(
                st,
                StatusCode::FORBIDDEN,
                "{role_label} must be 403 on {route}, got {err_body}"
            );
        }
    }

    // 3. Seed isolated StoreMarket evidence for Store A and Store B
    sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, store_id, domain_id, country_code,
            evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, verified_at, expires_at
        ) VALUES
        ('EV-STORE-A-US-01', 'store_market', $1, 'domain_05_shipping_fulfillment', 'US',
         'technical_verification', 'verified', 'platform_engineering_verifier', 'verifier-a',
         'artifact://store-a/us-shipping', now() - interval '1 day', now() + interval '90 days'),
        ('EV-STORE-B-DE-01', 'store_market', $2, 'domain_05_shipping_fulfillment', 'DE',
         'technical_verification', 'verified', 'platform_engineering_verifier', 'verifier-b',
         'artifact://store-b/de-shipping', now() - interval '1 day', now() + interval '90 days')
        "#,
    )
    .bind(store_a.as_uuid())
    .bind(store_b.as_uuid())
    .execute(&pool)
    .await
    .unwrap();

    // Store A reads its own StoreMarket evidence, country detail, matrix, and audits
    let (ev_a_st, ev_a) = get_json(
        &app,
        "/api/v1/admin/readiness/evidence?scope=store_market",
        Some(&store_a_admin_tok),
        &[],
    )
    .await;
    assert_eq!(ev_a_st, StatusCode::OK);
    let ev_a_items = ev_a["items"].as_array().unwrap();
    assert_eq!(ev_a_items.len(), 1);
    assert_eq!(ev_a_items[0]["evidence_code"], json!("EV-STORE-A-US-01"));
    assert_eq!(ev_a_items[0]["store_id"], json!(store_a.as_uuid()));

    // Store B sees ONLY Store B's evidence
    let (ev_b_st, ev_b) = get_json(
        &app,
        "/api/v1/admin/readiness/evidence?scope=store_market",
        Some(&store_b_admin_tok),
        &[],
    )
    .await;
    assert_eq!(ev_b_st, StatusCode::OK);
    let ev_b_items = ev_b["items"].as_array().unwrap();
    assert_eq!(ev_b_items.len(), 1);
    assert_eq!(ev_b_items[0]["evidence_code"], json!("EV-STORE-B-DE-01"));

    // StoreMarket country detail does NOT leak platform owner_approval_refs
    let (c_a_st, c_a) = get_json(
        &app,
        "/api/v1/admin/readiness/countries/US?scope=store_market",
        Some(&store_a_admin_tok),
        &[],
    )
    .await;
    assert_eq!(c_a_st, StatusCode::OK);
    assert_eq!(
        c_a["evaluation"]["scope"]["scope_kind"],
        json!("store_market")
    );
    assert_eq!(
        c_a["evaluation"]["scope"]["store_id"],
        json!(store_a.as_uuid())
    );
    assert_eq!(c_a["owner_approval_refs"].as_array().unwrap().len(), 0);

    // StoreMarket audits require AuditRead: StoreAdmin allowed for own store; CatalogManager 403
    let (aud_a_st, aud_a) = get_json(
        &app,
        "/api/v1/admin/readiness/audits?scope=store_market",
        Some(&store_a_admin_tok),
        &[],
    )
    .await;
    assert_eq!(aud_a_st, StatusCode::OK);
    for item in aud_a["items"].as_array().unwrap() {
        assert_eq!(item["store_id"], json!(store_a.as_uuid()));
    }
    let (aud_cat_st, _) = get_json(
        &app,
        "/api/v1/admin/readiness/audits?scope=store_market",
        Some(&store_a_catalog_tok),
        &[],
    )
    .await;
    assert_eq!(aud_cat_st, StatusCode::FORBIDDEN);

    // 4. Forged cross-tenant store_id (both existing store_b AND non-existent random UUID)
    //    MUST return identical 403 CROSS_TENANT_ACCESS_DENIED (zero store-existence oracle)
    let nonexistent_store = Uuid::new_v4();
    for path_tpl in [
        "/api/v1/admin/readiness/countries/US?scope=store_market&store_id=",
        "/api/v1/admin/readiness/matrix?scope=store_market&store_id=",
        "/api/v1/admin/readiness/evidence?scope=store_market&store_id=",
        "/api/v1/admin/readiness/audits?scope=store_market&store_id=",
    ] {
        let (st_existing, body_existing) = get_json(
            &app,
            &format!("{path_tpl}{}", store_b.as_uuid()),
            Some(&store_a_admin_tok),
            &[],
        )
        .await;
        let (st_missing, body_missing) = get_json(
            &app,
            &format!("{path_tpl}{nonexistent_store}"),
            Some(&store_a_admin_tok),
            &[],
        )
        .await;
        assert_eq!(st_existing, StatusCode::FORBIDDEN);
        assert_eq!(st_missing, StatusCode::FORBIDDEN);
        assert_eq!(body_existing["code"], json!("CROSS_TENANT_ACCESS_DENIED"));
        assert_eq!(body_missing["code"], json!("CROSS_TENANT_ACCESS_DENIED"));
        assert_eq!(body_existing["message"], body_missing["message"]);
    }

    drop_isolated_db(&db_name, pool).await;
}

// =============================================================================
// TEST 3: Validation Errors (400), Evidence Lifecycle Classification (Read-Time
//         Expired / Revoked / Superseded / Missing), Hard Blocks, EU vs UK
//         Non-Interchangeability, and Zero Secret/PII/SQL Leakage
// =============================================================================
#[tokio::test]
async fn p5_12g_03_validation_lifecycle_hard_blocks_eu_uk_and_zero_secret_pii_sql_leaks() {
    let (db_name, pool, app) = create_isolated_app("fq_p512g03_val").await;

    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        "p512g03-val-store",
        "Validation Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let (platform_tok, _) = login_staff_with_mfa(
        &pool,
        &app,
        store_id,
        "platform-val@ferqora.app",
        SystemRole::Owner,
        true,
    )
    .await;

    // 1. Strict 400 validation errors (never fabricate UNKNOWN; never leak SQL)
    let invalid_uris = [
        "/api/v1/admin/readiness/countries/ZZ",
        "/api/v1/admin/readiness/countries/us",
        "/api/v1/admin/readiness/countries/123",
        "/api/v1/admin/readiness/countries/US?subdivision=us-ca",
        "/api/v1/admin/readiness/countries/US?subdivision=US!!BAD",
        "/api/v1/admin/readiness/overview?release_action=launch_everything",
        "/api/v1/admin/readiness/matrix?status=BOGUS",
        "/api/v1/admin/readiness/matrix?domain_id=domain_99_invalid",
        "/api/v1/admin/readiness/matrix?page=0",
        "/api/v1/admin/readiness/matrix?limit=0",
        "/api/v1/admin/readiness/matrix?limit=51",
        "/api/v1/admin/readiness/matrix?page=abc",
        "/api/v1/admin/readiness/matrix?country_code=ZZ",
        "/api/v1/admin/readiness/evidence?classification=bogus",
        "/api/v1/admin/readiness/evidence?evidence_kind=bogus",
        "/api/v1/admin/readiness/evidence?status=bogus",
        "/api/v1/admin/readiness/evidence?limit=101",
        "/api/v1/admin/readiness/evidence?scope=platform_country&store_id=00000000-0000-0000-0000-000000000001",
        "/api/v1/admin/readiness/approvals?auth_id=AUTH-99",
        "/api/v1/admin/readiness/approvals?status=approved_maybe",
        "/api/v1/admin/readiness/audits?event_kind=fake_event",
        "/api/v1/admin/readiness/audits?from=not-a-timestamp",
        "/api/v1/admin/readiness/audits?from=2026-12-01T00:00:00Z&to=2026-11-01T00:00:00Z",
    ];
    for uri in invalid_uris {
        let (st, err_body) = get_json(&app, uri, Some(&platform_tok), &[]).await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected 400 for {uri}, got {err_body}"
        );
        assert!(err_body["code"].is_string());
        assert!(err_body["request_id"].is_string());
        let err_str = err_body.to_string().to_ascii_lowercase();
        assert!(!err_str.contains("select "), "SQL leaked in {uri}");
        assert!(!err_str.contains("pg_"), "PG internal leaked in {uri}");
        assert!(
            !err_str.contains("relation \""),
            "PG relation leaked in {uri}"
        );
    }

    // 2. Seed evidence covering current, read-time expired, revoked, and superseded (for DE only!)
    let sha_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let sha_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let sha_c = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let sha_d = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    // Current DE tax gate
    sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, domain_id, country_code, gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at
        ) VALUES (
            'EV-DE-TAX-CURRENT', 'platform_country', 'domain_04_tax_invoicing', 'DE',
            'tax_and_invoicing_clearance', 'country_promotion_gate', 'verified',
            'independent_tax_advisor', 'tax-advisor-eu-1', 'artifact://de/tax-v1',
            $1, now() - interval '2 days', now() + interval '180 days'
        )
        "#,
    )
    .bind(sha_a)
    .execute(&pool)
    .await
    .unwrap();

    // Verified-but-expired DE currency gate (DB status remains 'verified', read-time classified 'expired'!)
    sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, domain_id, country_code, gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at
        ) VALUES (
            'EV-DE-CURR-EXPIRED', 'platform_country', 'domain_06_currency_fx', 'DE',
            'currency_and_precision_verification', 'country_promotion_gate', 'verified',
            'platform_engineering_verifier', 'eng-verifier-1', 'artifact://de/curr-v1',
            $1, now() - interval '60 days', now() - interval '1 day'
        )
        "#,
    )
    .bind(sha_b)
    .execute(&pool)
    .await
    .unwrap();

    // Revoked DE payment gate
    sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, domain_id, country_code, gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at, revoked_at
        ) VALUES (
            'EV-DE-PAY-REVOKED', 'platform_country', 'domain_03_payment_rails', 'DE',
            'payment_rail_availability', 'country_promotion_gate', 'revoked',
            'payment_rail_verifier', 'pay-verifier-1', 'artifact://de/pay-v1',
            $1, now() - interval '30 days', now() + interval '60 days', now() - interval '1 hour'
        )
        "#,
    )
    .bind(sha_c)
    .execute(&pool)
    .await
    .unwrap();

    // Superseded DE shipping gate + replacement
    let old_id: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, domain_id, country_code, gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at, superseded_at
        ) VALUES (
            'EV-DE-SHIP-OLD', 'platform_country', 'domain_05_shipping_fulfillment', 'DE',
            'shipping_address_and_localization_baseline', 'country_promotion_gate', 'superseded',
            'platform_engineering_verifier', 'eng-verifier-1', 'artifact://de/ship-v1',
            $1, now() - interval '20 days', now() + interval '60 days', now() - interval '2 hours'
        ) RETURNING id
        "#,
    )
    .bind(sha_d)
    .fetch_one(&pool)
    .await
    .unwrap();

    sqlx::query(
        r#"
        INSERT INTO readiness_evidence_records (
            evidence_code, readiness_scope, domain_id, country_code, gate_id,
            evidence_kind, status, reviewer_role, reviewer_identifier,
            artifact_uri_or_ref, artifact_sha256, verified_at, expires_at, supersedes_evidence_id
        ) VALUES (
            'EV-DE-SHIP-NEW', 'platform_country', 'domain_05_shipping_fulfillment', 'DE',
            'shipping_address_and_localization_baseline', 'country_promotion_gate', 'verified',
            'platform_engineering_verifier', 'eng-verifier-2', 'artifact://de/ship-v2',
            $1, now() - interval '1 hour', now() + interval '180 days', $2
        )
        "#,
    )
    .bind(sha_a)
    .bind(old_id)
    .execute(&pool)
    .await
    .unwrap();

    // 3. Seed an active platform hard block on SG in this isolated test DB to test BLOCKED precedence
    let hard_block_from = Utc::now() - Duration::hours(1);
    sqlx::query(
        r#"
        INSERT INTO platform_hard_blocks (country_code, reason_code, policy_source, active, effective_from)
        VALUES ('SG', 'SANCTIONS_COMPREHENSIVE_EMBARGO_TEST', 'platform_sanctions_test_fixture', true, $1)
        "#,
    )
    .bind(hard_block_from)
    .execute(&pool)
    .await
    .unwrap();

    // 4. Seed sensitive credentials & customer PII in other tables to prove ZERO leakage in readiness APIs
    let secret_sentinel = "SENSITIVE_CIPHERTEXT_SENTINEL_NEVER_LEAK_998877";
    let customer_email_sentinel = "alice.secret.pii@example.invalid";
    let customer_phone_sentinel = "+15550199988";
    sqlx::query(
        r#"
        INSERT INTO customers (store_id, email, first_name, last_name, phone)
        VALUES ($1, $2, 'AliceSecret', 'PrivatePii', $3)
        "#,
    )
    .bind(store_id.as_uuid())
    .bind(customer_email_sentinel)
    .bind(customer_phone_sentinel)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        r#"
        INSERT INTO store_stripe_configs (
            id, store_id, mode, enabled, status, stripe_account_id, publishable_key,
            secret_key_ciphertext, secret_key_hint, webhook_secret_ciphertext, secret_key_version
        ) VALUES ($1, $2, 'test', false, 'test_configured', 'acct_test_secret_99', 'pk_test_12345', $3, 'sk_test_...99', $3, 1)
        "#,
    )
    .bind(Uuid::new_v4())
    .bind(store_id.as_uuid())
    .bind(secret_sentinel.as_bytes())
    .execute(&pool)
    .await
    .unwrap();

    // 4b. Verify strictly GET-only (no POST/PUT/PATCH/DELETE mutations exist on any readiness route)
    for route in [
        "/api/v1/admin/readiness/overview",
        "/api/v1/admin/readiness/countries/US",
        "/api/v1/admin/readiness/matrix",
        "/api/v1/admin/readiness/evidence",
        "/api/v1/admin/readiness/approvals",
        "/api/v1/admin/readiness/audits",
    ] {
        for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method.clone())
                        .uri(route)
                        .header("authorization", format!("Bearer {platform_tok}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::METHOD_NOT_ALLOWED,
                "{method} {route} must be 405 Method Not Allowed"
            );
        }
    }

    let snap_before_reads = governance_ledger_snapshot(&pool).await;

    // Verify read-time evidence classifications for DE
    for (cls, expected_code) in [
        ("expired", "EV-DE-CURR-EXPIRED"),
        ("revoked", "EV-DE-PAY-REVOKED"),
        ("superseded", "EV-DE-SHIP-OLD"),
    ] {
        let (st, body) = get_json(
            &app,
            &format!("/api/v1/admin/readiness/evidence?scope=platform_country&country_code=DE&classification={cls}"),
            Some(&platform_tok),
            &[],
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let items = body["items"].as_array().unwrap();
        assert_eq!(items.len(), 1, "classification={cls}");
        assert_eq!(items[0]["evidence_code"], json!(expected_code));
        assert_eq!(items[0]["effective_classification"], json!(cls));
    }

    // EU (DE) vs UK (GB) non-interchangeability: DE has 2 current gates; GB has 0 current gates & 7 missing
    let (gb_ev_st, gb_ev) = get_json(
        &app,
        "/api/v1/admin/readiness/evidence?scope=platform_country&country_code=GB",
        Some(&platform_tok),
        &[],
    )
    .await;
    assert_eq!(gb_ev_st, StatusCode::OK);
    assert_eq!(gb_ev["items"].as_array().unwrap().len(), 0);
    assert_eq!(gb_ev["total_missing_requirements"], json!(7));

    let (de_det_st, de_det) = get_json(
        &app,
        "/api/v1/admin/readiness/countries/DE",
        Some(&platform_tok),
        &[],
    )
    .await;
    let (gb_det_st, gb_det) = get_json(
        &app,
        "/api/v1/admin/readiness/countries/GB",
        Some(&platform_tok),
        &[],
    )
    .await;
    assert_eq!(de_det_st, StatusCode::OK);
    assert_eq!(gb_det_st, StatusCode::OK);
    assert!(!de_det["evaluation"]["evidence_refs"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(
        gb_det["evaluation"]["evidence_refs"]
            .as_array()
            .unwrap()
            .is_empty(),
        "GB MUST NOT inherit DE evidence"
    );

    // Platform hard block on SG MUST surface as BLOCKED on both platform_country and store_market
    let (sg_plat_st, sg_plat) = get_json(
        &app,
        "/api/v1/admin/readiness/countries/SG?scope=platform_country",
        Some(&platform_tok),
        &[],
    )
    .await;
    let (sg_store_st, sg_store) = get_json(
        &app,
        "/api/v1/admin/readiness/countries/SG?scope=store_market",
        Some(&platform_tok),
        &[],
    )
    .await;
    assert_eq!(sg_plat_st, StatusCode::OK);
    assert_eq!(sg_store_st, StatusCode::OK);
    assert_eq!(sg_plat["country"]["hard_blocked"], json!(true));
    assert_eq!(sg_plat["evaluation"]["overall_status"], json!("BLOCKED"));
    assert_eq!(sg_store["evaluation"]["overall_status"], json!("BLOCKED"));

    // Scan ALL 6 endpoint payloads for ZERO secret/ciphertext/PII leaks
    for uri in [
        "/api/v1/admin/readiness/overview",
        "/api/v1/admin/readiness/countries/DE",
        "/api/v1/admin/readiness/countries/US?scope=store_market",
        "/api/v1/admin/readiness/matrix?country_code=DE",
        "/api/v1/admin/readiness/evidence",
        "/api/v1/admin/readiness/approvals",
        "/api/v1/admin/readiness/audits",
    ] {
        let (st, payload) = get_json(&app, uri, Some(&platform_tok), &[]).await;
        assert_eq!(st, StatusCode::OK, "uri={uri}");
        let raw = payload.to_string();
        for forbidden in [
            secret_sentinel,
            customer_email_sentinel,
            customer_phone_sentinel,
            "AliceSecret",
            "PrivatePii",
            "secret_key_ciphertext",
            "webhook_secret_ciphertext",
            "credentials_encrypted",
            "encrypted_credentials_b64",
            "password_hash",
        ] {
            assert!(
                !raw.contains(forbidden),
                "Forbidden secret/PII substring '{forbidden}' leaked in {uri}"
            );
        }
    }

    // Read-time expiry classification & all 6 GET routes MUST leave DB byte-identical (ZERO silent writes!)
    let snap_after_reads = governance_ledger_snapshot(&pool).await;
    assert_eq!(
        snap_before_reads, snap_after_reads,
        "Read-time expiry classification and GET routes MUST NOT mutate DB rows"
    );

    drop_isolated_db(&db_name, pool).await;
}
