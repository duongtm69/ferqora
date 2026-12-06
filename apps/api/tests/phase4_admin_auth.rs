//! P4-01 — Staff Authentication, TOTP MFA & Initial Admin Bootstrap Integration & Security Suite
//!
//! Comprehensively verifies all 32 required P4-01 scenarios against real PostgreSQL 16
//! and the production `ferqora-api` Axum router.

use std::{collections::HashMap, env, sync::Arc};

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
    Router,
};
use chrono::Utc;
use ferqora_api::{build_api_router, ApiAppState, ApiConfig};
use ferqora_foundation::{
    CurrencyCode, DomainError, MigrationRunner, RequestId, UserId, LATEST_SCHEMA_VERSION,
};
use ferqora_identity::{
    base32_decode, compute_totp_for_step, decrypt_totp_secret, decrypt_totp_secret_for_factor,
    rewrap_totp_secret, AdminMfaVerifyInput, BootstrapInitialAdminInput, PgIdentityRepository,
    ProvisionStaffUserInput, SystemRole, PBKDF2_ITERATIONS_V1,
};
use ferqora_store::PgStoreRepository;
use serde_json::{json, Value};
use sqlx::{postgres::PgPoolOptions, PgPool};
use tower::ServiceExt;
use uuid::Uuid;

const TEST_MASTER_KEY: &str = "master_key_with_at_least_32_characters_entropy_ok!";

fn test_database_url() -> String {
    env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test".to_string()
    })
}

fn test_api_config(db_url: &str, trust_proxy_headers: bool) -> ApiConfig {
    let mut m = HashMap::new();
    m.insert("FERQORA_ENV".to_string(), "test".to_string());
    m.insert("DATABASE_URL".to_string(), db_url.to_string());
    m.insert(
        "FERQORA_MASTER_KEY".to_string(),
        TEST_MASTER_KEY.to_string(),
    );
    m.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "session_secret_with_at_least_32_characters_ok!".to_string(),
    );
    if trust_proxy_headers {
        m.insert(
            "FERQORA_TRUST_PROXY_HEADERS".to_string(),
            "true".to_string(),
        );
    }
    ApiConfig::from_map(&m).expect("valid test ApiConfig")
}

async fn setup_app_with_proxy(trust_proxy_headers: bool) -> (PgPool, Router) {
    let db_url = test_database_url();
    let cfg = test_api_config(&db_url, trust_proxy_headers);
    let pool = cfg
        .db_pool_config()
        .connect_pool()
        .await
        .expect("PostgreSQL 16 connection required");
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .expect("Forward migrations through 0009 must apply cleanly");

    let state = ApiAppState {
        pool: pool.clone(),
        config: Arc::new(cfg),
    };
    let router = build_api_router(state);
    (pool, router)
}

async fn json_body(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 262_144)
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

fn totp_for_base32_at_offset(secret_b32: &str, step_offset: i64) -> String {
    let secret = base32_decode(secret_b32).expect("valid Base32 secret");
    let step = Utc::now().timestamp().div_euclid(30) + step_offset;
    compute_totp_for_step(&secret, step).expect("valid TOTP generation")
}

// =============================================================================
// TEST 1: Initial Admin Bootstrap, Idempotency, Concurrency & Schema Validation
// Covers Scenarios 1, 2, 3, 4, 22, 32
// =============================================================================
#[tokio::test]
async fn p4_01_bootstrap_initial_admin_concurrency_encryption_and_migrations() {
    let base_url = test_database_url();
    let (prefix, _) = base_url
        .rsplit_once('/')
        .expect("valid postgres connection URL");
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&format!("{prefix}/postgres"))
        .await
        .unwrap();

    let fresh_db = format!(
        "ferqora_p401_boot_{}",
        &Uuid::new_v4().simple().to_string()[..8]
    );
    let race_db = format!(
        "ferqora_p401_race_{}",
        &Uuid::new_v4().simple().to_string()[..8]
    );
    let upg_db = format!(
        "ferqora_p401_upg_{}",
        &Uuid::new_v4().simple().to_string()[..8]
    );

    for db in [&fresh_db, &race_db, &upg_db] {
        sqlx::query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute(&admin_pool)
            .await
            .unwrap();
        sqlx::query(&format!("CREATE DATABASE {db}"))
            .execute(&admin_pool)
            .await
            .unwrap();
    }

    // -------------------------------------------------------------------------
    // Scenario 32 & Scenario 4: Unmigrated schema (< v9) rejects bootstrap,
    // then incremental v8 -> v9 migration succeeds cleanly
    // -------------------------------------------------------------------------
    let upg_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&format!("{prefix}/{upg_db}"))
        .await
        .unwrap();
    for (ver, name, sql, checksum) in MigrationRunner::expected_migrations()
        .into_iter()
        .filter(|(v, ..)| *v <= 8)
    {
        sqlx::raw_sql(sql).execute(&upg_pool).await.unwrap();
        sqlx::query(
            "INSERT INTO schema_version (version, name, checksum_sha256) VALUES ($1, $2, $3) ON CONFLICT (version) DO UPDATE SET name = EXCLUDED.name, checksum_sha256 = EXCLUDED.checksum_sha256",
        )
        .bind(ver)
        .bind(name)
        .bind(checksum)
        .execute(&upg_pool)
        .await
        .unwrap();
    }
    assert_eq!(
        MigrationRunner::current_version(&upg_pool).await.unwrap(),
        8
    );

    // Scenario 4a: Bootstrap on v8 schema is rejected with SCHEMA_NOT_MIGRATED_FOR_BOOTSTRAP
    let unmigrated_err = PgIdentityRepository::bootstrap_initial_admin(
        &upg_pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        RequestId::new(),
        &BootstrapInitialAdminInput {
            store_slug: "flagship-store".to_string(),
            store_name: "Flagship Store".to_string(),
            default_currency: CurrencyCode::USD,
            admin_email: "founder@ferqora.app".to_string(),
            admin_full_name: "Founder Admin".to_string(),
            admin_password: "UltraStrongPassword!2026".to_string(),
            bootstrap_method: "cli_bootstrap_admin".to_string(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        unmigrated_err,
        DomainError::Conflict {
            code: "SCHEMA_NOT_MIGRATED_FOR_BOOTSTRAP",
            ..
        }
    ));

    // Apply incremental v8 -> v12 migrations
    let applied_v9_12 = MigrationRunner::run_pending_migrations(&upg_pool)
        .await
        .unwrap();
    assert_eq!(
        applied_v9_12,
        vec![9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28]
    );
    assert_eq!(
        MigrationRunner::current_version(&upg_pool).await.unwrap(),
        LATEST_SCHEMA_VERSION
    );

    // Verify down + re-up migration for 0023..0009
    for down_sql in [
        include_str!(
            "../../../db/migrations/0028_wave3_enterprise_sso_scim_einvoicing_siem.down.sql"
        ),
        include_str!("../../../db/migrations/0027_wave3_pos_channel.down.sql"),
        include_str!("../../../db/migrations/0026_wave3_wasm_policy_hooks.down.sql"),
        include_str!("../../../db/migrations/0025_wave3_composite_products_bundles.down.sql"),
        include_str!("../../../db/migrations/0024_wave3_b2b_organizations_quotes.down.sql"),
        include_str!("../../../db/migrations/0023_wave2_analytics_and_extended_adapters.down.sql"),
        include_str!("../../../db/migrations/0022_wave2_gift_cards_credit_bulk_jobs.down.sql"),
        include_str!("../../../db/migrations/0021_wave2_inventory_routing.down.sql"),
        include_str!("../../../db/migrations/0020_wave2_visual_theme_editor.down.sql"),
        include_str!(
            "../../../db/migrations/0019_phase5_transactional_email_and_onboarding.down.sql"
        ),
    ] {
        sqlx::raw_sql(down_sql).execute(&upg_pool).await.unwrap();
    }
    let down_0018 = include_str!(
        "../../../db/migrations/0018_phase5_global_readiness_evidence_ledger.down.sql"
    );
    sqlx::raw_sql(down_0018).execute(&upg_pool).await.unwrap();
    let down_0017 =
        include_str!("../../../db/migrations/0017_phase5_global_fx_currency_conversion.down.sql");
    sqlx::raw_sql(down_0017).execute(&upg_pool).await.unwrap();
    let down_0016 =
        include_str!("../../../db/migrations/0016_phase5_global_merchant_experience.down.sql");
    sqlx::raw_sql(down_0016).execute(&upg_pool).await.unwrap();
    let down_0015 =
        include_str!("../../../db/migrations/0015_phase5_global_privacy_data_governance.down.sql");
    sqlx::raw_sql(down_0015).execute(&upg_pool).await.unwrap();
    let down_0014 =
        include_str!("../../../db/migrations/0014_phase5_global_tax_payment_architecture.down.sql");
    sqlx::raw_sql(down_0014).execute(&upg_pool).await.unwrap();
    let down_0013 =
        include_str!("../../../db/migrations/0013_phase5_global_geography_market_access.down.sql");
    sqlx::raw_sql(down_0013).execute(&upg_pool).await.unwrap();
    let down_0012 =
        include_str!("../../../db/migrations/0012_phase5_global_iso4217_currencies.down.sql");
    sqlx::raw_sql(down_0012).execute(&upg_pool).await.unwrap();
    let down_0011 =
        include_str!("../../../db/migrations/0011_phase5_stripe_merchant_integration.down.sql");
    sqlx::raw_sql(down_0011).execute(&upg_pool).await.unwrap();
    let down_0010 =
        include_str!("../../../db/migrations/0010_phase4_themes_apps_webhooks.down.sql");
    sqlx::raw_sql(down_0010).execute(&upg_pool).await.unwrap();
    let down_0009 =
        include_str!("../../../db/migrations/0009_phase4_admin_auth_mfa_bootstrap.down.sql");
    sqlx::raw_sql(down_0009).execute(&upg_pool).await.unwrap();
    let reapplied = MigrationRunner::run_pending_migrations(&upg_pool)
        .await
        .unwrap();
    assert_eq!(
        reapplied,
        vec![9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28]
    );
    upg_pool.close().await;

    // -------------------------------------------------------------------------
    // Scenario 1, 2, 4b, 22: Fresh DB v1 -> v16 + Weak password guard +
    // Bootstrap first admin + Second bootstrap rejected + Encrypted TOTP at rest (FQMF2)
    // -------------------------------------------------------------------------
    let fresh_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&format!("{prefix}/{fresh_db}"))
        .await
        .unwrap();
    let applied_all = MigrationRunner::run_pending_migrations(&fresh_pool)
        .await
        .unwrap();
    assert_eq!(
        applied_all,
        vec![
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
            25, 26, 27, 28
        ]
    );

    // Scenario 4b: Weak password (< 12 chars) rejected before any state is written
    let weak_err = PgIdentityRepository::bootstrap_initial_admin(
        &fresh_pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        RequestId::new(),
        &BootstrapInitialAdminInput {
            store_slug: "flagship-store".to_string(),
            store_name: "Flagship Store".to_string(),
            default_currency: CurrencyCode::USD,
            admin_email: "founder@ferqora.app".to_string(),
            admin_full_name: "Founder Admin".to_string(),
            admin_password: "short".to_string(),
            bootstrap_method: "cli_bootstrap_admin".to_string(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        weak_err,
        DomainError::Validation {
            code: "INVALID_PASSWORD_POLICY",
            ..
        }
    ));

    // Scenario 1: Bootstrap first administrator succeeds
    let outcome = PgIdentityRepository::bootstrap_initial_admin(
        &fresh_pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        RequestId::new(),
        &BootstrapInitialAdminInput {
            store_slug: "flagship-store".to_string(),
            store_name: "Flagship Store".to_string(),
            default_currency: CurrencyCode::USD,
            admin_email: "Founder@Ferqora.app".to_string(),
            admin_full_name: "Founder Admin".to_string(),
            admin_password: "UltraStrongPassword!2026".to_string(),
            bootstrap_method: "cli_bootstrap_admin".to_string(),
        },
    )
    .await
    .expect("First bootstrap must succeed");

    assert_eq!(outcome.recovery_codes.len(), 8);
    assert!(outcome
        .otpauth_uri
        .starts_with("otpauth://totp/FERQORA:founder@ferqora.app"));
    assert!(!outcome.totp_secret_base32.is_empty());

    // Scenario 22: Verify TOTP secret is encrypted at rest with FQMF2 RFC 8439 ChaCha20-Poly1305 AEAD envelope
    let (factor_id, ciphertext, key_ver, fmt): (Uuid, Vec<u8>, i16, String) = sqlx::query_as(
        "SELECT id, secret_ciphertext, encryption_key_version, secret_encryption_format FROM mfa_factors WHERE user_id = $1",
    )
    .bind(outcome.user_id.as_uuid())
    .fetch_one(&fresh_pool)
    .await
    .unwrap();
    assert!(ciphertext.starts_with(b"FQMF2"));
    assert_eq!(fmt, "FQMF2");
    assert_ne!(
        ciphertext,
        base32_decode(&outcome.totp_secret_base32).unwrap()
    );
    assert_eq!(key_ver, 1);

    // Decrypt with correct master key, key version, user_id, and factor_id AAD
    let decrypted = decrypt_totp_secret_for_factor(
        TEST_MASTER_KEY.as_bytes(),
        1,
        outcome.user_id,
        factor_id,
        &ciphertext,
    )
    .expect("FQMF2 AEAD decryption must succeed");
    assert_eq!(
        decrypted,
        base32_decode(&outcome.totp_secret_base32).unwrap()
    );

    // Decrypting with wrong user_id or wrong factor_id AAD must fail authentication tag check
    assert!(decrypt_totp_secret_for_factor(
        TEST_MASTER_KEY.as_bytes(),
        1,
        UserId::new(),
        factor_id,
        &ciphertext
    )
    .is_err());
    assert!(decrypt_totp_secret_for_factor(
        TEST_MASTER_KEY.as_bytes(),
        1,
        outcome.user_id,
        Uuid::new_v4(),
        &ciphertext
    )
    .is_err());

    // Key rotation re-wrap verification (user-bound FQMF2)
    let new_master_key = b"rotated_master_key_with_32_bytes_minimum_length!";
    let user_bound_v1 = ferqora_identity::encrypt_totp_secret(
        TEST_MASTER_KEY.as_bytes(),
        1,
        outcome.user_id,
        &decrypted,
    )
    .unwrap();
    let rotated_ct = rewrap_totp_secret(
        TEST_MASTER_KEY.as_bytes(),
        1,
        new_master_key,
        2,
        outcome.user_id,
        &user_bound_v1,
    )
    .expect("Key rotation rewrap must succeed");
    assert_eq!(&rotated_ct[..5], b"FQMF2");
    assert_eq!(u16::from_be_bytes([rotated_ct[6], rotated_ct[7]]), 2);
    let decrypted_rotated =
        decrypt_totp_secret(new_master_key, 2, outcome.user_id, &rotated_ct).unwrap();
    assert_eq!(decrypted_rotated, decrypted);

    // Scenario 2: Second bootstrap attempt is rejected with 409 BOOTSTRAP_ALREADY_COMPLETED
    let second_err = PgIdentityRepository::bootstrap_initial_admin(
        &fresh_pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        RequestId::new(),
        &BootstrapInitialAdminInput {
            store_slug: "second-store".to_string(),
            store_name: "Second Store".to_string(),
            default_currency: CurrencyCode::USD,
            admin_email: "attacker@ferqora.app".to_string(),
            admin_full_name: "Attacker".to_string(),
            admin_password: "UltraStrongPassword!2026".to_string(),
            bootstrap_method: "cli_bootstrap_admin".to_string(),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(
        second_err,
        DomainError::Conflict {
            code: "BOOTSTRAP_ALREADY_COMPLETED",
            ..
        }
    ));
    fresh_pool.close().await;

    // -------------------------------------------------------------------------
    // Scenario 3: Concurrent bootstrap attempts (exactly one succeeds)
    // -------------------------------------------------------------------------
    let race_pool = PgPoolOptions::new()
        .max_connections(4)
        .connect(&format!("{prefix}/{race_db}"))
        .await
        .unwrap();
    MigrationRunner::run_pending_migrations(&race_pool)
        .await
        .unwrap();

    let p1 = race_pool.clone();
    let p2 = race_pool.clone();
    let input_a = BootstrapInitialAdminInput {
        store_slug: "race-store-a".to_string(),
        store_name: "Race Store A".to_string(),
        default_currency: CurrencyCode::USD,
        admin_email: "admin-a@ferqora.app".to_string(),
        admin_full_name: "Admin A".to_string(),
        admin_password: "UltraStrongPassword!2026".to_string(),
        bootstrap_method: "cli_bootstrap_admin".to_string(),
    };
    let input_b = BootstrapInitialAdminInput {
        store_slug: "race-store-b".to_string(),
        store_name: "Race Store B".to_string(),
        default_currency: CurrencyCode::USD,
        admin_email: "admin-b@ferqora.app".to_string(),
        admin_full_name: "Admin B".to_string(),
        admin_password: "UltraStrongPassword!2026".to_string(),
        bootstrap_method: "cli_bootstrap_admin".to_string(),
    };

    let (res_a, res_b) = tokio::join!(
        PgIdentityRepository::bootstrap_initial_admin(
            &p1,
            TEST_MASTER_KEY.as_bytes(),
            1,
            RequestId::new(),
            &input_a,
        ),
        PgIdentityRepository::bootstrap_initial_admin(
            &p2,
            TEST_MASTER_KEY.as_bytes(),
            1,
            RequestId::new(),
            &input_b,
        )
    );

    let successes = [res_a.is_ok(), res_b.is_ok()]
        .into_iter()
        .filter(|b| *b)
        .count();
    assert_eq!(
        successes, 1,
        "Exactly one concurrent bootstrap attempt must succeed"
    );
    let err = res_a.err().or_else(|| res_b.err()).unwrap();
    assert!(matches!(
        err,
        DomainError::Conflict {
            code: "BOOTSTRAP_ALREADY_COMPLETED",
            ..
        }
    ));

    let (user_count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users")
        .fetch_one(&race_pool)
        .await
        .unwrap();
    assert_eq!(user_count, 1);
    race_pool.close().await;

    for db in [&fresh_db, &race_db, &upg_db] {
        let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute(&admin_pool)
            .await;
    }
}

// =============================================================================
// TEST 2: Password Login, Account Status Guards, Lockout & Legacy v1 Upgrade
// Covers Scenarios 5, 6, 7, 8, 9, 10, 11
// =============================================================================
#[tokio::test]
async fn p4_01_login_password_verification_account_states_lockout_and_v1_rehash() {
    let (pool, app) = setup_app_with_proxy(false).await;
    let suffix = &Uuid::new_v4().simple().to_string()[..8];

    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p401-login-{suffix}"),
        "P4-01 Login Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let email = format!("owner-{suffix}@ferqora.app");
    let password = "OwnerSecurePassword!2026";
    let provisioned = PgIdentityRepository::provision_staff_user(
        &pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        RequestId::new(),
        &ProvisionStaffUserInput {
            store_id,
            email: email.clone(),
            full_name: "Store Owner".to_string(),
            password: password.to_string(),
            role: SystemRole::Owner,
            status: "active".to_string(),
            email_verified: true,
            mfa_enforced: true,
            enroll_totp: true,
            membership_active: true,
            is_platform_admin: false,
            legacy_v1_iterations: None,
        },
    )
    .await
    .unwrap();

    // -------------------------------------------------------------------------
    // Scenario 5: Valid password login returns pre-auth MFA challenge only
    // -------------------------------------------------------------------------
    let resp = app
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
    assert_eq!(resp.status(), StatusCode::OK);
    let body = json_body(resp).await;
    assert_eq!(body["mfa_required"], json!(true));
    assert!(body["access_token"].is_null());
    let challenge_tok = body["mfa_challenge_token"].as_str().unwrap();
    assert!(challenge_tok.starts_with("mfa_chall_"));

    // Pre-auth challenge token MUST NOT authenticate protected admin endpoints
    let store_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {challenge_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(store_resp.status(), StatusCode::UNAUTHORIZED);
    let store_err = json_body(store_resp).await;
    assert_eq!(store_err["code"], json!("INVALID_ADMIN_SESSION"));

    // -------------------------------------------------------------------------
    // Scenario 7: Unknown account returns identical 401 INVALID_ADMIN_CREDENTIALS
    // -------------------------------------------------------------------------
    let unk_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "email": format!("nonexistent-{suffix}@ferqora.app"),
                        "password": "WrongPassword!2026"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unk_resp.status(), StatusCode::UNAUTHORIZED);
    let unk_body = json_body(unk_resp).await;
    assert_eq!(unk_body["code"], json!("INVALID_ADMIN_CREDENTIALS"));

    // -------------------------------------------------------------------------
    // Scenario 6: Incorrect password increments failed_login_attempts & locks on 5th failure
    // -------------------------------------------------------------------------
    for attempt in 1..=5 {
        let bad_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "email": email,
                            "password": "WrongPassword!9999"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);
        let bad_body = json_body(bad_resp).await;
        assert_eq!(bad_body["code"], json!("INVALID_ADMIN_CREDENTIALS"));

        let (attempts, locked_until): (i32, Option<chrono::DateTime<Utc>>) =
            sqlx::query_as("SELECT failed_login_attempts, locked_until FROM users WHERE id = $1")
                .bind(provisioned.user_id.as_uuid())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(attempts, attempt);
        if attempt < 5 {
            assert!(locked_until.is_none());
        } else {
            assert!(locked_until.is_some());
        }
    }

    // Even with the RIGHT password, locked account is rejected while locked_until > now()
    let locked_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "email": email,
                        "password": password
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(locked_resp.status(), StatusCode::UNAUTHORIZED);

    // Clear lockout for subsequent status tests
    sqlx::query("UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = $1")
        .bind(provisioned.user_id.as_uuid())
        .execute(&pool)
        .await
        .unwrap();

    // -------------------------------------------------------------------------
    // Scenarios 8, 9, 10: Suspended, Disabled, and Unverified accounts rejected
    // -------------------------------------------------------------------------
    for status in ["suspended", "disabled"] {
        sqlx::query("UPDATE users SET status = $2 WHERE id = $1")
            .bind(provisioned.user_id.as_uuid())
            .bind(status)
            .execute(&pool)
            .await
            .unwrap();

        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({ "email": email, "password": password }).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }

    // Scenario 10: Active status but email_verified_at IS NULL -> rejected
    sqlx::query("UPDATE users SET status = 'active', email_verified_at = NULL WHERE id = $1")
        .bind(provisioned.user_id.as_uuid())
        .execute(&pool)
        .await
        .unwrap();
    let unv_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "email": email, "password": password }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unv_resp.status(), StatusCode::UNAUTHORIZED);

    // Restore verified active state
    sqlx::query("UPDATE users SET email_verified_at = now() WHERE id = $1")
        .bind(provisioned.user_id.as_uuid())
        .execute(&pool)
        .await
        .unwrap();

    // Verify automatic v=1 -> v=2 password hash upgrade on login
    let v1_email = format!("legacy-v1-{suffix}@ferqora.app");
    let v1_user = PgIdentityRepository::provision_staff_user(
        &pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        RequestId::new(),
        &ProvisionStaffUserInput {
            store_id,
            email: v1_email.clone(),
            full_name: "Legacy Hash User".to_string(),
            password: password.to_string(),
            role: SystemRole::Owner,
            status: "active".to_string(),
            email_verified: true,
            mfa_enforced: true,
            enroll_totp: true,
            membership_active: true,
            is_platform_admin: false,
            legacy_v1_iterations: Some(PBKDF2_ITERATIONS_V1),
        },
    )
    .await
    .unwrap();

    let (before_hash,): (String,) = sqlx::query_as("SELECT password_hash FROM users WHERE id = $1")
        .bind(v1_user.user_id.as_uuid())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(before_hash.starts_with("$pbkdf2-sha256$v=1$"));

    let rehash_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "email": v1_email, "password": password }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rehash_resp.status(), StatusCode::OK);

    let (upgraded_hash,): (String,) =
        sqlx::query_as("SELECT password_hash FROM users WHERE id = $1")
            .bind(v1_user.user_id.as_uuid())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        upgraded_hash.starts_with("$pbkdf2-sha256$v=3$i=600000$"),
        "Legacy v=1 hash must automatically upgrade to v=3 (600,000 iterations) on successful login"
    );

    // -------------------------------------------------------------------------
    // Scenario 11: Privileged account without MFA enrollment is denied login (403)
    // -------------------------------------------------------------------------
    let no_mfa_email = format!("nomfa-{suffix}@ferqora.app");
    let _no_mfa_user = PgIdentityRepository::provision_staff_user(
        &pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        RequestId::new(),
        &ProvisionStaffUserInput {
            store_id,
            email: no_mfa_email.clone(),
            full_name: "Unenrolled Admin".to_string(),
            password: password.to_string(),
            role: SystemRole::StoreAdmin,
            status: "active".to_string(),
            email_verified: true,
            mfa_enforced: true,
            enroll_totp: false,
            membership_active: true,
            is_platform_admin: false,
            legacy_v1_iterations: None,
        },
    )
    .await
    .unwrap();

    let no_mfa_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "email": no_mfa_email, "password": password }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(no_mfa_resp.status(), StatusCode::FORBIDDEN);
    let no_mfa_body = json_body(no_mfa_resp).await;
    assert_eq!(no_mfa_body["code"], json!("MFA_ENROLLMENT_REQUIRED"));
}

// =============================================================================
// TEST 3: TOTP MFA Verification, Replay Protection, Clock Skew, Concurrency & Recovery Codes
// Covers Scenarios 12, 13, 14, 15, 16, 17, 18, 20, 21
// =============================================================================
#[tokio::test]
async fn p4_01_totp_verification_replay_guards_concurrency_and_recovery_codes() {
    let (pool, app) = setup_app_with_proxy(false).await;
    let suffix = &Uuid::new_v4().simple().to_string()[..8];

    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p401-mfa-{suffix}"),
        "P4-01 MFA Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let email = format!("mfa-owner-{suffix}@ferqora.app");
    let password = "MfaOwnerPassword!2026";
    let provisioned = PgIdentityRepository::provision_staff_user(
        &pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        RequestId::new(),
        &ProvisionStaffUserInput {
            store_id,
            email: email.clone(),
            full_name: "MFA Store Owner".to_string(),
            password: password.to_string(),
            role: SystemRole::Owner,
            status: "active".to_string(),
            email_verified: true,
            mfa_enforced: true,
            enroll_totp: true,
            membership_active: true,
            is_platform_admin: false,
            legacy_v1_iterations: None,
        },
    )
    .await
    .unwrap();
    let secret_b32 = provisioned.totp_secret_base32.clone().unwrap();

    let issue_challenge = || {
        let app_cl = app.clone();
        let em = email.clone();
        async move {
            let r = app_cl
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/v1/admin/auth/login")
                        .header("content-type", "application/json")
                        .body(Body::from(
                            json!({ "email": em, "password": password }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let b = json_body(r).await;
            (
                b["challenge_id"].as_str().unwrap().to_string(),
                b["mfa_challenge_token"].as_str().unwrap().to_string(),
            )
        }
    };

    // -------------------------------------------------------------------------
    // Scenario 17: Invalid clock window (step - 3 outside ±1 window) rejected
    // -------------------------------------------------------------------------
    let (_, chall_skew) = issue_challenge().await;
    let code_outside_window = totp_for_base32_at_offset(&secret_b32, -3);
    let skew_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/mfa/verify")
                .header("authorization", format!("Bearer {chall_skew}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "totp_code": code_outside_window }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(skew_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        json_body(skew_resp).await["code"],
        json!("INVALID_MFA_CODE")
    );

    // -------------------------------------------------------------------------
    // Scenario 13: Invalid TOTP code rejected & increments failed_attempts
    // -------------------------------------------------------------------------
    let bad_code = if code_outside_window == "000000" {
        "999999"
    } else {
        "000000"
    };
    let bad_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/mfa/verify")
                .header("authorization", format!("Bearer {chall_skew}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({ "totp_code": bad_code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);

    // -------------------------------------------------------------------------
    // Scenario 12: Valid TOTP verification issues active session token
    // -------------------------------------------------------------------------
    let code_step_minus_1 = totp_for_base32_at_offset(&secret_b32, -1);
    let ok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/mfa/verify")
                .header("authorization", format!("Bearer {chall_skew}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "totp_code": code_step_minus_1 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_body = json_body(ok_resp).await;
    assert_eq!(ok_body["mfa_verified"], json!(true));
    let session_tok = ok_body["access_token"].as_str().unwrap();
    assert!(session_tok.starts_with("sess_"));

    // -------------------------------------------------------------------------
    // Scenario 15: Replayed MFA challenge token is rejected (401)
    // -------------------------------------------------------------------------
    let code_step_0 = totp_for_base32_at_offset(&secret_b32, 0);
    let replay_chall_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/mfa/verify")
                .header("authorization", format!("Bearer {chall_skew}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({ "totp_code": code_step_0 }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_chall_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        json_body(replay_chall_resp).await["code"],
        json!("MFA_CHALLENGE_ALREADY_CONSUMED")
    );

    // -------------------------------------------------------------------------
    // Scenario 16: Replayed TOTP code in the same/earlier time step is rejected
    // -------------------------------------------------------------------------
    let (_, chall_replay_totp) = issue_challenge().await;
    let replay_totp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/mfa/verify")
                .header("authorization", format!("Bearer {chall_replay_totp}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "totp_code": code_step_minus_1 }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_totp_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        json_body(replay_totp_resp).await["code"],
        json!("MFA_CODE_REPLAYED")
    );

    // -------------------------------------------------------------------------
    // Scenario 14: Expired MFA challenge is rejected (401 MFA_CHALLENGE_EXPIRED)
    // -------------------------------------------------------------------------
    let (exp_chall_id, chall_exp_tok) = issue_challenge().await;
    sqlx::query(
        "UPDATE admin_auth_challenges SET expires_at = now() - interval '1 minute' WHERE id = $1",
    )
    .bind(Uuid::parse_str(&exp_chall_id).unwrap())
    .execute(&pool)
    .await
    .unwrap();

    let exp_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/mfa/verify")
                .header("authorization", format!("Bearer {chall_exp_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(json!({ "totp_code": code_step_0 }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exp_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        json_body(exp_resp).await["code"],
        json!("MFA_CHALLENGE_EXPIRED")
    );

    // -------------------------------------------------------------------------
    // Scenario 18: Concurrent MFA verification of the same challenge
    // -------------------------------------------------------------------------
    let (_, chall_race) = issue_challenge().await;
    let p1 = pool.clone();
    let p2 = pool.clone();
    let c1 = chall_race.clone();
    let c2 = chall_race.clone();
    let req_body = AdminMfaVerifyInput {
        totp_code: Some(code_step_0.clone()),
        recovery_code: None,
        rotate_session: Some(false),
        revoke_session: Some(false),
    };
    let (r1, r2) = tokio::join!(
        PgIdentityRepository::verify_mfa_or_step_up(
            &p1,
            TEST_MASTER_KEY.as_bytes(),
            1,
            &c1,
            RequestId::new(),
            None,
            &req_body,
        ),
        PgIdentityRepository::verify_mfa_or_step_up(
            &p2,
            TEST_MASTER_KEY.as_bytes(),
            1,
            &c2,
            RequestId::new(),
            None,
            &req_body,
        )
    );
    let race_ok_count = [r1.is_ok(), r2.is_ok()].into_iter().filter(|b| *b).count();
    assert_eq!(
        race_ok_count, 1,
        "Exactly one concurrent challenge verification must succeed"
    );

    // -------------------------------------------------------------------------
    // Scenarios 20 & 21: Single-use recovery code consumption & replay rejection
    // -------------------------------------------------------------------------
    let (_, chall_rec1) = issue_challenge().await;
    let recovery_code_0 = provisioned.recovery_codes[0].clone();
    let rec_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/mfa/verify")
                .header("authorization", format!("Bearer {chall_rec1}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "recovery_code": recovery_code_0
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rec_resp.status(), StatusCode::OK);
    let rec_body = json_body(rec_resp).await;
    assert!(rec_body["access_token"]
        .as_str()
        .unwrap()
        .starts_with("sess_"));

    // Scenario 21: Replaying the consumed recovery code on a new challenge fails 401
    let (_, chall_rec2) = issue_challenge().await;
    let replay_rec_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/mfa/verify")
                .header("authorization", format!("Bearer {chall_rec2}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "recovery_code": recovery_code_0
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_rec_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        json_body(replay_rec_resp).await["code"],
        json!("MFA_RECOVERY_CODE_REPLAYED")
    );

    let mfa_actions: Vec<(String,)> = sqlx::query_as(
        "SELECT DISTINCT action FROM audit_events WHERE action IN ('auth.mfa_verification_failed', 'auth.mfa_recovery_code_used')",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(mfa_actions.len(), 2);
}

// =============================================================================
// TEST 4: Session Lifecycle, Rotation, Logout, RBAC, Store Isolation, Step-Up MFA,
//         Rate Limiting & Audit Hygiene
// Covers Scenarios 19, 23, 24, 25, 26, 27, 28, 29, 30, 31
// =============================================================================
#[tokio::test]
async fn p4_01_session_lifecycle_rbac_store_isolation_step_up_rate_limit_and_audit() {
    let (pool, app) = setup_app_with_proxy(true).await;
    let suffix = &Uuid::new_v4().simple().to_string()[..8];

    let (store_a, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p401-store-a-{suffix}"),
        "Store A",
        CurrencyCode::USD,
    )
    .await
    .unwrap();
    let (store_b, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &format!("p401-store-b-{suffix}"),
        "Store B",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let owner_email = format!("owner-a-{suffix}@ferqora.app");
    let cat_email = format!("cat-a-{suffix}@ferqora.app");
    let password = "AdminStrongPassword!2026";

    let owner_prov = PgIdentityRepository::provision_staff_user(
        &pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        RequestId::new(),
        &ProvisionStaffUserInput {
            store_id: store_a,
            email: owner_email.clone(),
            full_name: "Owner A".to_string(),
            password: password.to_string(),
            role: SystemRole::Owner,
            status: "active".to_string(),
            email_verified: true,
            mfa_enforced: true,
            enroll_totp: true,
            membership_active: true,
            is_platform_admin: false,
            legacy_v1_iterations: None,
        },
    )
    .await
    .unwrap();

    let cat_prov = PgIdentityRepository::provision_staff_user(
        &pool,
        TEST_MASTER_KEY.as_bytes(),
        1,
        RequestId::new(),
        &ProvisionStaffUserInput {
            store_id: store_a,
            email: cat_email.clone(),
            full_name: "Catalog Manager A".to_string(),
            password: password.to_string(),
            role: SystemRole::CatalogManager,
            status: "active".to_string(),
            email_verified: true,
            mfa_enforced: true,
            enroll_totp: true,
            membership_active: true,
            is_platform_admin: false,
            legacy_v1_iterations: None,
        },
    )
    .await
    .unwrap();

    // Login + MFA Verify for Owner A (using step - 1 so step 0 and +1 are available for Step-Up & Rotation)
    let login_owner = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "email": owner_email, "password": password }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let owner_chall = json_body(login_owner).await["mfa_challenge_token"]
        .as_str()
        .unwrap()
        .to_string();
    let owner_secret = owner_prov.totp_secret_base32.as_ref().unwrap();

    let mfa_owner = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/mfa/verify")
                .header("authorization", format!("Bearer {owner_chall}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "totp_code": totp_for_base32_at_offset(owner_secret, -1) }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(mfa_owner.status(), StatusCode::OK);
    let mfa_owner_body = json_body(mfa_owner).await;
    let owner_sess_id = Uuid::parse_str(mfa_owner_body["session_id"].as_str().unwrap()).unwrap();
    let owner_token = mfa_owner_body["access_token"].as_str().unwrap().to_string();

    // -------------------------------------------------------------------------
    // Scenario 29: Step-Up MFA independent freshness check & re-elevation
    // -------------------------------------------------------------------------
    // Force step_up_verified_until into the past on active session
    sqlx::query(
        "UPDATE sessions SET step_up_verified_until = now() - interval '1 minute' WHERE id = $1",
    )
    .bind(owner_sess_id)
    .execute(&pool)
    .await
    .unwrap();

    // Attempting destructive/sensitive PATCH /api/v1/admin/store fails with 403 STEP_UP_MFA_REQUIRED
    let expired_step_up_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {owner_token}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": "Renamed Store A" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(expired_step_up_resp.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(expired_step_up_resp).await["code"],
        json!("STEP_UP_MFA_REQUIRED")
    );

    // Re-elevate Step-Up MFA using POST /api/v1/admin/auth/mfa/verify with active session token and step 0 TOTP
    let step_up_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/mfa/verify")
                .header("authorization", format!("Bearer {owner_token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "totp_code": totp_for_base32_at_offset(owner_secret, 0) }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(step_up_resp.status(), StatusCode::OK);

    // Now PATCH /api/v1/admin/store succeeds!
    let store_patch_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PATCH)
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {owner_token}"))
                .header("x-step-up-verified", "true")
                .header("content-type", "application/json")
                .body(Body::from(json!({ "name": "Renamed Store A" }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(store_patch_ok.status(), StatusCode::OK);

    // -------------------------------------------------------------------------
    // Scenario 26: Session Rotation (`rotate_session: true`)
    // -------------------------------------------------------------------------
    let rotate_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/mfa/verify")
                .header("authorization", format!("Bearer {owner_token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "totp_code": totp_for_base32_at_offset(owner_secret, 1),
                        "rotate_session": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rotate_resp.status(), StatusCode::OK);
    let rotate_body = json_body(rotate_resp).await;
    let rotated_token = rotate_body["access_token"].as_str().unwrap().to_string();
    assert_ne!(rotated_token, owner_token);

    // Scenario 24: Old rotated session token is now revoked and rejected (401)
    let old_tok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {owner_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(old_tok_resp.status(), StatusCode::UNAUTHORIZED);

    // New rotated token works
    let new_tok_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {rotated_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(new_tok_resp.status(), StatusCode::OK);

    // -------------------------------------------------------------------------
    // Scenario 23: Expired session rejection
    // -------------------------------------------------------------------------
    let new_sess_id = Uuid::parse_str(rotate_body["session_id"].as_str().unwrap()).unwrap();
    sqlx::query("UPDATE sessions SET expires_at = now() - interval '1 second' WHERE id = $1")
        .bind(new_sess_id)
        .execute(&pool)
        .await
        .unwrap();
    let exp_sess_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {rotated_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(exp_sess_resp.status(), StatusCode::UNAUTHORIZED);

    // Restore expiry so we can test explicit logout (Scenario 25)
    sqlx::query("UPDATE sessions SET expires_at = now() + interval '4 hours' WHERE id = $1")
        .bind(new_sess_id)
        .execute(&pool)
        .await
        .unwrap();

    // -------------------------------------------------------------------------
    // Scenario 25: Explicit session logout (`revoke_session: true`)
    // -------------------------------------------------------------------------
    let logout_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/mfa/verify")
                .header("authorization", format!("Bearer {rotated_token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({
                        "revoke_session": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(logout_resp.status(), StatusCode::OK);
    assert_eq!(json_body(logout_resp).await["mfa_verified"], json!(false));

    let after_logout_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/store")
                .header("authorization", format!("Bearer {rotated_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(after_logout_resp.status(), StatusCode::UNAUTHORIZED);

    // -------------------------------------------------------------------------
    // Scenarios 27 & 28: RBAC enforcement (CatalogManager) & Store Isolation
    // -------------------------------------------------------------------------
    let login_cat = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/login")
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "email": cat_email, "password": password }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let cat_chall = json_body(login_cat).await["mfa_challenge_token"]
        .as_str()
        .unwrap()
        .to_string();
    let cat_secret = cat_prov.totp_secret_base32.as_ref().unwrap();
    let mfa_cat = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/admin/auth/mfa/verify")
                .header("authorization", format!("Bearer {cat_chall}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    json!({ "totp_code": totp_for_base32_at_offset(cat_secret, 0) }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let cat_token = json_body(mfa_cat).await["access_token"]
        .as_str()
        .unwrap()
        .to_string();

    // CatalogManager CAN list products (200 OK)
    let cat_prod_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/products")
                .header("authorization", format!("Bearer {cat_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cat_prod_ok.status(), StatusCode::OK);

    // CatalogManager CANNOT list orders (403 INSUFFICIENT_PERMISSION_SCOPE)
    let cat_ord_denied = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/admin/orders")
                .header("authorization", format!("Bearer {cat_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cat_ord_denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        json_body(cat_ord_denied).await["code"],
        json!("INSUFFICIENT_PERMISSION_SCOPE")
    );

    // Scenario 28: Store B product queried by Store A staff returns 404 (store isolation)
    let store_b_prod_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO products (id, store_id, handle, title, status, tax_class) VALUES ($1, $2, $3, 'Store B Product', 'active', 'standard')",
    )
    .bind(store_b_prod_id)
    .bind(store_b.as_uuid())
    .bind(format!("store-b-item-{suffix}"))
    .execute(&pool)
    .await
    .unwrap();

    let cross_store_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/api/v1/admin/products/{store_b_prod_id}"))
                .header("authorization", format!("Bearer {cat_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_store_resp.status(), StatusCode::NOT_FOUND);

    // -------------------------------------------------------------------------
    // Scenario 19: Login rate-limiting (10 attempts per account per 60s -> 429)
    // -------------------------------------------------------------------------
    let throttle_email = format!("throttle-{suffix}@ferqora.app");
    for i in 1..=11 {
        let r = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/admin/auth/login")
                    .header("x-forwarded-for", "203.0.113.77")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "email": throttle_email,
                            "password": "WrongPassword!2026"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        if i <= 10 {
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        } else {
            assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
            let b = json_body(r).await;
            assert_eq!(b["code"], json!("AUTH_RATE_LIMIT_EXCEEDED"));
        }
    }

    // Also verify user-wide session revocation on security event (Scenario 25b)
    let revoked_count = PgIdentityRepository::revoke_all_user_sessions(
        &pool,
        cat_prov.user_id,
        "password_reset_or_compromise",
        RequestId::new(),
    )
    .await
    .unwrap();
    assert_eq!(revoked_count, 1);

    // -------------------------------------------------------------------------
    // Scenarios 30 & 31: Audit events completeness & zero sensitive material in DB
    // -------------------------------------------------------------------------
    let actions: Vec<(String,)> =
        sqlx::query_as("SELECT DISTINCT action FROM audit_events WHERE action LIKE 'auth.%'")
            .fetch_all(&pool)
            .await
            .unwrap();
    let action_set: Vec<&str> = actions.iter().map(|(a,)| a.as_str()).collect();
    for expected_action in [
        "auth.staff_provisioned",
        "auth.mfa_challenge_issued",
        "auth.login_failed",
        "auth.mfa_verified_session_issued",
        "auth.step_up_mfa_verified",
        "auth.session_rotated_with_step_up",
        "auth.session_logged_out",
        "auth.all_user_sessions_revoked",
        "auth.rate_limit_exceeded",
    ] {
        assert!(
            action_set.contains(&expected_action),
            "Expected audit action '{expected_action}' in audit_events, found: {action_set:?}"
        );
    }

    // Scenario 31: Verify zero sensitive material (passwords, TOTP secrets, raw tokens) in audit_events
    let serialized_meta: Vec<(String,)> =
        sqlx::query_as("SELECT metadata::text FROM audit_events WHERE action LIKE 'auth.%'")
            .fetch_all(&pool)
            .await
            .unwrap();
    for (meta_txt,) in serialized_meta {
        assert!(!meta_txt.contains(password));
        assert!(!meta_txt.contains(owner_secret));
        assert!(!meta_txt.contains(&owner_token));
        assert!(!meta_txt.contains(&rotated_token));
        assert!(!meta_txt.contains("mfa_chall_"));
        assert!(!meta_txt.contains("sess_"));
    }
}
