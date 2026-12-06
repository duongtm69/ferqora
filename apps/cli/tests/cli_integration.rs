//! P5-01 `ferqora` CLI Unit & Live PostgreSQL 16 Integration Suite (`apps/cli/tests/cli_integration.rs`).

use std::{collections::HashMap, env, fs, process::Command};

use ferqora_cli::{
    create_storefront_publishable_key, parse_postgres_url, run_doctor, validate_config,
    version_report, CheckStatus,
};
use ferqora_foundation::{
    verify_production_runtime_db_identity, CurrencyCode, MigrationRunner, LATEST_SCHEMA_VERSION,
};
use ferqora_identity::PgIdentityRepository;
use ferqora_store::PgStoreRepository;
use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

#[test]
fn cli_parses_postgres_urls_and_validates_production_secrets_and_file_mounts() {
    let parsed = parse_postgres_url(
        "postgres://ferqora:s3cr3t@pg.internal:5433/ferqora_prod?sslmode=require",
    )
    .expect("valid pg url");
    assert_eq!(parsed.user, "ferqora");
    assert_eq!(parsed.password.as_deref(), Some("s3cr3t"));
    assert_eq!(parsed.host, "pg.internal");
    assert_eq!(parsed.port, 5433);
    assert_eq!(parsed.dbname, "ferqora_prod");

    assert!(parse_postgres_url("mysql://root:pass@localhost/db").is_err());

    // Production config MUST fail closed when dev credentials or missing stripe webhook secret are supplied
    let mut bad_prod = HashMap::new();
    bad_prod.insert("FERQORA_ENV".to_string(), "production".to_string());
    bad_prod.insert(
        "DATABASE_URL".to_string(),
        "postgres://ferqora:ferqora_dev_only@postgres:5432/ferqora".to_string(),
    );
    bad_prod.insert(
        "FERQORA_MASTER_KEY".to_string(),
        "prod_master_key_with_high_entropy_more_than_32_chars".to_string(),
    );
    bad_prod.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "prod_session_secret_with_high_entropy_over_32_chars".to_string(),
    );
    let rep_bad = validate_config(&bad_prod);
    assert!(!rep_bad.valid);

    // Valid production config using *_FILE secret mount must pass and NEVER leak secrets
    let tmp_secret_path =
        env::temp_dir().join(format!("ferqora_cli_secret_{}.txt", Uuid::new_v4()));
    let secret_value = "file_mounted_master_key_with_high_entropy_0123456789";
    fs::write(&tmp_secret_path, format!("{secret_value}\n")).unwrap();

    let mut good_prod = HashMap::new();
    good_prod.insert("FERQORA_ENV".to_string(), "production".to_string());
    good_prod.insert(
        "DATABASE_URL".to_string(),
        "postgres://ferqora:strong_pg_pass_999@postgres:5432/ferqora".to_string(),
    );
    good_prod.insert(
        "FERQORA_MASTER_KEY_FILE".to_string(),
        tmp_secret_path.display().to_string(),
    );
    good_prod.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "prod_session_secret_with_high_entropy_over_32_chars".to_string(),
    );
    good_prod.insert(
        "FERQORA_STRIPE_WEBHOOK_SECRET".to_string(),
        "whsec_live_high_entropy_signing_key_99887766".to_string(),
    );
    good_prod.insert(
        "FERQORA_CORS_ALLOWED_ORIGINS".to_string(),
        "https://shop.example.com".to_string(),
    );
    good_prod.insert(
        "FERQORA_PUBLIC_DOMAIN".to_string(),
        "shop.example.com".to_string(),
    );

    let rep_good = validate_config(&good_prod);
    let _ = fs::remove_file(&tmp_secret_path);
    assert!(
        rep_good.valid,
        "Expected valid prod config, got: {rep_good:?}"
    );
    let serialized = serde_json::to_string(&rep_good).unwrap();
    assert!(!serialized.contains(secret_value));
    assert!(!serialized.contains("strong_pg_pass_999"));
}

#[tokio::test]
async fn cli_doctor_and_storefront_key_creation_work_against_live_pg16() {
    let db_url = env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test".to_string()
    });
    let pool = sqlx::PgPool::connect(&db_url).await.unwrap();
    MigrationRunner::run_pending_migrations(&pool)
        .await
        .unwrap();

    let mut vars = HashMap::new();
    vars.insert("FERQORA_ENV".to_string(), "test".to_string());
    vars.insert("DATABASE_URL".to_string(), db_url);
    vars.insert(
        "FERQORA_MASTER_KEY".to_string(),
        "cli_test_master_key_with_32_characters_minimum_ok!".to_string(),
    );
    vars.insert(
        "FERQORA_SESSION_SECRET".to_string(),
        "cli_test_session_secret_with_32_characters_min_ok!".to_string(),
    );
    vars.insert(
        "FERQORA_CORS_ALLOWED_ORIGINS".to_string(),
        "http://localhost:8080".to_string(),
    );

    let doctor = run_doctor(&vars, None).await;
    assert_eq!(doctor.overall, CheckStatus::Pass, "doctor: {doctor:?}");
    assert_eq!(doctor.expected_schema_version, LATEST_SCHEMA_VERSION);
    assert!(
        doctor
            .checks
            .iter()
            .any(|c| c.id == "queue.email_deliveries" && c.status == CheckStatus::Pass),
        "expected queue.email_deliveries PASS in doctor: {doctor:?}"
    );
    let doctor_json = serde_json::to_string(&doctor).unwrap();
    assert!(!doctor_json.contains("cli_test_master_key"));
    assert!(!doctor_json.contains("cli_test_session_secret"));
    assert!(!doctor_json.contains("ferqora_dev_only"));

    // Verify version report
    let ver = version_report();
    assert_eq!(ver.schema_version, LATEST_SCHEMA_VERSION);
    assert_eq!(ver.msrv, "1.89.0");

    // Verify storefront publishable key minting authenticates against Storefront auth
    let sfx = &Uuid::new_v4().simple().to_string()[..8];
    let slug = format!("cli-store-{sfx}");
    let (store_id, _) = PgStoreRepository::create_store_with_default_channel(
        &pool,
        &slug,
        "CLI Key Store",
        CurrencyCode::USD,
    )
    .await
    .unwrap();

    let key_rep = create_storefront_publishable_key(&pool, &slug, "Primary Key")
        .await
        .unwrap();
    assert_eq!(key_rep.store_id, store_id);
    assert!(key_rep.publishable_key.starts_with("pk_live_"));

    let principal =
        PgIdentityRepository::authenticate_storefront_key(&pool, &key_rep.publishable_key)
            .await
            .expect("minted publishable key must authenticate");
    assert_eq!(principal.store_id(), store_id);

    // Verify compiled `ferqora` binary rejects --password flag cleanly
    let bin = env!("CARGO_BIN_EXE_ferqora");
    let out_ver = Command::new(bin)
        .args(["version", "--json"])
        .output()
        .unwrap();
    assert!(out_ver.status.success());
    assert!(String::from_utf8_lossy(&out_ver.stdout).contains("schema_version"));

    let out_bad_pw = Command::new(bin)
        .args([
            "bootstrap-admin",
            "--store-slug",
            "x",
            "--store-name",
            "X",
            "--email",
            "a@b.com",
            "--full-name",
            "A",
            "--password",
            "forbidden_cli_flag",
        ])
        .output()
        .unwrap();
    assert!(!out_bad_pw.status.success());
    assert!(String::from_utf8_lossy(&out_bad_pw.stderr).contains("PASSWORD_CLI_ARG_FORBIDDEN"));
}

#[test]
fn cli_scaffolds_and_validates_themes_and_extensions_with_safety_guards() {
    let bin = env!("CARGO_BIN_EXE_ferqora");
    let work_dir = env::temp_dir().join(format!("ferqora_p502_cli_{}", Uuid::new_v4()));
    fs::create_dir_all(&work_dir).unwrap();

    // 1. Theme init & validate
    let theme_dir = work_dir.join("nordic-shop");
    let out_ti = Command::new(bin)
        .args([
            "theme",
            "init",
            "nordic-shop",
            "--dir",
            theme_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out_ti.status.success(),
        "theme init failed: {}",
        String::from_utf8_lossy(&out_ti.stderr)
    );
    let ti_json: serde_json::Value = serde_json::from_slice(&out_ti.stdout).unwrap();
    assert_eq!(ti_json["identifier"], "nordic-shop");
    assert!(theme_dir.join("theme.json").is_file());
    assert!(theme_dir.join("theme.config.json").is_file());

    // Overwrite protection without --force
    let out_ti_dup = Command::new(bin)
        .args([
            "theme",
            "init",
            "nordic-shop",
            "--dir",
            theme_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out_ti_dup.status.success());
    assert!(String::from_utf8_lossy(&out_ti_dup.stderr).contains("TARGET_DIRECTORY_EXISTS"));

    // Explicit --force overwrite succeeds
    let out_ti_force = Command::new(bin)
        .args([
            "theme",
            "init",
            "nordic-shop",
            "--dir",
            theme_dir.to_str().unwrap(),
            "--force",
        ])
        .output()
        .unwrap();
    assert!(out_ti_force.status.success());

    // Valid theme passes `ferqora theme validate`
    let out_tv = Command::new(bin)
        .args(["theme", "validate", theme_dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out_tv.status.success(),
        "theme validate failed: {}",
        String::from_utf8_lossy(&out_tv.stdout)
    );
    let tv_json: serde_json::Value = serde_json::from_slice(&out_tv.stdout).unwrap();
    assert_eq!(tv_json["valid"], true);
    assert_eq!(tv_json["validation_scope"], "static_only");
    assert_eq!(tv_json["normalized_etag"].as_str().unwrap().len(), 64);

    // Invalid theme (XSS payload) fails `ferqora theme validate` with non-zero exit code
    let bad_theme_dir = work_dir.join("bad-theme");
    fs::create_dir_all(&bad_theme_dir).unwrap();
    fs::write(
        bad_theme_dir.join("theme.json"),
        r#"{"schema_version":1,"theme_id":"bad-theme","name":"Bad","theme_version":"1.0.0","compatibility_version":"^1.0.0"}"#,
    )
    .unwrap();
    fs::write(
        bad_theme_dir.join("theme.config.json"),
        r##"{"tokens":{"colors":{"bg_canvas":"#FFFFFF"}},"sections":{"hero":{"type":"hero","heading":"<script>alert(1)</script>"}}}"##,
    )
    .unwrap();
    let out_tv_bad = Command::new(bin)
        .args([
            "theme",
            "validate",
            bad_theme_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!out_tv_bad.status.success());
    let tv_bad_json: serde_json::Value = serde_json::from_slice(&out_tv_bad.stdout).unwrap();
    assert_eq!(tv_bad_json["valid"], false);

    // 2. Extension init & validate
    let ext_dir = work_dir.join("acme-sync");
    let out_ei = Command::new(bin)
        .args([
            "extension",
            "init",
            "com.acme.sync",
            "--dir",
            ext_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out_ei.status.success(),
        "extension init failed: {}",
        String::from_utf8_lossy(&out_ei.stderr)
    );
    let ei_json: serde_json::Value = serde_json::from_slice(&out_ei.stdout).unwrap();
    assert_eq!(ei_json["identifier"], "com.acme.sync");
    assert!(ext_dir.join("ferqora.extension.json").is_file());

    // Valid extension passes `ferqora extension validate` and marks static_only
    let out_ev = Command::new(bin)
        .args(["extension", "validate", ext_dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out_ev.status.success(),
        "extension validate failed: {}",
        String::from_utf8_lossy(&out_ev.stdout)
    );
    let ev_json: serde_json::Value = serde_json::from_slice(&out_ev.stdout).unwrap();
    assert_eq!(ev_json["valid"], true);
    assert_eq!(ev_json["validation_scope"], "static_only");

    // Privileged admin scope (`apps.manage`) rejected with non-zero exit code
    let bad_ext_dir = work_dir.join("bad-ext");
    fs::create_dir_all(&bad_ext_dir).unwrap();
    fs::write(
        bad_ext_dir.join("ferqora.extension.json"),
        r#"{"schema_version":1,"app_identifier":"com.evil.app","name":"Evil","description":"Tries privilege escalation","version":"1.0.0","publisher":"Evil","license":"Apache-2.0","sdk_constraint":"^1.0.0","permissions":["apps.manage"],"supported_events":["order.placed.v1"]}"#,
    )
    .unwrap();
    let out_ev_bad = Command::new(bin)
        .args([
            "extension",
            "validate",
            bad_ext_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!out_ev_bad.status.success());
    let ev_bad_json: serde_json::Value = serde_json::from_slice(&out_ev_bad.stdout).unwrap();
    assert_eq!(ev_bad_json["valid"], false);

    // 3. Invalid names & path traversal rejected
    let out_trav = Command::new(bin)
        .args(["theme", "init", "good-name", "--dir", "../escape-attempt"])
        .output()
        .unwrap();
    assert!(!out_trav.status.success());
    assert!(String::from_utf8_lossy(&out_trav.stderr).contains("PATH_TRAVERSAL_FORBIDDEN"));

    let out_bad_name = Command::new(bin)
        .args(["extension", "init", "../evil/name"])
        .output()
        .unwrap();
    assert!(!out_bad_name.status.success());
    assert!(String::from_utf8_lossy(&out_bad_name.stderr).contains("INVALID_EXTENSION_NAME"));

    let _ = fs::remove_dir_all(&work_dir);
}

#[tokio::test]
async fn cli_migrate_enforces_production_runtime_role_and_reconciles_identity() {
    let base_url = env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test".to_string()
    });
    let suffix = &Uuid::new_v4().simple().to_string()[..10];
    let db_name = format!("fq_cli_r2_{suffix}");
    let runtime_user = format!("fq_cli_app_{suffix}");
    let runtime_pass = format!("r2_cli_runtime_pass_{suffix}");

    let (prefix, _) = base_url
        .rsplit_once('/')
        .expect("DATABASE_URL must contain /dbname");
    let admin_url = format!("{prefix}/postgres");
    let iso_url = format!("{prefix}/{db_name}");

    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .expect("connect postgres admin db");
    sqlx::query(&format!(r#"CREATE DATABASE "{db_name}""#))
        .execute(&admin_pool)
        .await
        .expect("create isolated cli test db");

    let bin = env!("CARGO_BIN_EXE_ferqora");

    // 1. Production mode with missing POSTGRES_RUNTIME_USER / PASSWORD -> MUST FAIL CLOSED
    let out_missing = Command::new(bin)
        .args(["migrate", "--json"])
        .env("DATABASE_URL", &iso_url)
        .env("FERQORA_ENV", "production")
        .env_remove("POSTGRES_RUNTIME_USER")
        .env_remove("POSTGRES_RUNTIME_PASSWORD")
        .output()
        .unwrap();
    assert!(!out_missing.status.success());
    let missing_err = String::from_utf8_lossy(&out_missing.stderr);
    assert!(
        missing_err.contains("MISSING_PRODUCTION_RUNTIME_DB_CREDENTIALS"),
        "expected MISSING_PRODUCTION_RUNTIME_DB_CREDENTIALS, got: {missing_err}"
    );

    // 2. Partial credentials (only user or only password) -> MUST FAIL CLOSED even in development
    let out_user_only = Command::new(bin)
        .args(["migrate", "--json"])
        .env("DATABASE_URL", &iso_url)
        .env("FERQORA_ENV", "development")
        .env("POSTGRES_RUNTIME_USER", &runtime_user)
        .env_remove("POSTGRES_RUNTIME_PASSWORD")
        .output()
        .unwrap();
    assert!(!out_user_only.status.success());
    assert!(
        String::from_utf8_lossy(&out_user_only.stderr).contains("PARTIAL_RUNTIME_DB_CREDENTIALS")
    );

    let out_pass_only = Command::new(bin)
        .args(["migrate", "--json"])
        .env("DATABASE_URL", &iso_url)
        .env("FERQORA_ENV", "production")
        .env_remove("POSTGRES_RUNTIME_USER")
        .env("POSTGRES_RUNTIME_PASSWORD", &runtime_pass)
        .output()
        .unwrap();
    assert!(!out_pass_only.status.success());
    let pass_only_err = String::from_utf8_lossy(&out_pass_only.stderr);
    assert!(pass_only_err.contains("PARTIAL_RUNTIME_DB_CREDENTIALS"));
    assert!(!pass_only_err.contains(&runtime_pass));

    // 3. Runtime user equal to privileged migration user (`ferqora`) -> MUST FAIL CLOSED
    let out_same_user = Command::new(bin)
        .args(["migrate", "--json"])
        .env("DATABASE_URL", &iso_url)
        .env("FERQORA_ENV", "production")
        .env("POSTGRES_RUNTIME_USER", "ferqora")
        .env("POSTGRES_RUNTIME_PASSWORD", &runtime_pass)
        .output()
        .unwrap();
    assert!(!out_same_user.status.success());
    assert!(String::from_utf8_lossy(&out_same_user.stderr)
        .contains("RUNTIME_DB_USER_MUST_DIFFER_FROM_MIGRATION_USER"));

    // 4. Non-production development mode with neither runtime var -> intentional dev PASS
    let out_dev = Command::new(bin)
        .args(["migrate", "--json"])
        .env("DATABASE_URL", &iso_url)
        .env("FERQORA_ENV", "development")
        .env_remove("POSTGRES_RUNTIME_USER")
        .env_remove("POSTGRES_RUNTIME_PASSWORD")
        .output()
        .unwrap();
    assert!(
        out_dev.status.success(),
        "dev migrate failed: {}",
        String::from_utf8_lossy(&out_dev.stderr)
    );
    let dev_json: serde_json::Value = serde_json::from_slice(&out_dev.stdout).unwrap();
    assert_eq!(dev_json["current_schema_version"], LATEST_SCHEMA_VERSION);
    assert!(dev_json["runtime_role_reconciled"].is_null());

    // 5. Production mode with valid distinct runtime credentials -> PASS & passes runtime identity guard
    let out_prod = Command::new(bin)
        .args(["migrate", "--json"])
        .env("DATABASE_URL", &iso_url)
        .env("FERQORA_ENV", "production")
        .env("POSTGRES_RUNTIME_USER", &runtime_user)
        .env("POSTGRES_RUNTIME_PASSWORD", &runtime_pass)
        .output()
        .unwrap();
    assert!(
        out_prod.status.success(),
        "prod migrate failed: {}",
        String::from_utf8_lossy(&out_prod.stderr)
    );
    let prod_stdout = String::from_utf8_lossy(&out_prod.stdout);
    assert!(!prod_stdout.contains(&runtime_pass));
    let prod_json: serde_json::Value = serde_json::from_str(&prod_stdout).unwrap();
    assert_eq!(prod_json["current_schema_version"], LATEST_SCHEMA_VERSION);
    assert_eq!(prod_json["runtime_role_reconciled"], runtime_user);

    // Connect as the reconciled runtime role and verify independent startup identity guard PASSES!
    let host_part = base_url
        .split('@')
        .nth(1)
        .unwrap()
        .rsplit_once('/')
        .unwrap()
        .0;
    let runtime_url = format!("postgres://{runtime_user}:{runtime_pass}@{host_part}/{db_name}");
    let runtime_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&runtime_url)
        .await
        .expect("connect as reconciled runtime user");
    let verified = verify_production_runtime_db_identity(&runtime_pool)
        .await
        .expect("reconciled runtime user must pass verify_production_runtime_db_identity");
    assert_eq!(verified.current_user, runtime_user);
    assert!(!verified.is_superuser);
    assert!(verified.has_runtime_role);
    assert!(!verified.has_owner_projection_role);
    assert!(!verified.can_write_owner_approvals);
    assert!(!verified.can_write_schema_version);
    runtime_pool.close().await;

    // Clean up isolated DB and role
    let _ = sqlx::query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
    )
    .bind(&db_name)
    .execute(&admin_pool)
    .await;
    let _ = sqlx::query(&format!(r#"DROP DATABASE IF EXISTS "{db_name}""#))
        .execute(&admin_pool)
        .await;
    let _ = sqlx::query(&format!(r#"DROP ROLE IF EXISTS "{runtime_user}""#))
        .execute(&admin_pool)
        .await;
    admin_pool.close().await;
}
