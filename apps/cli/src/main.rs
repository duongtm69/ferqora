use std::{collections::HashMap, env, fs, path::PathBuf, process::ExitCode};

use ferqora_api::ApiConfig;
use ferqora_cli::{
    create_storefront_publishable_key, run_backup, run_bootstrap_admin, run_doctor,
    run_extension_init, run_extension_validate, run_restore, run_theme_init, run_theme_validate,
    validate_config, version_report, CheckStatus,
};
use ferqora_foundation::{DomainError, MigrationRunner, LATEST_SCHEMA_VERSION};

fn print_usage() {
    eprintln!(
        "ferqora — FERQORA Self-Hosted Operations & Installation CLI\n\n\
         USAGE:\n\
           ferqora version [--json]\n\
           ferqora config validate [--json]\n\
           ferqora doctor [--api-url http://127.0.0.1:8080/readyz] [--json]\n\
           ferqora migrate [--json]\n\
           ferqora bootstrap-admin --store-slug <slug> --store-name <name> --email <email> --full-name <name> [--currency USD] [--create-publishable-key]\n\
           ferqora storefront-key create --store-slug <slug> [--name <label>] [--json]\n\
           ferqora backup --output <file.dump> [--json]\n\
           ferqora restore --input <file.dump> --confirm-restore <db_name> [--json]\n\
           ferqora theme init <name> [--dir <path>] [--force] [--json]\n\
           ferqora theme validate <path> [--json]\n\
           ferqora extension init <name> [--dir <path>] [--force] [--json]\n\
           ferqora extension validate <path> [--json]\n\
           ferqora migrate-import --platform <shopify|magento2> --store-slug <slug> --input <csv_file> [--json]\n\
           ferqora cloud cell-plan --slug <slug> [--region us-east|eu-central|ap-southeast] [--tier starter|growth|scale|enterprise] [--domain <fqdn>] [--json]\n\
           ferqora cloud verify-pitr --slug <slug> --sha256 <hex> --rpo-min <n> --rto-min <n> [--json]\n\
           ferqora cloud support-grant --slug <slug> --operator <email> --approval-ref <ref> --reason <text> --ttl-seconds <n> [--json]\n\
           ferqora cloud exit-export --store-slug <slug> [--region us-east|eu-central|ap-southeast] [--json]\n"
    );
}

fn read_bootstrap_password() -> Result<String, DomainError> {
    if let Ok(val) = env::var("FERQORA_BOOTSTRAP_ADMIN_PASSWORD") {
        if !val.trim().is_empty() {
            return Ok(val);
        }
    }
    if let Ok(path) = env::var("FERQORA_BOOTSTRAP_ADMIN_PASSWORD_FILE") {
        let content = fs::read_to_string(path.trim()).map_err(|e| DomainError::Validation {
            code: "BOOTSTRAP_PASSWORD_FILE_READ_FAILED",
            message: format!("Failed to read FERQORA_BOOTSTRAP_ADMIN_PASSWORD_FILE: {e}"),
        })?;
        let trimmed = content.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    Err(DomainError::Validation {
        code: "MISSING_BOOTSTRAP_PASSWORD_ENV",
        message: "Set FERQORA_BOOTSTRAP_ADMIN_PASSWORD or FERQORA_BOOTSTRAP_ADMIN_PASSWORD_FILE (passwords are never accepted via CLI flags)".to_string(),
    })
}

fn read_database_url(vars: &HashMap<String, String>) -> Result<String, DomainError> {
    if let Some(v) = vars.get("DATABASE_URL").filter(|s| !s.trim().is_empty()) {
        return Ok(v.clone());
    }
    if let Some(p) = vars
        .get("DATABASE_URL_FILE")
        .filter(|s| !s.trim().is_empty())
    {
        let c = fs::read_to_string(p.trim()).map_err(|e| DomainError::Validation {
            code: "DATABASE_URL_FILE_READ_FAILED",
            message: format!("Failed to read DATABASE_URL_FILE: {e}"),
        })?;
        let trimmed = c.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    Err(DomainError::Validation {
        code: "MISSING_DATABASE_URL",
        message: "DATABASE_URL (or DATABASE_URL_FILE) is required".to_string(),
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return ExitCode::SUCCESS;
    }

    let json_mode = args.iter().any(|a| a == "--json");
    let vars: HashMap<String, String> = env::vars().collect();

    let result = match args[0].as_str() {
        "version" => {
            let rep = version_report();
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!(
                    "ferqora {} (schema v{}, MSRV {}, {})",
                    rep.cli_version, rep.schema_version, rep.msrv, rep.platform
                );
            }
            Ok(true)
        }
        "config" if args.get(1).map(String::as_str) == Some("validate") => {
            let rep = validate_config(&vars);
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!(
                    "Config validation: {} (env={}, bind={}, db_pool_max={})",
                    if rep.valid { "PASS" } else { "BLOCK" },
                    rep.environment,
                    rep.bind_addr,
                    rep.db_max_connections
                );
                for w in &rep.warnings {
                    println!("  [WARNING] {w}");
                }
                for e in &rep.errors {
                    eprintln!("  [BLOCK] {e}");
                }
            }
            Ok(rep.valid)
        }
        "doctor" => {
            let mut api_url: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--api-url" {
                    i += 1;
                    api_url = args.get(i).cloned();
                }
                i += 1;
            }
            let rep = run_doctor(&vars, api_url.as_deref()).await;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!("FERQORA Doctor — Overall: {:?}", rep.overall);
                for c in &rep.checks {
                    println!("  [{:?}] {}: {}", c.status, c.id, c.message);
                }
            }
            Ok(rep.overall != CheckStatus::Block)
        }
        "migrate" => run_migrate_cmd(&vars, json_mode).await,
        "bootstrap-admin" => run_bootstrap_cmd(&args[1..]).await,
        "storefront-key" if args.get(1).map(String::as_str) == Some("create") => {
            run_storefront_key_cmd(&args[2..], &vars, json_mode).await
        }
        "backup" => run_backup_cmd(&args[1..], &vars, json_mode),
        "restore" => run_restore_cmd(&args[1..], &vars, json_mode).await,
        "theme" => run_theme_cmd(&args[1..], json_mode),
        "extension" => run_extension_cmd(&args[1..], json_mode),
        "migrate-import" => run_migrate_import_cmd(&args[1..], &vars, json_mode).await,
        "cloud" => run_cloud_cmd(&args[1..], &vars, json_mode).await,
        other => {
            eprintln!("Unknown command: '{other}'");
            print_usage();
            Ok(false)
        }
    };

    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn parse_runtime_role_credentials(
    vars: &HashMap<String, String>,
) -> Result<Option<(String, String)>, DomainError> {
    let runtime_user = vars
        .get("POSTGRES_RUNTIME_USER")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let runtime_pass = vars
        .get("POSTGRES_RUNTIME_PASSWORD")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());

    let is_production_like = vars
        .get("FERQORA_ENV")
        .is_some_and(|v| v.eq_ignore_ascii_case("production") || v.eq_ignore_ascii_case("staging"));

    // Reject partial runtime credentials in EVERY environment
    if runtime_user.is_some() != runtime_pass.is_some() {
        return Err(DomainError::Validation {
            code: "PARTIAL_RUNTIME_DB_CREDENTIALS",
            message: "Both POSTGRES_RUNTIME_USER and POSTGRES_RUNTIME_PASSWORD must be provided together as non-empty values".to_string(),
        });
    }

    let (Some(user), Some(pass)) = (runtime_user, runtime_pass) else {
        if is_production_like {
            return Err(DomainError::Validation {
                code: "MISSING_PRODUCTION_RUNTIME_DB_CREDENTIALS",
                message: "POSTGRES_RUNTIME_USER and POSTGRES_RUNTIME_PASSWORD are required when FERQORA_ENV=production or staging (zero superuser fallback)".to_string(),
            });
        }
        return Ok(None);
    };

    // Strict PostgreSQL identifier allowlist (prevent SQL injection on role identifier)
    let valid_ident = (2..=63).contains(&user.len())
        && user.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && user
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !valid_ident {
        return Err(DomainError::Validation {
            code: "INVALID_RUNTIME_DB_USER",
            message: "POSTGRES_RUNTIME_USER must match ^[a-z][a-z0-9_]{1,62}$".to_string(),
        });
    }

    Ok(Some((user.to_string(), pass.to_string())))
}

async fn validate_runtime_user_differs_from_migration_user(
    pool: &sqlx::PgPool,
    user: &str,
) -> Result<(), DomainError> {
    let (current_pg_user,): (String,) = sqlx::query_as("SELECT current_user::text")
        .fetch_one(pool)
        .await
        .map_err(|e| DomainError::Database(e.to_string()))?;
    if current_pg_user == user {
        return Err(DomainError::Validation {
            code: "RUNTIME_DB_USER_MUST_DIFFER_FROM_MIGRATION_USER",
            message: format!(
                "POSTGRES_RUNTIME_USER ('{user}') must differ from the privileged migration database account ('{current_pg_user}')"
            ),
        });
    }
    Ok(())
}

async fn reconcile_least_privilege_runtime_role(
    pool: &sqlx::PgPool,
    user: &str,
    pass: &str,
) -> Result<String, DomainError> {
    validate_runtime_user_differs_from_migration_user(pool, user).await?;

    // Reconcile least-privilege non-superuser LOGIN role inheriting `ferqora_runtime_role`.
    // Execute atomically in one transaction with transaction-local set_config parameters
    // and PostgreSQL server-side format(%I, %L) — never interpolates secrets into SQL text.
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| DomainError::Database(e.to_string()))?;
    sqlx::query(
        "SELECT set_config('ferqora.reconcile_runtime_user', $1, true), set_config('ferqora.reconcile_runtime_pass', $2, true)",
    )
    .bind(user)
    .bind(pass)
    .execute(&mut *tx)
    .await
    .map_err(|e| DomainError::Database(e.to_string()))?;
    sqlx::raw_sql(
        r#"
        DO $reconcile$
        DECLARE
            v_user TEXT := current_setting('ferqora.reconcile_runtime_user');
            v_pass TEXT := current_setting('ferqora.reconcile_runtime_pass');
            v_db   TEXT := current_database();
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_user) THEN
                EXECUTE format(
                    'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION INHERIT PASSWORD %L',
                    v_user,
                    v_pass
                );
            ELSE
                EXECUTE format(
                    'ALTER ROLE %I WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION INHERIT PASSWORD %L',
                    v_user,
                    v_pass
                );
            END IF;
            IF pg_has_role(v_user, 'ferqora_owner_projection_role', 'MEMBER') THEN
                EXECUTE format('REVOKE ferqora_owner_projection_role FROM %I', v_user);
            END IF;
            EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', v_db, v_user);
            EXECUTE format('GRANT ferqora_runtime_role TO %I', v_user);
            EXECUTE format('REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE owner_approval_records, schema_version FROM %I', v_user);
            EXECUTE format('GRANT SELECT ON TABLE owner_approval_records, schema_version TO %I', v_user);
        END
        $reconcile$;
        "#,
    )
    .execute(&mut *tx)
    .await
    .map_err(|e| DomainError::Database(e.to_string()))?;
    tx.commit()
        .await
        .map_err(|e| DomainError::Database(e.to_string()))?;

    Ok(user.to_string())
}

async fn run_migrate_cmd(
    vars: &HashMap<String, String>,
    json_mode: bool,
) -> Result<bool, DomainError> {
    // Validate runtime credentials fail-closed BEFORE applying any schema migrations.
    let runtime_creds = parse_runtime_role_credentials(vars)?;
    let db_url = read_database_url(vars)?;
    let pool = sqlx::PgPool::connect(&db_url)
        .await
        .map_err(|e| DomainError::Database(e.to_string()))?;
    if let Some((ref user, _)) = runtime_creds {
        validate_runtime_user_differs_from_migration_user(&pool, user).await?;
    }
    let applied = MigrationRunner::run_pending_migrations(&pool).await?;
    let current = MigrationRunner::current_version(&pool).await?;
    let runtime_role = match runtime_creds {
        Some((ref user, ref pass)) => {
            Some(reconcile_least_privilege_runtime_role(&pool, user, pass).await?)
        }
        None => None,
    };
    pool.close().await;

    let ok = current == LATEST_SCHEMA_VERSION;
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": ok,
                "applied_versions": applied,
                "current_schema_version": current,
                "expected_schema_version": LATEST_SCHEMA_VERSION,
                "runtime_role_reconciled": runtime_role,
            }))
            .unwrap_or_default()
        );
    } else {
        println!(
            "Migrations complete: applied={applied:?}, schema_version=v{current}/v{LATEST_SCHEMA_VERSION}, runtime_role={runtime_role:?}"
        );
    }
    Ok(ok)
}

async fn run_bootstrap_cmd(args: &[String]) -> Result<bool, DomainError> {
    let mut store_slug: Option<String> = None;
    let mut store_name: Option<String> = None;
    let mut email: Option<String> = None;
    let mut full_name: Option<String> = None;
    let mut currency = "USD".to_string();
    let mut create_pk = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store-slug" => {
                i += 1;
                store_slug = args.get(i).cloned();
            }
            "--store-name" => {
                i += 1;
                store_name = args.get(i).cloned();
            }
            "--email" => {
                i += 1;
                email = args.get(i).cloned();
            }
            "--full-name" => {
                i += 1;
                full_name = args.get(i).cloned();
            }
            "--currency" => {
                i += 1;
                if let Some(c) = args.get(i) {
                    currency = c.clone();
                }
            }
            "--create-publishable-key" => {
                create_pk = true;
            }
            "--json" => {}
            "--password" => {
                return Err(DomainError::Validation {
                    code: "PASSWORD_CLI_ARG_FORBIDDEN",
                    message: "Refusing --password CLI flag; pass password via FERQORA_BOOTSTRAP_ADMIN_PASSWORD or FERQORA_BOOTSTRAP_ADMIN_PASSWORD_FILE".to_string(),
                });
            }
            other => {
                return Err(DomainError::Validation {
                    code: "INVALID_CLI_ARG",
                    message: format!("Unknown flag '{other}'"),
                });
            }
        }
        i += 1;
    }

    let store_slug = store_slug.ok_or_else(|| DomainError::Validation {
        code: "MISSING_STORE_SLUG",
        message: "--store-slug is required".to_string(),
    })?;
    let store_name = store_name.ok_or_else(|| DomainError::Validation {
        code: "MISSING_STORE_NAME",
        message: "--store-name is required".to_string(),
    })?;
    let email = email.ok_or_else(|| DomainError::Validation {
        code: "MISSING_EMAIL",
        message: "--email is required".to_string(),
    })?;
    let full_name = full_name.ok_or_else(|| DomainError::Validation {
        code: "MISSING_FULL_NAME",
        message: "--full-name is required".to_string(),
    })?;
    let password = read_bootstrap_password()?;
    let config = ApiConfig::from_env()?;

    let payload = run_bootstrap_admin(
        &config,
        ferqora_cli::BootstrapAdminParams {
            store_slug,
            store_name,
            currency,
            email,
            full_name,
            password,
            create_publishable_key: create_pk,
        },
    )
    .await?;
    println!(
        "{}",
        serde_json::to_string_pretty(&payload).unwrap_or_default()
    );
    Ok(true)
}

async fn run_storefront_key_cmd(
    args: &[String],
    vars: &HashMap<String, String>,
    json_mode: bool,
) -> Result<bool, DomainError> {
    let mut store_slug: Option<String> = None;
    let mut name = "Storefront Public Key".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--store-slug" => {
                i += 1;
                store_slug = args.get(i).cloned();
            }
            "--name" => {
                i += 1;
                if let Some(n) = args.get(i) {
                    name = n.clone();
                }
            }
            "--json" => {}
            other => {
                return Err(DomainError::Validation {
                    code: "INVALID_CLI_ARG",
                    message: format!("Unknown flag '{other}'"),
                });
            }
        }
        i += 1;
    }

    let store_slug = store_slug.ok_or_else(|| DomainError::Validation {
        code: "MISSING_STORE_SLUG",
        message: "--store-slug is required".to_string(),
    })?;
    let db_url = read_database_url(vars)?;
    let pool = sqlx::PgPool::connect(&db_url)
        .await
        .map_err(|e| DomainError::Database(e.to_string()))?;
    let rep = create_storefront_publishable_key(&pool, &store_slug, &name).await?;
    pool.close().await;

    if json_mode {
        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
    } else {
        println!(
            "Created storefront publishable key for '{}' (id={}):\n{}",
            rep.store_slug, rep.key_id, rep.publishable_key
        );
    }
    Ok(true)
}

fn run_backup_cmd(
    args: &[String],
    vars: &HashMap<String, String>,
    json_mode: bool,
) -> Result<bool, DomainError> {
    let mut output: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--output" => {
                i += 1;
                output = args.get(i).map(PathBuf::from);
            }
            "--json" => {}
            other => {
                return Err(DomainError::Validation {
                    code: "INVALID_CLI_ARG",
                    message: format!("Unknown flag '{other}'"),
                });
            }
        }
        i += 1;
    }
    let output = output.ok_or_else(|| DomainError::Validation {
        code: "MISSING_OUTPUT_PATH",
        message: "--output <file.dump> is required".to_string(),
    })?;
    let db_url = read_database_url(vars)?;
    let rep = run_backup(&db_url, &output)?;
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
    } else {
        println!(
            "Backup verified: {} ({} bytes, sha256={}, toc_entries={})",
            rep.output_path, rep.byte_size, rep.sha256, rep.verified_toc_entries
        );
    }
    Ok(true)
}

async fn run_restore_cmd(
    args: &[String],
    vars: &HashMap<String, String>,
    json_mode: bool,
) -> Result<bool, DomainError> {
    let mut input: Option<PathBuf> = None;
    let mut confirm: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--input" => {
                i += 1;
                input = args.get(i).map(PathBuf::from);
            }
            "--confirm-restore" => {
                i += 1;
                confirm = args.get(i).cloned();
            }
            "--json" => {}
            other => {
                return Err(DomainError::Validation {
                    code: "INVALID_CLI_ARG",
                    message: format!("Unknown flag '{other}'"),
                });
            }
        }
        i += 1;
    }
    let input = input.ok_or_else(|| DomainError::Validation {
        code: "MISSING_INPUT_PATH",
        message: "--input <file.dump> is required".to_string(),
    })?;
    let confirm = confirm.ok_or_else(|| DomainError::Validation {
        code: "MISSING_RESTORE_CONFIRMATION",
        message: "--confirm-restore <target_db_name> is required to authorize database restoration"
            .to_string(),
    })?;
    let db_url = read_database_url(vars)?;
    let rep = run_restore(&db_url, &input, &confirm).await?;
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
    } else {
        println!(
            "Restore verified into '{}': schema=v{}, checksum_verified={}, stores={}, products={}, orders={}",
            rep.target_database,
            rep.restored_schema_version,
            rep.checksum_verified,
            rep.store_count,
            rep.product_count,
            rep.order_count
        );
    }
    Ok(true)
}

fn parse_scaffold_flags(args: &[String]) -> Result<(String, Option<PathBuf>, bool), DomainError> {
    let mut name: Option<String> = None;
    let mut dir: Option<PathBuf> = None;
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--dir" => {
                i += 1;
                let v = args.get(i).ok_or_else(|| DomainError::Validation {
                    code: "MISSING_DIR_VALUE",
                    message: "--dir requires a target path".to_string(),
                })?;
                dir = Some(PathBuf::from(v));
            }
            "--force" => force = true,
            "--json" => {}
            flag if flag.starts_with("--") => {
                return Err(DomainError::Validation {
                    code: "INVALID_CLI_ARG",
                    message: format!("Unknown flag '{flag}'"),
                });
            }
            positional => {
                if name.is_none() {
                    name = Some(positional.to_string());
                } else {
                    return Err(DomainError::Validation {
                        code: "UNEXPECTED_POSITIONAL_ARG",
                        message: format!("Unexpected positional argument '{positional}'"),
                    });
                }
            }
        }
        i += 1;
    }
    let name = name.ok_or_else(|| DomainError::Validation {
        code: "MISSING_PROJECT_NAME",
        message: "A project name is required (e.g. `ferqora theme init my-theme`)".to_string(),
    })?;
    Ok((name, dir, force))
}

fn parse_validate_path(args: &[String]) -> Result<PathBuf, DomainError> {
    let mut path: Option<PathBuf> = None;
    for arg in args {
        match arg.as_str() {
            "--json" => {}
            flag if flag.starts_with("--") => {
                return Err(DomainError::Validation {
                    code: "INVALID_CLI_ARG",
                    message: format!("Unknown flag '{flag}'"),
                });
            }
            positional => {
                if path.is_none() {
                    path = Some(PathBuf::from(positional));
                } else {
                    return Err(DomainError::Validation {
                        code: "UNEXPECTED_POSITIONAL_ARG",
                        message: format!("Unexpected positional argument '{positional}'"),
                    });
                }
            }
        }
    }
    path.ok_or_else(|| DomainError::Validation {
        code: "MISSING_TARGET_PATH",
        message: "Target directory path is required (e.g. `ferqora theme validate ./my-theme`)"
            .to_string(),
    })
}

fn run_theme_cmd(args: &[String], json_mode: bool) -> Result<bool, DomainError> {
    match args.first().map(String::as_str) {
        Some("init") => {
            let (name, dir, force) = parse_scaffold_flags(&args[1..])?;
            let rep = run_theme_init(&name, dir.as_deref(), force)?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!(
                    "Scaffolded FERQORA theme '{}' into '{}' ({} files).",
                    rep.identifier,
                    rep.target_dir,
                    rep.files_written.len()
                );
                println!("Next steps:");
                for step in &rep.next_steps {
                    println!("  - {step}");
                }
            }
            Ok(true)
        }
        Some("validate") => {
            let path = parse_validate_path(&args[1..])?;
            let rep = run_theme_validate(&path)?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!(
                    "Theme validation ({}): {} (id={}, contract=v{}, etag={})",
                    rep.validation_scope,
                    if rep.valid { "PASS" } else { "FAIL" },
                    rep.theme_id.as_deref().unwrap_or("unknown"),
                    rep.engine_contract_version,
                    rep.normalized_etag.as_deref().unwrap_or("none")
                );
                for w in &rep.warnings {
                    println!("  [WARNING] {} ({}): {}", w.code, w.path, w.message);
                }
                for e in &rep.errors {
                    eprintln!("  [ERROR] {} ({}): {}", e.code, e.path, e.message);
                }
                println!("Note: {}", rep.note);
            }
            Ok(rep.valid)
        }
        other => Err(DomainError::Validation {
            code: "INVALID_THEME_SUBCOMMAND",
            message: format!(
                "Unknown theme subcommand '{other:?}'. Expected `theme init <name>` or `theme validate <path>`"
            ),
        }),
    }
}

fn run_extension_cmd(args: &[String], json_mode: bool) -> Result<bool, DomainError> {
    match args.first().map(String::as_str) {
        Some("init") => {
            let (name, dir, force) = parse_scaffold_flags(&args[1..])?;
            let rep = run_extension_init(&name, dir.as_deref(), force)?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!(
                    "Scaffolded FERQORA extension '{}' into '{}' ({} files).",
                    rep.identifier,
                    rep.target_dir,
                    rep.files_written.len()
                );
                println!("Next steps:");
                for step in &rep.next_steps {
                    println!("  - {step}");
                }
            }
            Ok(true)
        }
        Some("validate") => {
            let path = parse_validate_path(&args[1..])?;
            let rep = run_extension_validate(&path)?;
            if json_mode {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!(
                    "Extension validation ({}): {} (id={}, sdk=v{}, permissions=[{}])",
                    rep.validation_scope,
                    if rep.valid { "PASS" } else { "FAIL" },
                    rep.app_identifier.as_deref().unwrap_or("unknown"),
                    rep.sdk_contract_version,
                    rep.permissions.join(", ")
                );
                for w in &rep.warnings {
                    println!("  [WARNING] {} ({}): {}", w.code, w.path, w.message);
                }
                for e in &rep.errors {
                    eprintln!("  [ERROR] {} ({}): {}", e.code, e.path, e.message);
                }
                println!("Note: {}", rep.note);
            }
            Ok(rep.valid)
        }
        other => Err(DomainError::Validation {
            code: "INVALID_EXTENSION_SUBCOMMAND",
            message: format!(
                "Unknown extension subcommand '{other:?}'. Expected `extension init <name>` or `extension validate <path>`"
            ),
        }),
    }
}

async fn run_migrate_import_cmd(
    args: &[String],
    vars: &HashMap<String, String>,
    json_mode: bool,
) -> Result<bool, DomainError> {
    let mut platform_raw: Option<String> = None;
    let mut store_slug: Option<String> = None;
    let mut input_path: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--platform" => {
                i += 1;
                platform_raw = args.get(i).cloned();
            }
            "--store-slug" => {
                i += 1;
                store_slug = args.get(i).cloned();
            }
            "--input" => {
                i += 1;
                input_path = args.get(i).cloned();
            }
            "--json" => {}
            other => {
                return Err(DomainError::Validation {
                    code: "INVALID_CLI_FLAG",
                    message: format!("Unknown flag '{other}' for migrate-import"),
                });
            }
        }
        i += 1;
    }
    let platform: ferqora_migrator::SourcePlatform = platform_raw
        .as_deref()
        .ok_or_else(|| DomainError::Validation {
            code: "MISSING_PLATFORM",
            message: "--platform <shopify|magento2> is required".to_string(),
        })?
        .parse()?;
    let slug = store_slug.ok_or_else(|| DomainError::Validation {
        code: "MISSING_STORE_SLUG",
        message: "--store-slug <slug> is required".to_string(),
    })?;
    let path = input_path.ok_or_else(|| DomainError::Validation {
        code: "MISSING_INPUT_PATH",
        message: "--input <file> is required".to_string(),
    })?;
    let csv = fs::read_to_string(&path).map_err(|e| DomainError::Validation {
        code: "MIGRATION_INPUT_READ_FAILED",
        message: format!("Failed to read {path}: {e}"),
    })?;

    let db_url = read_database_url(vars)?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&db_url)
        .await
        .map_err(|e| DomainError::Database(e.to_string()))?;
    let store_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM stores WHERE slug = $1")
        .bind(slug.trim())
        .fetch_optional(&pool)
        .await?
        .ok_or_else(|| DomainError::NotFound {
            code: "STORE_NOT_FOUND",
            message: format!("Store '{slug}' not found"),
        })?;
    let rep = ferqora_migrator::import_legacy_orders_idempotent(
        &pool,
        ferqora_store::StoreScopeGuard::new(ferqora_foundation::StoreId::from_uuid(store_id)),
        None,
        ferqora_foundation::RequestId::new(),
        platform,
        &csv,
    )
    .await?;
    if json_mode {
        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
    } else {
        println!(
            "Migrated {} orders ({}): inserted={}, skipped={}, source_total_minor={}, db_total_minor={}, parity={}",
            rep.rows_parsed,
            rep.platform.as_str(),
            rep.rows_inserted,
            rep.rows_skipped_idempotent,
            rep.source_total_minor,
            rep.reconciled_db_total_minor,
            rep.financial_parity_verified
        );
    }
    Ok(rep.financial_parity_verified)
}

fn parse_cell_region(
    raw: Option<&str>,
) -> Result<ferqora_cloud_control_plane::CellRegion, DomainError> {
    match raw
        .unwrap_or("us-east")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "us-east" => Ok(ferqora_cloud_control_plane::CellRegion::UsEast),
        "eu-central" => Ok(ferqora_cloud_control_plane::CellRegion::EuCentral),
        "ap-southeast" => Ok(ferqora_cloud_control_plane::CellRegion::ApSoutheast),
        other => Err(DomainError::Validation {
            code: "INVALID_CELL_REGION",
            message: format!("Unsupported --region '{other}'"),
        }),
    }
}

fn parse_cloud_tier(
    raw: Option<&str>,
) -> Result<ferqora_cloud_control_plane::CloudTier, DomainError> {
    match raw.unwrap_or("growth").trim().to_ascii_lowercase().as_str() {
        "starter" => Ok(ferqora_cloud_control_plane::CloudTier::Starter),
        "growth" => Ok(ferqora_cloud_control_plane::CloudTier::Growth),
        "scale" => Ok(ferqora_cloud_control_plane::CloudTier::Scale),
        "enterprise" => Ok(ferqora_cloud_control_plane::CloudTier::Enterprise),
        other => Err(DomainError::Validation {
            code: "INVALID_CLOUD_TIER",
            message: format!("Unsupported --tier '{other}'"),
        }),
    }
}

async fn run_cloud_cmd(
    args: &[String],
    vars: &std::collections::HashMap<String, String>,
    json_mode: bool,
) -> Result<bool, DomainError> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(DomainError::Validation {
            code: "MISSING_CLOUD_SUBCOMMAND",
            message:
                "Expected cloud subcommand: cell-plan | verify-pitr | support-grant | exit-export"
                    .to_string(),
        });
    };
    let rest = &args[1..];
    match sub {
        "cell-plan" => run_cloud_cell_plan(rest, json_mode),
        "verify-pitr" => run_cloud_verify_pitr(rest, json_mode),
        "support-grant" => run_cloud_support_grant(rest, json_mode),
        "exit-export" => run_cloud_exit_export(rest, vars, json_mode).await,
        other => Err(DomainError::Validation {
            code: "UNKNOWN_CLOUD_SUBCOMMAND",
            message: format!("Unknown cloud subcommand '{other}'"),
        }),
    }
}

fn run_cloud_cell_plan(rest: &[String], json_mode: bool) -> Result<bool, DomainError> {
    let (mut slug, mut region, mut tier, mut domain) = (None, None, None, None);
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--slug" => {
                i += 1;
                slug = rest.get(i).cloned();
            }
            "--region" => {
                i += 1;
                region = rest.get(i).cloned();
            }
            "--tier" => {
                i += 1;
                tier = rest.get(i).cloned();
            }
            "--domain" => {
                i += 1;
                domain = rest.get(i).cloned();
            }
            "--json" => {}
            other => {
                return Err(DomainError::Validation {
                    code: "INVALID_CLI_FLAG",
                    message: format!("Unknown flag '{other}' for cloud cell-plan"),
                });
            }
        }
        i += 1;
    }
    let spec = ferqora_cloud_control_plane::plan_tenant_cell(
        &ferqora_cloud_control_plane::TenantCellPlanRequest {
            tenant_slug: slug.ok_or(DomainError::Validation {
                code: "MISSING_SLUG",
                message: "--slug is required".to_string(),
            })?,
            region: parse_cell_region(region.as_deref())?,
            tier: parse_cloud_tier(tier.as_deref())?,
            custom_domain: domain,
        },
    )?;
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&spec).unwrap_or_default()
        );
    } else {
        println!(
            "Cell planned: id={}, db={}, kms={}, r2={}, control_plane_required_for_runtime={}",
            spec.cell_id,
            spec.database_name,
            spec.kms_key_alias,
            spec.r2_bucket_prefix,
            spec.control_plane_required_for_runtime
        );
    }
    Ok(true)
}

fn run_cloud_verify_pitr(rest: &[String], json_mode: bool) -> Result<bool, DomainError> {
    let (mut slug, mut sha) = (None, None);
    let (mut rpo_min, mut rto_min, mut worm) = (5_i64, 30_i64, true);
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--slug" => {
                i += 1;
                slug = rest.get(i).cloned();
            }
            "--sha256" => {
                i += 1;
                sha = rest.get(i).cloned();
            }
            "--rpo-min" => {
                i += 1;
                rpo_min = rest.get(i).and_then(|v| v.parse().ok()).unwrap_or(-1);
            }
            "--rto-min" => {
                i += 1;
                rto_min = rest.get(i).and_then(|v| v.parse().ok()).unwrap_or(-1);
            }
            "--no-worm" => {
                worm = false;
            }
            "--json" => {}
            other => {
                return Err(DomainError::Validation {
                    code: "INVALID_CLI_FLAG",
                    message: format!("Unknown flag '{other}' for cloud verify-pitr"),
                });
            }
        }
        i += 1;
    }
    let verdict = ferqora_cloud_control_plane::verify_pitr_backup_slo(
        &ferqora_cloud_control_plane::PitrBackupVerificationRequest {
            tenant_slug: slug.ok_or(DomainError::Validation {
                code: "MISSING_SLUG",
                message: "--slug is required".to_string(),
            })?,
            schema_version: "ferqora.backup.envelope.v2".to_string(),
            envelope_sha256: sha.unwrap_or_default(),
            rpo_lag_minutes: rpo_min,
            restore_rto_minutes: rto_min,
            worm_immutable_lock: worm,
        },
    )?;
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&verdict).unwrap_or_default()
        );
    } else {
        println!(
            "PITR SLO check: slug={}, passed={}, rpo={}m, rto={}m, reasons={:?}",
            verdict.tenant_slug,
            verdict.passed,
            verdict.rpo_lag_minutes,
            verdict.restore_rto_minutes,
            verdict.failure_reasons
        );
    }
    Ok(verdict.passed)
}

fn run_cloud_support_grant(rest: &[String], json_mode: bool) -> Result<bool, DomainError> {
    let (mut slug, mut operator, mut approval_ref, mut reason) = (None, None, None, None);
    let mut ttl_seconds = 3600_i64;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--slug" => {
                i += 1;
                slug = rest.get(i).cloned();
            }
            "--operator" => {
                i += 1;
                operator = rest.get(i).cloned();
            }
            "--approval-ref" => {
                i += 1;
                approval_ref = rest.get(i).cloned();
            }
            "--reason" => {
                i += 1;
                reason = rest.get(i).cloned();
            }
            "--ttl-seconds" => {
                i += 1;
                ttl_seconds = rest.get(i).and_then(|v| v.parse().ok()).unwrap_or(0);
            }
            "--json" => {}
            other => {
                return Err(DomainError::Validation {
                    code: "INVALID_CLI_FLAG",
                    message: format!("Unknown flag '{other}' for cloud support-grant"),
                });
            }
        }
        i += 1;
    }
    let grant = ferqora_cloud_control_plane::issue_time_bounded_support_grant(
        &ferqora_cloud_control_plane::SupportGrantRequest {
            tenant_slug: slug.ok_or(DomainError::Validation {
                code: "MISSING_SLUG",
                message: "--slug is required".to_string(),
            })?,
            operator_email: operator.unwrap_or_default(),
            owner_approval_ref: approval_ref.unwrap_or_default(),
            reason: reason.unwrap_or_default(),
            ttl_seconds,
        },
        chrono::Utc::now(),
    )?;
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&grant).unwrap_or_default()
        );
    } else {
        println!(
            "Support grant issued: id={}, slug={}, expires_at={}, digest={}",
            grant.grant_id, grant.tenant_slug, grant.expires_at, grant.grant_digest_sha256
        );
    }
    Ok(true)
}

async fn run_cloud_exit_export(
    rest: &[String],
    vars: &std::collections::HashMap<String, String>,
    json_mode: bool,
) -> Result<bool, DomainError> {
    let (mut store_slug, mut region) = (None, None);
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--store-slug" => {
                i += 1;
                store_slug = rest.get(i).cloned();
            }
            "--region" => {
                i += 1;
                region = rest.get(i).cloned();
            }
            "--json" => {}
            other => {
                return Err(DomainError::Validation {
                    code: "INVALID_CLI_FLAG",
                    message: format!("Unknown flag '{other}' for cloud exit-export"),
                });
            }
        }
        i += 1;
    }
    let slug = store_slug.ok_or(DomainError::Validation {
        code: "MISSING_STORE_SLUG",
        message: "--store-slug is required".to_string(),
    })?;
    let db_url = read_database_url(vars)?;
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&db_url)
        .await
        .map_err(|e| DomainError::Database(e.to_string()))?;
    let store_id: uuid::Uuid = sqlx::query_scalar("SELECT id FROM stores WHERE slug = $1")
        .bind(slug.trim())
        .fetch_optional(&pool)
        .await?
        .ok_or_else(|| DomainError::NotFound {
            code: "STORE_NOT_FOUND",
            message: format!("Store '{slug}' not found"),
        })?;
    let cell = ferqora_cloud_control_plane::plan_tenant_cell(
        &ferqora_cloud_control_plane::TenantCellPlanRequest {
            tenant_slug: slug,
            region: parse_cell_region(region.as_deref())?,
            tier: ferqora_cloud_control_plane::CloudTier::Growth,
            custom_domain: None,
        },
    )?;
    let manifest = ferqora_cloud_control_plane::export_store_community_exit(
        &pool,
        ferqora_foundation::StoreId::from_uuid(store_id),
        &cell,
    )
    .await?;
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&manifest).unwrap_or_default()
        );
    } else {
        println!(
            "Community exit export ready: format={}, schema=v{}, sha256={}, bytes={}",
            manifest.format_version,
            manifest.schema_version,
            manifest.sql_dump_sha256,
            manifest.sql_dump_bytes
        );
    }
    Ok(true)
}
