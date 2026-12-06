use std::{env, str::FromStr, sync::Arc};

use ferqora_api::{build_api_router, serve_with_shutdown, ApiAppState, ApiConfig};
use ferqora_foundation::{
    verify_production_runtime_db_identity, CurrencyCode, DomainError, MigrationRunner, RequestId,
    LATEST_SCHEMA_VERSION,
};
use ferqora_identity::{BootstrapInitialAdminInput, PgIdentityRepository};
use tokio::net::TcpListener;

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            let _ = sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => tracing::info!("Received SIGINT; draining in-flight HTTP requests"),
        () = terminate => tracing::info!("Received SIGTERM; draining in-flight HTTP requests"),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    if args.get(1).map(String::as_str) == Some("bootstrap-admin") {
        return run_bootstrap_admin_cli(&args[2..]).await;
    }

    let config = ApiConfig::from_env()?;
    let pool = config.db_pool_config().connect_pool().await?;

    if config.run_migrations_on_startup {
        if config.env.is_production_like() {
            return Err(DomainError::Forbidden {
                code: "PRODUCTION_MIGRATIONS_ON_STARTUP_FORBIDDEN",
                message: "FERQORA_RUN_MIGRATIONS_ON_STARTUP must be false in production/staging; run 'ferqora migrate' separately with the migration role".to_string(),
            }
            .into());
        }
        let applied = MigrationRunner::run_pending_migrations(&pool).await?;
        tracing::info!(applied_migrations = ?applied, "PostgreSQL forward migration check complete");
    } else {
        let current = MigrationRunner::current_version(&pool).await?;
        if current != LATEST_SCHEMA_VERSION {
            return Err(DomainError::Validation {
                code: "SCHEMA_VERSION_MISMATCH",
                message: format!(
                    "Database schema version is v{current}, expected v{LATEST_SCHEMA_VERSION}. Run 'ferqora migrate' before starting ferqora-api."
                ),
            }
            .into());
        }
        tracing::info!(schema_version = current, "Verified database schema version");
    }

    if config.env.is_production_like() {
        let db_identity = verify_production_runtime_db_identity(&pool).await?;
        tracing::info!(
            db_user = %db_identity.current_user,
            "Verified least-privilege production API PostgreSQL runtime identity"
        );
    }

    let listener = TcpListener::bind(&config.bind_addr).await?;
    tracing::info!(bind_addr = %config.bind_addr, env = ?config.env, "Starting ferqora-api server");

    let state = ApiAppState {
        pool: pool.clone(),
        config: Arc::new(config),
    };
    let app = build_api_router(state);

    serve_with_shutdown(listener, app, wait_for_shutdown_signal()).await?;
    pool.close().await;
    Ok(())
}

async fn run_bootstrap_admin_cli(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut store_slug: Option<String> = None;
    let mut store_name: Option<String> = None;
    let mut email: Option<String> = None;
    let mut full_name: Option<String> = None;
    let mut currency = "USD".to_string();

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
            other => {
                return Err(Box::new(DomainError::Validation {
                    code: "INVALID_BOOTSTRAP_CLI_ARG",
                    message: format!("Unknown bootstrap-admin flag: '{other}'"),
                }));
            }
        }
        i += 1;
    }

    let store_slug = store_slug.ok_or_else(|| DomainError::Validation {
        code: "MISSING_BOOTSTRAP_STORE_SLUG",
        message: "--store-slug is required for bootstrap-admin".to_string(),
    })?;
    let store_name = store_name.ok_or_else(|| DomainError::Validation {
        code: "MISSING_BOOTSTRAP_STORE_NAME",
        message: "--store-name is required for bootstrap-admin".to_string(),
    })?;
    let email = email.ok_or_else(|| DomainError::Validation {
        code: "MISSING_BOOTSTRAP_EMAIL",
        message: "--email is required for bootstrap-admin".to_string(),
    })?;
    let full_name = full_name.ok_or_else(|| DomainError::Validation {
        code: "MISSING_BOOTSTRAP_FULL_NAME",
        message: "--full-name is required for bootstrap-admin".to_string(),
    })?;
    let password = env::var("FERQORA_BOOTSTRAP_ADMIN_PASSWORD").map_err(|_| {
        DomainError::Validation {
            code: "MISSING_BOOTSTRAP_PASSWORD_ENV",
            message: "FERQORA_BOOTSTRAP_ADMIN_PASSWORD environment variable must be set for bootstrap-admin".to_string(),
        }
    })?;

    let default_currency = CurrencyCode::from_str(&currency)?;
    let config = ApiConfig::from_env()?;
    let pool = config.db_pool_config().connect_pool().await?;
    let _ = MigrationRunner::run_pending_migrations(&pool).await?;

    let outcome = PgIdentityRepository::bootstrap_initial_admin(
        &pool,
        config.master_key.expose_secret().as_bytes(),
        1,
        RequestId::new(),
        &BootstrapInitialAdminInput {
            store_slug,
            store_name,
            default_currency,
            admin_email: email,
            admin_full_name: full_name,
            admin_password: password,
            bootstrap_method: "cli_bootstrap_admin".to_string(),
        },
    )
    .await?;

    println!("{}", serde_json::to_string_pretty(&outcome)?);
    pool.close().await;
    Ok(())
}
