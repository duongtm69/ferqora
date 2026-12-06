use std::{sync::Arc, time::Duration};

use ferqora_foundation::{
    verify_production_runtime_db_identity, DomainError, MigrationRunner, LATEST_SCHEMA_VERSION,
};
use ferqora_worker::{DefaultOutboxDispatcher, WorkerConfig, WorkerEngine};
use tokio::sync::watch;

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
        () = ctrl_c => tracing::info!("ferqora-worker received SIGINT; shutting down cleanly"),
        () = terminate => tracing::info!("ferqora-worker received SIGTERM; shutting down cleanly"),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = WorkerConfig::from_env()?;
    let pool = config.db_pool_config().connect_pool().await?;

    if config.run_migrations_on_startup {
        let _ = MigrationRunner::run_pending_migrations(&pool).await?;
    }
    let current_ver = MigrationRunner::current_version(&pool).await?;
    if current_ver != LATEST_SCHEMA_VERSION {
        return Err(DomainError::Validation {
            code: "SCHEMA_VERSION_MISMATCH",
            message: format!(
                "Database schema version is v{current_ver}, expected v{LATEST_SCHEMA_VERSION}. Run 'ferqora migrate' before starting ferqora-worker."
            ),
        }
        .into());
    }
    if config.is_production_like {
        let db_identity = verify_production_runtime_db_identity(&pool).await?;
        tracing::info!(
            db_user = %db_identity.current_user,
            schema_version = current_ver,
            "Verified least-privilege production worker PostgreSQL runtime identity"
        );
    }
    tracing::info!(schema_version = current_ver, "Starting ferqora-worker");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    let master_key_bytes = config.master_key.expose_secret().as_bytes().to_vec();
    let engine = WorkerEngine::new(
        pool.clone(),
        config.batch_size,
        Arc::new(DefaultOutboxDispatcher),
    )
    .with_default_webhook_delivery(master_key_bytes.clone(), 1)
    .with_default_email_delivery(master_key_bytes, 1, config.is_production_like);
    engine
        .run_until_shutdown(Duration::from_millis(config.poll_interval_ms), shutdown_rx)
        .await?;

    pool.close().await;
    Ok(())
}
