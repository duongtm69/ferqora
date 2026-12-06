//! `ferqora-cli` — Production self-hosted installation, diagnostics, migration, bootstrap,
//! storefront publishable-key issuance, and PostgreSQL backup/restore CLI (`ferqora`).

use std::{collections::HashMap, fs, path::Path, process::Command, str::FromStr, time::Duration};

use chrono::Utc;
use ferqora_api::ApiConfig;
use ferqora_foundation::{
    CurrencyCode, DomainError, MigrationRunner, RequestId, StoreId, LATEST_SCHEMA_VERSION,
};
use ferqora_identity::{BootstrapInitialAdminInput, PgIdentityRepository};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

pub mod developer;

pub use developer::{
    run_extension_init, run_extension_validate, run_theme_init, run_theme_validate,
    ExtensionValidateReport, ScaffoldReport, ThemeValidateReport, ValidationMessage,
};

pub const CLI_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const WORKSPACE_MSRV: &str = "1.89.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CheckStatus {
    Pass,
    Warning,
    Block,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticCheck {
    pub id: String,
    pub status: CheckStatus,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub overall: CheckStatus,
    pub version: String,
    pub expected_schema_version: i64,
    pub checked_at: String,
    pub checks: Vec<DiagnosticCheck>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConfigValidationReport {
    pub valid: bool,
    pub environment: String,
    pub bind_addr: String,
    pub db_max_connections: u32,
    pub trust_proxy_headers: bool,
    pub run_migrations_on_startup: bool,
    pub cors_origin_count: usize,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VersionReport {
    pub cli_version: String,
    pub msrv: String,
    pub schema_version: i64,
    pub platform: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackupReport {
    pub output_path: String,
    pub checksum_path: String,
    pub sha256: String,
    pub byte_size: u64,
    pub verified_toc_entries: usize,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RestoreReport {
    pub input_path: String,
    pub target_database: String,
    pub checksum_verified: bool,
    pub restored_schema_version: i64,
    pub store_count: i64,
    pub product_count: i64,
    pub order_count: i64,
    pub restored_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StorefrontKeyReport {
    pub key_id: Uuid,
    pub store_id: StoreId,
    pub store_slug: String,
    pub name: String,
    pub publishable_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPgUrl {
    pub user: String,
    pub password: Option<String>,
    pub host: String,
    pub port: u16,
    pub dbname: String,
}

/// Parses a `postgres://` or `postgresql://` connection URI without logging credentials.
pub fn parse_postgres_url(raw: &str) -> Result<ParsedPgUrl, DomainError> {
    let rest = raw
        .trim()
        .strip_prefix("postgres://")
        .or_else(|| raw.trim().strip_prefix("postgresql://"))
        .ok_or_else(|| DomainError::Validation {
            code: "INVALID_DATABASE_URL",
            message: "DATABASE_URL must start with postgres:// or postgresql://".to_string(),
        })?;

    let (authority, path_and_query) =
        rest.split_once('/')
            .ok_or_else(|| DomainError::Validation {
                code: "INVALID_DATABASE_URL",
                message: "DATABASE_URL must include a database name path".to_string(),
            })?;
    let dbname = path_and_query
        .split('?')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if dbname.is_empty() {
        return Err(DomainError::Validation {
            code: "INVALID_DATABASE_URL",
            message: "DATABASE_URL database name must not be empty".to_string(),
        });
    }

    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };

    let (user, password) = match userinfo {
        Some(u) => match u.split_once(':') {
            Some((usr, pwd)) => (usr.to_string(), Some(pwd.to_string())),
            None => (u.to_string(), None),
        },
        None => ("postgres".to_string(), None),
    };

    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => {
            let port_num = p.parse::<u16>().map_err(|_| DomainError::Validation {
                code: "INVALID_DATABASE_PORT",
                message: format!("Invalid PostgreSQL port '{p}'"),
            })?;
            (h.to_string(), port_num)
        }
        None => (hostport.to_string(), 5432),
    };

    if host.is_empty() {
        return Err(DomainError::Validation {
            code: "INVALID_DATABASE_HOST",
            message: "DATABASE_URL host must not be empty".to_string(),
        });
    }

    Ok(ParsedPgUrl {
        user,
        password,
        host,
        port,
        dbname,
    })
}

pub fn version_report() -> VersionReport {
    VersionReport {
        cli_version: CLI_VERSION.to_string(),
        msrv: WORKSPACE_MSRV.to_string(),
        schema_version: LATEST_SCHEMA_VERSION,
        platform: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
    }
}

/// Validates runtime configuration strictly without mutating environment or database state.
pub fn validate_config(vars: &HashMap<String, String>) -> ConfigValidationReport {
    let mut warnings = Vec::new();
    let mut errors = Vec::new();

    match ApiConfig::from_map(vars) {
        Ok(cfg) => {
            if cfg.cors_allowed_origins.is_empty() {
                warnings.push(
                    "FERQORA_CORS_ALLOWED_ORIGINS is empty; cross-origin browser requests will be rejected (same-origin reverse proxy traffic still works)."
                        .to_string(),
                );
            }
            if let Some(domain) = vars
                .get("FERQORA_PUBLIC_DOMAIN")
                .filter(|s| !s.trim().is_empty())
            {
                let d = domain.trim();
                if d.contains("://") || d.contains('/') || d.contains(' ') {
                    errors.push(
                        "FERQORA_PUBLIC_DOMAIN must be a bare hostname (e.g. shop.example.com), not a URL with scheme or path."
                            .to_string(),
                    );
                }
            }
            if let Some(base) = vars
                .get("FERQORA_PUBLIC_API_BASE_URL")
                .filter(|s| !s.trim().is_empty())
            {
                let b = base.trim();
                if !b.starts_with('/') && !b.starts_with("https://") && !b.starts_with("http://") {
                    errors.push(
                        "FERQORA_PUBLIC_API_BASE_URL must start with '/', 'https://', or 'http://'."
                            .to_string(),
                    );
                }
            }
            ConfigValidationReport {
                valid: errors.is_empty(),
                environment: format!("{:?}", cfg.env).to_lowercase(),
                bind_addr: cfg.bind_addr,
                db_max_connections: cfg.db_max_connections,
                trust_proxy_headers: cfg.trust_proxy_headers,
                run_migrations_on_startup: cfg.run_migrations_on_startup,
                cors_origin_count: cfg.cors_allowed_origins.len(),
                warnings,
                errors,
            }
        }
        Err(err) => {
            errors.push(err.to_string());
            ConfigValidationReport {
                valid: false,
                environment: vars
                    .get("FERQORA_ENV")
                    .cloned()
                    .unwrap_or_else(|| "development".to_string()),
                bind_addr: vars
                    .get("FERQORA_BIND_ADDR")
                    .cloned()
                    .unwrap_or_else(|| "0.0.0.0:8080".to_string()),
                db_max_connections: 0,
                trust_proxy_headers: false,
                run_migrations_on_startup: false,
                cors_origin_count: 0,
                warnings,
                errors,
            }
        }
    }
}

async fn probe_http_readyz(url: &str) -> Result<u16, String> {
    let stripped = url.trim().strip_prefix("http://").ok_or_else(|| {
        "Only http:// internal readiness probes are supported directly".to_string()
    })?;
    let (hostport, path) = match stripped.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (stripped, "/readyz".to_string()),
    };
    let mut stream = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(hostport),
    )
    .await
    .map_err(|_| format!("Timed out connecting to {hostport}"))?
    .map_err(|e| format!("Failed connecting to {hostport}: {e}"))?;

    let req = format!("GET {path} HTTP/1.1\r\nHost: {hostport}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("Write failed: {e}"))?;
    let mut buf = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf))
        .await
        .map_err(|_| "Timed out reading response".to_string())?
        .map_err(|e| format!("Read failed: {e}"))?;
    let first_line = String::from_utf8_lossy(&buf[..n]);
    let status = first_line
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "Malformed HTTP status line".to_string())?;
    Ok(status)
}

/// Runs operational readiness diagnostics (`PASS` / `WARNING` / `BLOCK`) with zero secret output.
pub async fn run_doctor(
    vars: &HashMap<String, String>,
    api_readyz_url: Option<&str>,
) -> DoctorReport {
    let mut checks = Vec::new();
    let cfg_report = validate_config(vars);

    if cfg_report.valid {
        checks.push(DiagnosticCheck {
            id: "config.validation".to_string(),
            status: CheckStatus::Pass,
            message: format!(
                "Configuration valid (env={}, pool_max={}, trust_proxy={})",
                cfg_report.environment,
                cfg_report.db_max_connections,
                cfg_report.trust_proxy_headers
            ),
        });
    } else {
        checks.push(DiagnosticCheck {
            id: "config.validation".to_string(),
            status: CheckStatus::Block,
            message: format!("Configuration invalid: {}", cfg_report.errors.join("; ")),
        });
    }

    for (idx, w) in cfg_report.warnings.iter().enumerate() {
        checks.push(DiagnosticCheck {
            id: format!("config.warning.{}", idx + 1),
            status: CheckStatus::Warning,
            message: w.clone(),
        });
    }

    if let Ok(cfg) = ApiConfig::from_map(vars) {
        match cfg.db_pool_config().connect_pool().await {
            Ok(pool) => {
                checks.push(DiagnosticCheck {
                    id: "database.connectivity".to_string(),
                    status: CheckStatus::Pass,
                    message: "Connected to PostgreSQL successfully".to_string(),
                });

                match MigrationRunner::current_version(&pool).await {
                    Ok(ver) if ver == LATEST_SCHEMA_VERSION => {
                        checks.push(DiagnosticCheck {
                            id: "database.schema_version".to_string(),
                            status: CheckStatus::Pass,
                            message: format!("Schema version is v{ver} (matches latest v{LATEST_SCHEMA_VERSION})"),
                        });
                    }
                    Ok(ver) => {
                        checks.push(DiagnosticCheck {
                            id: "database.schema_version".to_string(),
                            status: CheckStatus::Block,
                            message: format!(
                                "Schema version is v{ver}, expected v{LATEST_SCHEMA_VERSION}; run 'ferqora migrate'"
                            ),
                        });
                    }
                    Err(e) => {
                        checks.push(DiagnosticCheck {
                            id: "database.schema_version".to_string(),
                            status: CheckStatus::Block,
                            message: format!("Failed to read schema_version table: {e}"),
                        });
                    }
                }

                // Verify migration checksums non-destructively via MigrationRunner (only when already at latest)
                if let Ok(ver) = MigrationRunner::current_version(&pool).await {
                    if ver == LATEST_SCHEMA_VERSION {
                        match MigrationRunner::run_pending_migrations(&pool).await {
                            Ok(applied) if applied.is_empty() => {
                                checks.push(DiagnosticCheck {
                                    id: "database.migration_checksums".to_string(),
                                    status: CheckStatus::Pass,
                                    message: "All applied migration SHA-256 checksums verified"
                                        .to_string(),
                                });
                            }
                            Ok(applied) => {
                                checks.push(DiagnosticCheck {
                                    id: "database.migration_checksums".to_string(),
                                    status: CheckStatus::Warning,
                                    message: format!(
                                        "Applied pending migrations during check: {applied:?}"
                                    ),
                                });
                            }
                            Err(e) => {
                                checks.push(DiagnosticCheck {
                                    id: "database.migration_checksums".to_string(),
                                    status: CheckStatus::Block,
                                    message: format!("Migration checksum integrity failure: {e}"),
                                });
                            }
                        }

                        // Operational queue & dead-letter health diagnostics (P5-03 Stage E)
                        if let Ok((pending, dlq)) = sqlx::query_as::<_, (i64, i64)>(
                            "SELECT \
                                COUNT(*) FILTER (WHERE processed_at IS NULL AND dead_lettered_at IS NULL), \
                                COUNT(*) FILTER (WHERE dead_lettered_at IS NOT NULL) \
                             FROM outbox_events",
                        )
                        .fetch_one(&pool)
                        .await
                        {
                            let status = if dlq > 0 || pending >= 100 {
                                CheckStatus::Warning
                            } else {
                                CheckStatus::Pass
                            };
                            checks.push(DiagnosticCheck {
                                id: "queue.outbox_backlog".to_string(),
                                status,
                                message: format!("Outbox events: pending={pending}, dead_lettered={dlq}"),
                            });
                        }

                        if let Ok((wh_dlq, wh_stale)) = sqlx::query_as::<_, (i64, i64)>(
                            "SELECT \
                                COUNT(*) FILTER (WHERE status = 'dead_lettered'), \
                                COUNT(*) FILTER (WHERE status = 'processing' AND updated_at < now() - interval '5 minutes') \
                             FROM webhook_deliveries",
                        )
                        .fetch_one(&pool)
                        .await
                        {
                            let status = if wh_dlq > 0 || wh_stale > 0 {
                                CheckStatus::Warning
                            } else {
                                CheckStatus::Pass
                            };
                            checks.push(DiagnosticCheck {
                                id: "queue.webhook_deliveries".to_string(),
                                status,
                                message: format!(
                                    "Webhook deliveries: dead_lettered={wh_dlq}, stale_processing={wh_stale}"
                                ),
                            });
                        }
                        if let Ok((email_dlq, email_stale)) = sqlx::query_as::<_, (i64, i64)>(
                            "SELECT \
                                COUNT(*) FILTER (WHERE status = 'dead_lettered'), \
                                COUNT(*) FILTER (WHERE status IN ('queued', 'retry_scheduled') AND updated_at < now() - interval '15 minutes') \
                             FROM email_deliveries",
                        )
                        .fetch_one(&pool)
                        .await
                        {
                            let status = if email_dlq > 0 || email_stale > 0 {
                                CheckStatus::Warning
                            } else {
                                CheckStatus::Pass
                            };
                            checks.push(DiagnosticCheck {
                                id: "queue.email_deliveries".to_string(),
                                status,
                                message: format!(
                                    "Email deliveries: dead_lettered={email_dlq}, stale_queued={email_stale}"
                                ),
                            });
                        }
                    }
                }

                pool.close().await;
            }
            Err(e) => {
                checks.push(DiagnosticCheck {
                    id: "database.connectivity".to_string(),
                    status: CheckStatus::Block,
                    message: format!("PostgreSQL connection failed: {e}"),
                });
            }
        }
    }

    if let Some(url) = api_readyz_url {
        match probe_http_readyz(url).await {
            Ok(200) => checks.push(DiagnosticCheck {
                id: "service.api_readyz".to_string(),
                status: CheckStatus::Pass,
                message: format!("API readiness endpoint responded HTTP 200 ({url})"),
            }),
            Ok(code) => checks.push(DiagnosticCheck {
                id: "service.api_readyz".to_string(),
                status: CheckStatus::Block,
                message: format!("API readiness endpoint returned HTTP {code} ({url})"),
            }),
            Err(err) => checks.push(DiagnosticCheck {
                id: "service.api_readyz".to_string(),
                status: CheckStatus::Warning,
                message: format!("API readiness check unreachable: {err}"),
            }),
        }
    }

    let overall = if checks.iter().any(|c| c.status == CheckStatus::Block) {
        CheckStatus::Block
    } else if checks.iter().any(|c| c.status == CheckStatus::Warning) {
        CheckStatus::Warning
    } else {
        CheckStatus::Pass
    };

    DoctorReport {
        overall,
        version: CLI_VERSION.to_string(),
        expected_schema_version: LATEST_SCHEMA_VERSION,
        checked_at: Utc::now().to_rfc3339(),
        checks,
    }
}

pub fn sha256_file(path: &Path) -> Result<(String, u64), DomainError> {
    let bytes = fs::read(path).map_err(|e| DomainError::Validation {
        code: "FILE_READ_FAILED",
        message: format!("Failed to read '{}': {e}", path.display()),
    })?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok((hex::encode(hasher.finalize()), bytes.len() as u64))
}

/// Executes a custom-format `pg_dump` backup without exposing passwords in CLI arguments,
/// verifies archive integrity via `pg_restore --list`, sets `0600` permissions, and writes a `.sha256` sidecar.
pub fn run_backup(database_url: &str, output_path: &Path) -> Result<BackupReport, DomainError> {
    let parsed = parse_postgres_url(database_url)?;
    if let Some(parent) = output_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| DomainError::Validation {
            code: "BACKUP_DIR_CREATE_FAILED",
            message: format!(
                "Could not create backup directory '{}': {e}",
                parent.display()
            ),
        })?;
    }

    let mut cmd = Command::new("pg_dump");
    cmd.arg("--format=custom")
        .arg("--no-owner")
        .arg("--host")
        .arg(&parsed.host)
        .arg("--port")
        .arg(parsed.port.to_string())
        .arg("--username")
        .arg(&parsed.user)
        .arg("--file")
        .arg(output_path)
        .arg(&parsed.dbname);
    if let Some(ref pwd) = parsed.password {
        cmd.env("PGPASSWORD", pwd);
    }

    let out = cmd.output().map_err(|e| DomainError::Validation {
        code: "PG_DUMP_EXEC_FAILED",
        message: format!("Failed to execute pg_dump (is postgresql-client installed?): {e}"),
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(DomainError::Validation {
            code: "PG_DUMP_FAILED",
            message: format!("pg_dump exited with {}: {}", out.status, stderr.trim()),
        });
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(output_path, fs::Permissions::from_mode(0o600));
    }

    // Verify custom archive integrity via pg_restore --list
    let verify = Command::new("pg_restore")
        .arg("--list")
        .arg(output_path)
        .output()
        .map_err(|e| DomainError::Validation {
            code: "PG_RESTORE_LIST_FAILED",
            message: format!("Failed to verify archive with pg_restore --list: {e}"),
        })?;
    if !verify.status.success() {
        return Err(DomainError::Validation {
            code: "BACKUP_ARCHIVE_CORRUPT",
            message: "pg_restore --list failed to validate the generated backup archive"
                .to_string(),
        });
    }
    let toc_entries = String::from_utf8_lossy(&verify.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with(';'))
        .count();

    let (sha256, byte_size) = sha256_file(output_path)?;
    let checksum_path = Path::new(&format!("{}.sha256", output_path.display())).to_path_buf();
    let file_name = output_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("backup.dump");
    fs::write(&checksum_path, format!("{sha256}  {file_name}\n")).map_err(|e| {
        DomainError::Validation {
            code: "CHECKSUM_WRITE_FAILED",
            message: format!("Failed to write checksum file: {e}"),
        }
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&checksum_path, fs::Permissions::from_mode(0o600));
    }

    Ok(BackupReport {
        output_path: output_path.display().to_string(),
        checksum_path: checksum_path.display().to_string(),
        sha256,
        byte_size,
        verified_toc_entries: toc_entries,
        created_at: Utc::now().to_rfc3339(),
    })
}

/// Verifies backup checksum, enforces explicit target DB confirmation, restores via `pg_restore`,
/// and validates post-restore schema version and core table integrity.
pub async fn run_restore(
    database_url: &str,
    input_path: &Path,
    confirm_target_db: &str,
) -> Result<RestoreReport, DomainError> {
    let parsed = parse_postgres_url(database_url)?;
    if confirm_target_db.trim() != parsed.dbname {
        return Err(DomainError::Validation {
            code: "RESTORE_CONFIRMATION_MISMATCH",
            message: format!(
                "Refusing restore: --confirm-restore '{}' does not match target database '{}'",
                confirm_target_db.trim(),
                parsed.dbname
            ),
        });
    }
    if !input_path.is_file() {
        return Err(DomainError::Validation {
            code: "BACKUP_FILE_NOT_FOUND",
            message: format!("Backup file '{}' does not exist", input_path.display()),
        });
    }

    let checksum_path = Path::new(&format!("{}.sha256", input_path.display())).to_path_buf();
    let mut checksum_verified = false;
    if checksum_path.is_file() {
        let expected_line =
            fs::read_to_string(&checksum_path).map_err(|e| DomainError::Validation {
                code: "CHECKSUM_READ_FAILED",
                message: format!("Failed to read checksum sidecar: {e}"),
            })?;
        let expected = expected_line
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        let (actual, _) = sha256_file(input_path)?;
        if actual != expected {
            return Err(DomainError::Validation {
                code: "BACKUP_CHECKSUM_MISMATCH",
                message: "Backup file SHA-256 does not match its .sha256 sidecar; aborting restore"
                    .to_string(),
            });
        }
        checksum_verified = true;
    }

    let mut cmd = Command::new("pg_restore");
    cmd.arg("--clean")
        .arg("--if-exists")
        .arg("--no-owner")
        .arg("--host")
        .arg(&parsed.host)
        .arg("--port")
        .arg(parsed.port.to_string())
        .arg("--username")
        .arg(&parsed.user)
        .arg("--dbname")
        .arg(&parsed.dbname)
        .arg(input_path);
    if let Some(ref pwd) = parsed.password {
        cmd.env("PGPASSWORD", pwd);
    }

    let out = cmd.output().map_err(|e| DomainError::Validation {
        code: "PG_RESTORE_EXEC_FAILED",
        message: format!("Failed to execute pg_restore: {e}"),
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(DomainError::Validation {
            code: "PG_RESTORE_FAILED",
            message: format!("pg_restore exited with {}: {}", out.status, stderr.trim()),
        });
    }

    // Post-restore validation against live PostgreSQL
    let pool = PgPool::connect(database_url)
        .await
        .map_err(|e| DomainError::Database(e.to_string()))?;
    let schema_ver = MigrationRunner::current_version(&pool).await?;
    let (store_count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM stores")
        .fetch_one(&pool)
        .await?;
    let (product_count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM products")
        .fetch_one(&pool)
        .await?;
    let (order_count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM orders")
        .fetch_one(&pool)
        .await?;
    pool.close().await;

    Ok(RestoreReport {
        input_path: input_path.display().to_string(),
        target_database: parsed.dbname,
        checksum_verified,
        restored_schema_version: schema_ver,
        store_count,
        product_count,
        order_count,
        restored_at: Utc::now().to_rfc3339(),
    })
}

/// Mints a storefront publishable API key (`storefront_public`) for an existing store by slug.
pub async fn create_storefront_publishable_key(
    pool: &PgPool,
    store_slug: &str,
    key_name: &str,
) -> Result<StorefrontKeyReport, DomainError> {
    let row: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM stores WHERE slug = $1")
        .bind(store_slug.trim())
        .fetch_optional(pool)
        .await?;
    let (store_uuid,) = row.ok_or_else(|| DomainError::NotFound {
        code: "STORE_NOT_FOUND",
        message: format!("Store with slug '{}' not found", store_slug.trim()),
    })?;
    let store_id = StoreId::from_uuid(store_uuid);

    // 256-bit cryptographically random publishable key built from two UUIDv4 CSPRNG values
    let raw_key = format!(
        "pk_live_{}{}",
        Uuid::new_v4().simple(),
        Uuid::new_v4().simple()
    );
    let key_id = PgIdentityRepository::create_api_key(
        pool,
        store_id,
        key_name.trim(),
        &raw_key,
        "storefront_public",
        &[],
    )
    .await?;

    Ok(StorefrontKeyReport {
        key_id,
        store_id,
        store_slug: store_slug.trim().to_string(),
        name: key_name.trim().to_string(),
        publishable_key: raw_key,
    })
}

/// Parameters for initial administrator bootstrap via `ferqora bootstrap-admin`.
#[derive(Debug, Clone)]
pub struct BootstrapAdminParams {
    pub store_slug: String,
    pub store_name: String,
    pub currency: String,
    pub email: String,
    pub full_name: String,
    pub password: String,
    pub create_publishable_key: bool,
}

/// Reuses the exact P4-01 initial admin bootstrap flow (zero duplicate identity implementation).
pub async fn run_bootstrap_admin(
    config: &ApiConfig,
    params: BootstrapAdminParams,
) -> Result<serde_json::Value, DomainError> {
    let default_currency = CurrencyCode::from_str(&params.currency)?;
    let pool = config.db_pool_config().connect_pool().await?;
    let _ = MigrationRunner::run_pending_migrations(&pool).await?;

    let outcome = PgIdentityRepository::bootstrap_initial_admin(
        &pool,
        config.master_key.expose_secret().as_bytes(),
        1,
        RequestId::new(),
        &BootstrapInitialAdminInput {
            store_slug: params.store_slug.clone(),
            store_name: params.store_name,
            default_currency,
            admin_email: params.email,
            admin_full_name: params.full_name,
            admin_password: params.password,
            bootstrap_method: "ferqora_cli_bootstrap_admin".to_string(),
        },
    )
    .await?;

    let mut payload = serde_json::to_value(&outcome).map_err(|e| {
        DomainError::Database(format!("Failed to serialize bootstrap outcome: {e}"))
    })?;

    if params.create_publishable_key {
        let key_report =
            create_storefront_publishable_key(&pool, &params.store_slug, "Default Storefront Key")
                .await?;
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(
                "storefront_publishable_key".to_string(),
                serde_json::Value::String(key_report.publishable_key),
            );
            obj.insert(
                "storefront_key_id".to_string(),
                serde_json::Value::String(key_report.key_id.to_string()),
            );
        }
    }

    pool.close().await;
    Ok(payload)
}
