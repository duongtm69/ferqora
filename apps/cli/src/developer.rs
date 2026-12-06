//! Developer ecosystem scaffolding and static validation commands for `ferqora` CLI:
//! - `ferqora theme init <name> [--dir <path>] [--force] [--json]`
//! - `ferqora theme validate <path> [--json]`
//! - `ferqora extension init <name> [--dir <path>] [--force] [--json]`
//! - `ferqora extension validate <path> [--json]`
//!
//! All templates are embedded deterministically at compile time from `templates/theme-starter/`
//! and `templates/extension-starter/` so scaffolding works 100% offline with zero drift.
//! Static validators delegate directly to `ferqora_content::validate_theme_configuration` and
//! `ferqora_extension::validate_app_manifest` so CLI validation matches the live API server.

use std::{
    collections::HashSet,
    fs,
    path::{Component, Path, PathBuf},
};

use ferqora_content::{
    validate_theme_configuration, ThemeConfiguration, ThemeDefinition,
    STOREFRONT_THEME_CONTRACT_VERSION,
};
use ferqora_extension::{
    validate_app_manifest, AppManifest, ALLOWED_WEBHOOK_EVENT_TYPES, EXTENSION_SDK_CONTRACT_VERSION,
};
use ferqora_foundation::DomainError;
use serde::Serialize;

const TPL_THEME_MANIFEST: &str = include_str!("../../../templates/theme-starter/theme.json");
const TPL_THEME_CONFIG: &str = include_str!("../../../templates/theme-starter/theme.config.json");
const TPL_THEME_PACKAGE_JSON: &str = include_str!("../../../templates/theme-starter/package.json");
const TPL_THEME_VALIDATE_JS: &str =
    include_str!("../../../templates/theme-starter/scripts/validate.mjs");
const TPL_THEME_TEST_JS: &str =
    include_str!("../../../templates/theme-starter/tests/theme.test.mjs");
const TPL_THEME_ASSETS_GITKEEP: &str =
    include_str!("../../../templates/theme-starter/assets/.gitkeep");
const TPL_THEME_README: &str = include_str!("../../../templates/theme-starter/README.md");

const TPL_EXT_MANIFEST: &str =
    include_str!("../../../templates/extension-starter/ferqora.extension.json");
const TPL_EXT_PACKAGE_JSON: &str =
    include_str!("../../../templates/extension-starter/package.json");
const TPL_EXT_SERVER_JS: &str = include_str!("../../../templates/extension-starter/src/server.mjs");
const TPL_EXT_WEBHOOKS_JS: &str =
    include_str!("../../../templates/extension-starter/src/webhooks.mjs");
const TPL_EXT_HANDLER_JS: &str =
    include_str!("../../../templates/extension-starter/src/handlers/orderPlaced.mjs");
const TPL_EXT_TEST_JS: &str =
    include_str!("../../../templates/extension-starter/tests/extension.test.mjs");
const TPL_EXT_ENV_EXAMPLE: &str = include_str!("../../../templates/extension-starter/.env.example");
const TPL_EXT_DOCKERFILE: &str = include_str!("../../../templates/extension-starter/Dockerfile");
const TPL_EXT_COMPOSE_LOCAL: &str =
    include_str!("../../../templates/extension-starter/docker-compose.local.yml");
const TPL_EXT_README: &str = include_str!("../../../templates/extension-starter/README.md");

const ALLOWED_THEME_MANIFEST_KEYS: &[&str] = &[
    "schema_version",
    "theme_id",
    "name",
    "description",
    "theme_version",
    "compatibility_version",
    "author",
    "license",
    "documentation_url",
    "locale",
    "preview_image",
    "allowed_sections",
    "assets",
];

const ALLOWED_THEME_CONFIG_KEYS: &[&str] = &[
    "tokens",
    "sections",
    "layout",
    "navigation",
    "components",
    "assets",
    "responsive",
];

const ALLOWED_SECTION_TYPES: &[&str] = &[
    "announcement_bar",
    "hero",
    "featured_products",
    "product_grid",
    "category_grid",
    "rich_text",
    "editorial_banner",
    "footer_links",
];

const ALLOWED_EXT_MANIFEST_KEYS: &[&str] = &[
    "schema_version",
    "app_identifier",
    "name",
    "description",
    "version",
    "publisher",
    "license",
    "sdk_constraint",
    "ferqora_compatibility",
    "homepage_url",
    "permissions",
    "supported_events",
    "entrypoints",
    "config_schema",
    "admin_extensions",
    "theme_extensions",
];

#[derive(Debug, Clone, Serialize)]
pub struct ValidationMessage {
    pub code: String,
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScaffoldReport {
    pub kind: String,
    pub identifier: String,
    pub target_dir: String,
    pub files_written: Vec<String>,
    pub next_steps: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThemeValidateReport {
    pub valid: bool,
    pub validation_scope: String,
    pub path: String,
    pub theme_id: Option<String>,
    pub theme_version: Option<String>,
    pub engine_contract_version: String,
    pub normalized_etag: Option<String>,
    pub errors: Vec<ValidationMessage>,
    pub warnings: Vec<ValidationMessage>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExtensionValidateReport {
    pub valid: bool,
    pub validation_scope: String,
    pub path: String,
    pub app_identifier: Option<String>,
    pub version: Option<String>,
    pub sdk_contract_version: String,
    pub permissions: Vec<String>,
    pub supported_events: Vec<String>,
    pub errors: Vec<ValidationMessage>,
    pub warnings: Vec<ValidationMessage>,
    pub note: String,
}

fn domain_error_code(err: &DomainError) -> &'static str {
    match err {
        DomainError::Validation { code, .. }
        | DomainError::Forbidden { code, .. }
        | DomainError::Conflict { code, .. }
        | DomainError::NotFound { code, .. }
        | DomainError::Unauthorized { code, .. } => code,
        _ => "VALIDATION_ERROR",
    }
}

fn ensure_no_parent_traversal(path: &Path) -> Result<(), DomainError> {
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(DomainError::Validation {
                code: "PATH_TRAVERSAL_FORBIDDEN",
                message: format!(
                    "Path '{}' must not contain '..' traversal segments",
                    path.display()
                ),
            });
        }
    }
    Ok(())
}

fn validate_slug_name(raw: &str, code: &'static str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.len() < 3
        || trimmed.len() > 80
        || !trimmed
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(DomainError::Validation {
            code,
            message: format!(
                "Invalid identifier '{raw}': must be 3..=80 chars matching ^[a-z0-9][a-z0-9_-]{{2,79}}$"
            ),
        });
    }
    Ok(trimmed.to_string())
}

fn validate_extension_identifier(raw: &str) -> Result<(String, String), DomainError> {
    let trimmed = raw.trim();
    if trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || !(3..=100).contains(&trimmed.len())
        || !trimmed.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' || b == b'.'
        })
    {
        return Err(DomainError::Validation {
            code: "INVALID_EXTENSION_NAME",
            message: format!(
                "Invalid extension name '{raw}': must be 3..=100 lowercase alphanumeric, '-', '_', or '.' characters without '..' or path separators"
            ),
        });
    }
    let dir_name = trimmed.replace('.', "-");
    let app_identifier = if trimmed.contains('.') {
        trimmed.to_string()
    } else {
        format!("com.example.{trimmed}")
    };
    Ok((dir_name, app_identifier))
}

fn title_case_from_slug(slug: &str) -> String {
    slug.split(['-', '_', '.'])
        .filter(|s| !s.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn prepare_scaffold_directory(target: &Path, force: bool) -> Result<(), DomainError> {
    ensure_no_parent_traversal(target)?;
    if target.exists() {
        if !target.is_dir() {
            return Err(DomainError::Validation {
                code: "TARGET_NOT_DIRECTORY",
                message: format!(
                    "Target '{}' exists and is not a directory",
                    target.display()
                ),
            });
        }
        let has_entries = fs::read_dir(target)
            .map_err(|e| DomainError::Validation {
                code: "TARGET_DIR_READ_FAILED",
                message: format!("Failed to inspect '{}': {e}", target.display()),
            })?
            .next()
            .is_some();
        if has_entries && !force {
            return Err(DomainError::Conflict {
                code: "TARGET_DIRECTORY_EXISTS",
                message: format!(
                    "Directory '{}' already exists and is not empty. Pass --force to overwrite scaffolded files.",
                    target.display()
                ),
            });
        }
    } else {
        fs::create_dir_all(target).map_err(|e| DomainError::Validation {
            code: "TARGET_DIR_CREATE_FAILED",
            message: format!("Failed to create '{}': {e}", target.display()),
        })?;
    }
    Ok(())
}

fn write_scaffold_file(
    root: &Path,
    rel: &str,
    contents: &str,
    written: &mut Vec<String>,
) -> Result<(), DomainError> {
    let dest = root.join(rel);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| DomainError::Validation {
            code: "SCAFFOLD_WRITE_FAILED",
            message: format!("Failed to create parent directory for '{rel}': {e}"),
        })?;
    }
    fs::write(&dest, contents).map_err(|e| DomainError::Validation {
        code: "SCAFFOLD_WRITE_FAILED",
        message: format!("Failed to write '{}': {e}", dest.display()),
    })?;
    written.push(rel.to_string());
    Ok(())
}

/// Scaffolds a new declarative storefront theme project offline from `templates/theme-starter/`.
pub fn run_theme_init(
    theme_name: &str,
    target_dir: Option<&Path>,
    force: bool,
) -> Result<ScaffoldReport, DomainError> {
    let theme_id = validate_slug_name(theme_name, "INVALID_THEME_ID")?;
    let dest: PathBuf = match target_dir {
        Some(dir) => dir.to_path_buf(),
        None => PathBuf::from(&theme_id),
    };
    prepare_scaffold_directory(&dest, force)?;

    let display_name = title_case_from_slug(&theme_id);
    let mut manifest_val: serde_json::Value =
        serde_json::from_str(TPL_THEME_MANIFEST).map_err(|e| {
            DomainError::Database(format!("Corrupt embedded theme starter manifest: {e}"))
        })?;
    if let Some(obj) = manifest_val.as_object_mut() {
        obj.insert("theme_id".to_string(), serde_json::json!(theme_id));
        obj.insert("name".to_string(), serde_json::json!(display_name));
    }
    let manifest_str = format!(
        "{}\n",
        serde_json::to_string_pretty(&manifest_val).unwrap_or_default()
    );

    let mut pkg_val: serde_json::Value =
        serde_json::from_str(TPL_THEME_PACKAGE_JSON).map_err(|e| {
            DomainError::Database(format!("Corrupt embedded theme starter package.json: {e}"))
        })?;
    if let Some(obj) = pkg_val.as_object_mut() {
        obj.insert("name".to_string(), serde_json::json!(theme_id));
    }
    let pkg_str = format!(
        "{}\n",
        serde_json::to_string_pretty(&pkg_val).unwrap_or_default()
    );

    let mut written = Vec::new();
    write_scaffold_file(&dest, "theme.json", &manifest_str, &mut written)?;
    write_scaffold_file(&dest, "theme.config.json", TPL_THEME_CONFIG, &mut written)?;
    write_scaffold_file(&dest, "package.json", &pkg_str, &mut written)?;
    write_scaffold_file(
        &dest,
        "scripts/validate.mjs",
        TPL_THEME_VALIDATE_JS,
        &mut written,
    )?;
    write_scaffold_file(
        &dest,
        "tests/theme.test.mjs",
        TPL_THEME_TEST_JS,
        &mut written,
    )?;
    write_scaffold_file(
        &dest,
        "assets/.gitkeep",
        TPL_THEME_ASSETS_GITKEEP,
        &mut written,
    )?;
    write_scaffold_file(&dest, "README.md", TPL_THEME_README, &mut written)?;

    let dir_display = dest.display().to_string();
    Ok(ScaffoldReport {
        kind: "theme".to_string(),
        identifier: theme_id,
        target_dir: dir_display.clone(),
        files_written: written,
        next_steps: vec![
            format!("cd {dir_display}"),
            "Edit theme.json and theme.config.json tokens/sections".to_string(),
            format!("ferqora theme validate {dir_display}"),
            "npm test && npm run pack:payload".to_string(),
            "Publish draft via PUT /api/v1/admin/themes and POST /api/v1/admin/themes/<theme_id>/publish".to_string(),
        ],
    })
}

/// Statically validates a FERQORA theme directory (`theme.json` + `theme.config.json`)
/// using the exact server-side `crates/ferqora-content` rules plus strict schema checks.
pub fn run_theme_validate(theme_dir: &Path) -> Result<ThemeValidateReport, DomainError> {
    ensure_no_parent_traversal(theme_dir)?;
    let mut errors: Vec<ValidationMessage> = Vec::new();
    let mut warnings: Vec<ValidationMessage> = Vec::new();

    let manifest_path = theme_dir.join("theme.json");
    let config_path = theme_dir.join("theme.config.json");

    if !manifest_path.is_file() {
        errors.push(ValidationMessage {
            code: "MISSING_THEME_MANIFEST".to_string(),
            path: "theme.json".to_string(),
            message: format!("Required file '{}' not found", manifest_path.display()),
        });
    }
    if !config_path.is_file() {
        errors.push(ValidationMessage {
            code: "MISSING_THEME_CONFIG".to_string(),
            path: "theme.config.json".to_string(),
            message: format!("Required file '{}' not found", config_path.display()),
        });
    }

    if !errors.is_empty() {
        return Ok(ThemeValidateReport {
            valid: false,
            validation_scope: "static_only".to_string(),
            path: theme_dir.display().to_string(),
            theme_id: None,
            theme_version: None,
            engine_contract_version: STOREFRONT_THEME_CONTRACT_VERSION.to_string(),
            normalized_etag: None,
            errors,
            warnings,
            note: "Static validation failed before server-side schema verification.".to_string(),
        });
    }

    let manifest_raw = fs::read_to_string(&manifest_path).map_err(|e| DomainError::Validation {
        code: "THEME_MANIFEST_READ_FAILED",
        message: format!("Failed to read '{}': {e}", manifest_path.display()),
    })?;
    let config_raw = fs::read_to_string(&config_path).map_err(|e| DomainError::Validation {
        code: "THEME_CONFIG_READ_FAILED",
        message: format!("Failed to read '{}': {e}", config_path.display()),
    })?;

    let manifest_json: serde_json::Value = match serde_json::from_str(&manifest_raw) {
        Ok(v) => v,
        Err(e) => {
            errors.push(ValidationMessage {
                code: "INVALID_THEME_MANIFEST_JSON".to_string(),
                path: "theme.json".to_string(),
                message: format!("Malformed JSON in theme.json: {e}"),
            });
            serde_json::Value::Null
        }
    };
    let config_json: serde_json::Value = match serde_json::from_str(&config_raw) {
        Ok(v) => v,
        Err(e) => {
            errors.push(ValidationMessage {
                code: "INVALID_THEME_CONFIG_JSON".to_string(),
                path: "theme.config.json".to_string(),
                message: format!("Malformed JSON in theme.config.json: {e}"),
            });
            serde_json::Value::Null
        }
    };

    let mut theme_id_opt = None;
    let mut theme_version_opt = None;
    let mut declared_sections: Option<HashSet<String>> = None;

    if let Some(mobj) = manifest_json.as_object() {
        for key in mobj.keys() {
            if !ALLOWED_THEME_MANIFEST_KEYS.contains(&key.as_str()) {
                errors.push(ValidationMessage {
                    code: "UNKNOWN_MANIFEST_FIELD".to_string(),
                    path: format!("theme.json.{key}"),
                    message: format!("Unsupported field '{key}' in theme.json"),
                });
            }
        }
        match mobj.get("schema_version") {
            None => warnings.push(ValidationMessage {
                code: "MISSING_SCHEMA_VERSION".to_string(),
                path: "theme.json.schema_version".to_string(),
                message: "schema_version omitted; add \"schema_version\": 1".to_string(),
            }),
            Some(v) if v.as_i64() == Some(1) => {}
            Some(other) => errors.push(ValidationMessage {
                code: "UNSUPPORTED_THEME_SCHEMA_VERSION".to_string(),
                path: "theme.json.schema_version".to_string(),
                message: format!("Unsupported schema_version '{other}'; expected 1"),
            }),
        }
        if let Some(arr) = mobj.get("allowed_sections").and_then(|v| v.as_array()) {
            let mut set = HashSet::new();
            for (idx, item) in arr.iter().enumerate() {
                match item.as_str() {
                    Some(s) if ALLOWED_SECTION_TYPES.contains(&s) => {
                        if !set.insert(s.to_string()) {
                            errors.push(ValidationMessage {
                                code: "DUPLICATE_ALLOWED_SECTION".to_string(),
                                path: format!("theme.json.allowed_sections[{idx}]"),
                                message: format!("Duplicate allowed section '{s}'"),
                            });
                        }
                    }
                    other => errors.push(ValidationMessage {
                        code: "DISALLOWED_THEME_SECTION_TYPE".to_string(),
                        path: format!("theme.json.allowed_sections[{idx}]"),
                        message: format!("Disallowed section type '{other:?}'"),
                    }),
                }
            }
            declared_sections = Some(set);
        }
        theme_id_opt = mobj
            .get("theme_id")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        theme_version_opt = mobj
            .get("theme_version")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
    } else if errors.is_empty() {
        errors.push(ValidationMessage {
            code: "INVALID_THEME_MANIFEST".to_string(),
            path: "theme.json".to_string(),
            message: "theme.json must be a JSON object".to_string(),
        });
    }

    if let Some(cobj) = config_json.as_object() {
        for key in cobj.keys() {
            if !ALLOWED_THEME_CONFIG_KEYS.contains(&key.as_str()) {
                errors.push(ValidationMessage {
                    code: "UNKNOWN_CONFIG_FIELD".to_string(),
                    path: format!("theme.config.json.{key}"),
                    message: format!("Unsupported top-level field '{key}' in theme.config.json"),
                });
            }
        }
        if let (Some(allowed), Some(secs)) = (
            &declared_sections,
            cobj.get("sections").and_then(|v| v.as_object()),
        ) {
            if !allowed.is_empty() {
                for (sec_key, sec_val) in secs {
                    if let Some(t) = sec_val.get("type").and_then(|v| v.as_str()) {
                        if !allowed.contains(t) {
                            errors.push(ValidationMessage {
                                code: "UNDECLARED_THEME_SECTION_TYPE".to_string(),
                                path: format!("theme.config.json.sections.{sec_key}.type"),
                                message: format!(
                                    "Section type '{t}' is not declared in theme.json.allowed_sections"
                                ),
                            });
                        }
                    }
                }
            }
        }
    }

    let mut normalized_etag = None;
    if errors.is_empty() {
        let def = ThemeDefinition {
            theme_id: manifest_json
                .get("theme_id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            name: manifest_json
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            theme_version: manifest_json
                .get("theme_version")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
            compatibility_version: manifest_json
                .get("compatibility_version")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string(),
        };
        match serde_json::from_value::<ThemeConfiguration>(config_json.clone()) {
            Ok(cfg) => {
                // Duplicate asset key check + local asset reference check
                let mut seen_keys = HashSet::new();
                for (idx, asset) in cfg.assets.iter().enumerate() {
                    if !seen_keys.insert(asset.asset_key.clone()) {
                        errors.push(ValidationMessage {
                            code: "DUPLICATE_THEME_ASSET_KEY".to_string(),
                            path: format!("theme.config.json.assets[{idx}].asset_key"),
                            message: format!("Duplicate asset_key '{}'", asset.asset_key),
                        });
                    }
                    if let Some(rel) = asset.url.strip_prefix("/assets/") {
                        if rel.contains("..") || rel.contains('\\') {
                            errors.push(ValidationMessage {
                                code: "INVALID_THEME_ASSET_URL".to_string(),
                                path: format!("theme.config.json.assets[{idx}].url"),
                                message: "Asset URL contains unsafe path traversal".to_string(),
                            });
                        } else if !theme_dir.join("assets").join(rel).is_file() {
                            warnings.push(ValidationMessage {
                                code: "LOCAL_ASSET_FILE_NOT_FOUND".to_string(),
                                path: format!("theme.config.json.assets[{idx}].url"),
                                message: format!(
                                    "Local asset '{}' was not found under '{}/assets/'",
                                    asset.url,
                                    theme_dir.display()
                                ),
                            });
                        }
                    }
                }

                match validate_theme_configuration(&def, &cfg) {
                    Ok(res) => {
                        normalized_etag = res.normalized_etag;
                    }
                    Err(err) => {
                        errors.push(ValidationMessage {
                            code: domain_error_code(&err).to_string(),
                            path: "theme.config.json".to_string(),
                            message: err.to_string(),
                        });
                    }
                }
            }
            Err(e) => {
                errors.push(ValidationMessage {
                    code: "INVALID_THEME_CONFIGURATION".to_string(),
                    path: "theme.config.json".to_string(),
                    message: format!("theme.config.json does not match ThemeConfiguration: {e}"),
                });
            }
        }
    }

    let valid = errors.is_empty();
    Ok(ThemeValidateReport {
        valid,
        validation_scope: "static_only".to_string(),
        path: theme_dir.display().to_string(),
        theme_id: theme_id_opt,
        theme_version: theme_version_opt,
        engine_contract_version: STOREFRONT_THEME_CONTRACT_VERSION.to_string(),
        normalized_etag,
        errors,
        warnings,
        note: if valid {
            "Static theme validation passed against Theme Engine v1 rules. Publish to a local FERQORA instance to verify live storefront rendering.".to_string()
        } else {
            "Static theme validation failed. Fix the reported errors before publishing.".to_string()
        },
    })
}

/// Scaffolds a new out-of-process FERQORA extension project offline from `templates/extension-starter/`.
pub fn run_extension_init(
    ext_name: &str,
    target_dir: Option<&Path>,
    force: bool,
) -> Result<ScaffoldReport, DomainError> {
    let (dir_slug, app_identifier) = validate_extension_identifier(ext_name)?;
    let dest: PathBuf = match target_dir {
        Some(dir) => dir.to_path_buf(),
        None => PathBuf::from(&dir_slug),
    };
    prepare_scaffold_directory(&dest, force)?;

    let display_name = title_case_from_slug(&dir_slug);
    let mut manifest_val: serde_json::Value =
        serde_json::from_str(TPL_EXT_MANIFEST).map_err(|e| {
            DomainError::Database(format!("Corrupt embedded extension starter manifest: {e}"))
        })?;
    if let Some(obj) = manifest_val.as_object_mut() {
        obj.insert(
            "app_identifier".to_string(),
            serde_json::json!(app_identifier),
        );
        obj.insert("name".to_string(), serde_json::json!(display_name));
    }
    let manifest_str = format!(
        "{}\n",
        serde_json::to_string_pretty(&manifest_val).unwrap_or_default()
    );

    let mut pkg_val: serde_json::Value =
        serde_json::from_str(TPL_EXT_PACKAGE_JSON).map_err(|e| {
            DomainError::Database(format!(
                "Corrupt embedded extension starter package.json: {e}"
            ))
        })?;
    if let Some(obj) = pkg_val.as_object_mut() {
        obj.insert("name".to_string(), serde_json::json!(dir_slug));
    }
    let pkg_str = format!(
        "{}\n",
        serde_json::to_string_pretty(&pkg_val).unwrap_or_default()
    );

    let mut written = Vec::new();
    write_scaffold_file(&dest, "ferqora.extension.json", &manifest_str, &mut written)?;
    write_scaffold_file(&dest, "package.json", &pkg_str, &mut written)?;
    write_scaffold_file(&dest, "src/server.mjs", TPL_EXT_SERVER_JS, &mut written)?;
    write_scaffold_file(&dest, "src/webhooks.mjs", TPL_EXT_WEBHOOKS_JS, &mut written)?;
    write_scaffold_file(
        &dest,
        "src/handlers/orderPlaced.mjs",
        TPL_EXT_HANDLER_JS,
        &mut written,
    )?;
    write_scaffold_file(
        &dest,
        "tests/extension.test.mjs",
        TPL_EXT_TEST_JS,
        &mut written,
    )?;
    write_scaffold_file(&dest, ".env.example", TPL_EXT_ENV_EXAMPLE, &mut written)?;
    write_scaffold_file(&dest, "Dockerfile", TPL_EXT_DOCKERFILE, &mut written)?;
    write_scaffold_file(
        &dest,
        "docker-compose.local.yml",
        TPL_EXT_COMPOSE_LOCAL,
        &mut written,
    )?;
    write_scaffold_file(&dest, "README.md", TPL_EXT_README, &mut written)?;

    let dir_display = dest.display().to_string();
    Ok(ScaffoldReport {
        kind: "extension".to_string(),
        identifier: app_identifier,
        target_dir: dir_display.clone(),
        files_written: written,
        next_steps: vec![
            format!("cd {dir_display}"),
            format!("ferqora extension validate {dir_display}"),
            "Install @ferqora/extension-sdk and run `npm test`".to_string(),
            "Register via POST /api/v1/admin/apps (Step-Up MFA) and put one-time credentials in local .env".to_string(),
            "Run `npm start` as an isolated service and verify integration against local FERQORA API".to_string(),
        ],
    })
}

/// Statically validates a FERQORA extension directory (`ferqora.extension.json`) using
/// `crates/ferqora-extension::validate_app_manifest` plus schema, entrypoint, and least-privilege checks.
pub fn run_extension_validate(ext_dir: &Path) -> Result<ExtensionValidateReport, DomainError> {
    ensure_no_parent_traversal(ext_dir)?;
    let mut errors: Vec<ValidationMessage> = Vec::new();
    let mut warnings: Vec<ValidationMessage> = Vec::new();

    let manifest_path = ext_dir.join("ferqora.extension.json");
    if !manifest_path.is_file() {
        errors.push(ValidationMessage {
            code: "MISSING_EXTENSION_MANIFEST".to_string(),
            path: "ferqora.extension.json".to_string(),
            message: format!("Required file '{}' not found", manifest_path.display()),
        });
        return Ok(ExtensionValidateReport {
            valid: false,
            validation_scope: "static_only".to_string(),
            path: ext_dir.display().to_string(),
            app_identifier: None,
            version: None,
            sdk_contract_version: EXTENSION_SDK_CONTRACT_VERSION.to_string(),
            permissions: Vec::new(),
            supported_events: Vec::new(),
            errors,
            warnings,
            note: "Static validation failed: ferqora.extension.json is missing.".to_string(),
        });
    }

    let raw = fs::read_to_string(&manifest_path).map_err(|e| DomainError::Validation {
        code: "EXTENSION_MANIFEST_READ_FAILED",
        message: format!("Failed to read '{}': {e}", manifest_path.display()),
    })?;
    let json_val: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            errors.push(ValidationMessage {
                code: "INVALID_EXTENSION_JSON".to_string(),
                path: "ferqora.extension.json".to_string(),
                message: format!("Malformed JSON: {e}"),
            });
            serde_json::Value::Null
        }
    };

    let mut app_identifier = None;
    let mut version = None;
    let mut permissions = Vec::new();
    let mut supported_events = Vec::new();

    if let Some(obj) = json_val.as_object() {
        for key in obj.keys() {
            if !ALLOWED_EXT_MANIFEST_KEYS.contains(&key.as_str()) {
                errors.push(ValidationMessage {
                    code: "UNKNOWN_MANIFEST_FIELD".to_string(),
                    path: format!("ferqora.extension.json.{key}"),
                    message: format!("Unsupported field '{key}' in extension manifest"),
                });
            }
        }
        if obj.get("schema_version").and_then(|v| v.as_i64()) != Some(1) {
            errors.push(ValidationMessage {
                code: "UNSUPPORTED_EXTENSION_SCHEMA_VERSION".to_string(),
                path: "ferqora.extension.json.schema_version".to_string(),
                message: "schema_version must be integer 1".to_string(),
            });
        }
        if obj
            .get("license")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or_default()
            .is_empty()
        {
            errors.push(ValidationMessage {
                code: "INVALID_APP_LICENSE".to_string(),
                path: "ferqora.extension.json.license".to_string(),
                message: "license must be a non-empty SPDX identifier".to_string(),
            });
        }
        if let Some(ep) = obj.get("entrypoints") {
            if let Some(ep_obj) = ep.as_object() {
                for req in ["webhook_path", "health_path"] {
                    let p = ep_obj.get(req).and_then(|v| v.as_str()).unwrap_or_default();
                    if !p.starts_with('/') || p.contains("..") || p.contains('\\') {
                        errors.push(ValidationMessage {
                            code: "INVALID_ENTRYPOINT_PATH".to_string(),
                            path: format!("ferqora.extension.json.entrypoints.{req}"),
                            message: format!("{req} must start with '/' and contain no '..'"),
                        });
                    }
                }
            } else {
                errors.push(ValidationMessage {
                    code: "INVALID_ENTRYPOINTS".to_string(),
                    path: "ferqora.extension.json.entrypoints".to_string(),
                    message: "entrypoints must be an object".to_string(),
                });
            }
        } else {
            warnings.push(ValidationMessage {
                code: "MISSING_ENTRYPOINTS".to_string(),
                path: "ferqora.extension.json.entrypoints".to_string(),
                message: "entrypoints.webhook_path and entrypoints.health_path are recommended"
                    .to_string(),
            });
        }

        if let Some(perms_arr) = obj.get("permissions").and_then(|v| v.as_array()) {
            let mut seen = HashSet::new();
            for (idx, p) in perms_arr.iter().enumerate() {
                if let Some(s) = p.as_str() {
                    if !seen.insert(s.to_string()) {
                        errors.push(ValidationMessage {
                            code: "DUPLICATE_APP_SCOPE".to_string(),
                            path: format!("ferqora.extension.json.permissions[{idx}]"),
                            message: format!("Duplicate permission scope '{s}'"),
                        });
                    }
                }
            }
            if seen.len() > 4 {
                warnings.push(ValidationMessage {
                    code: "BROAD_EXTENSION_PERMISSIONS".to_string(),
                    path: "ferqora.extension.json.permissions".to_string(),
                    message: format!(
                        "Extension declares {} scopes; review for least privilege",
                        seen.len()
                    ),
                });
            }
        }

        if let Some(ev_arr) = obj.get("supported_events").and_then(|v| v.as_array()) {
            let mut seen = HashSet::new();
            for (idx, ev) in ev_arr.iter().enumerate() {
                match ev.as_str() {
                    Some(s) if ALLOWED_WEBHOOK_EVENT_TYPES.contains(&s) => {
                        if !seen.insert(s.to_string()) {
                            errors.push(ValidationMessage {
                                code: "DUPLICATE_WEBHOOK_EVENT_TYPE".to_string(),
                                path: format!("ferqora.extension.json.supported_events[{idx}]"),
                                message: format!("Duplicate webhook event '{s}'"),
                            });
                        }
                    }
                    other => errors.push(ValidationMessage {
                        code: "UNSUPPORTED_WEBHOOK_EVENT_TYPE".to_string(),
                        path: format!("ferqora.extension.json.supported_events[{idx}]"),
                        message: format!("Unsupported webhook event '{other:?}'"),
                    }),
                }
            }
        }

        if let Some(cfg_schema) = obj.get("config_schema") {
            if !cfg_schema.is_object() {
                errors.push(ValidationMessage {
                    code: "INVALID_CONFIG_SCHEMA".to_string(),
                    path: "ferqora.extension.json.config_schema".to_string(),
                    message: "config_schema must be a JSON object".to_string(),
                });
            }
        }
    } else if errors.is_empty() {
        errors.push(ValidationMessage {
            code: "INVALID_EXTENSION_MANIFEST".to_string(),
            path: "ferqora.extension.json".to_string(),
            message: "ferqora.extension.json must be a JSON object".to_string(),
        });
    }

    if let Ok(app_manifest) = serde_json::from_value::<AppManifest>(json_val.clone()) {
        app_identifier = Some(app_manifest.app_identifier.clone());
        version = Some(app_manifest.version.clone());
        match validate_app_manifest(&app_manifest) {
            Ok(validated) => {
                permissions = validated
                    .scopes
                    .iter()
                    .map(|s| s.as_str().to_string())
                    .collect();
                supported_events = validated.supported_events;
            }
            Err(err) => {
                errors.push(ValidationMessage {
                    code: domain_error_code(&err).to_string(),
                    path: "ferqora.extension.json".to_string(),
                    message: err.to_string(),
                });
            }
        }
    } else if errors.is_empty() {
        errors.push(ValidationMessage {
            code: "INVALID_EXTENSION_MANIFEST".to_string(),
            path: "ferqora.extension.json".to_string(),
            message: "ferqora.extension.json is missing required AppManifest fields".to_string(),
        });
    }

    let valid = errors.is_empty();
    Ok(ExtensionValidateReport {
        valid,
        validation_scope: "static_only".to_string(),
        path: ext_dir.display().to_string(),
        app_identifier,
        version,
        sdk_contract_version: EXTENSION_SDK_CONTRACT_VERSION.to_string(),
        permissions,
        supported_events,
        errors,
        warnings,
        note: if valid {
            "Static manifest validation passed. This confirms schema and least-privilege rules only — it does NOT prove runtime execution; run unit tests and live integration tests against a running FERQORA instance.".to_string()
        } else {
            "Static extension validation failed. Fix the reported errors before installing."
                .to_string()
        },
    })
}
