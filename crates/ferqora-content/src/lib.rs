//! `ferqora-content` — Layer 2 (`L2`) pages, menus, redirects, versioned Storefront Theme Engine,
//! and server-side HTML/JSON sanitization (`P4-02-01` & `P4-02-02`).
//!
//! Ownership (`docs/02-architecture.md`):
//! - Tables: `pages`, `menus`, `redirects`, `theme_instances`, `theme_settings`
//! - Allowed internal crate dependencies: `L0`, `ferqora-store`

use std::str::FromStr;

use chrono::{DateTime, Utc};
use ferqora_foundation::{ChannelId, DomainError, PaginationLimit, RequestId, StoreId, UserId};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

pub mod visual_editor;
pub use visual_editor::*;

pub const STOREFRONT_THEME_CONTRACT_MAJOR: u32 = 1;
pub const STOREFRONT_THEME_CONTRACT_VERSION: &str = "1.0.0";
pub const MAX_THEME_CONFIG_BYTES: usize = 262_144;
pub const MAX_THEME_JSON_DEPTH: usize = 8;

const FORBIDDEN_PATTERNS: &[&str] = &[
    "<script",
    "</script",
    "<iframe",
    "<object",
    "<embed",
    "<applet",
    "<meta",
    "<link",
    "<style",
    "<svg",
    "<math",
    "javascript:",
    "vbscript:",
    "data:text/html",
    "onerror=",
    "onload=",
    "onclick=",
    "onmouseover=",
    "onfocus=",
    "expression(",
];

const FORBIDDEN_JSON_KEYS: &[&str] = &["__proto__", "constructor", "prototype"];

const ALLOWED_TOKEN_TOP_KEYS: &[&str] = &[
    "colors",
    "typography",
    "spacing",
    "radii",
    "shadows",
    "breakpoints",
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

const ALLOWED_ASSET_MIMES: &[&str] = &[
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/avif",
    "font/woff2",
];

/// Validates and sanitizes rich-text HTML content (`products.description_html`, `pages.body_sanitized_html`)
/// against Stored XSS vectors (`TM-10`, `OWASP ASVS V5`).
pub fn validate_and_sanitize_html(raw_html: &str) -> Result<String, DomainError> {
    let lower = raw_html.to_ascii_lowercase();
    for forbidden in FORBIDDEN_PATTERNS {
        if lower.contains(forbidden) {
            return Err(DomainError::Validation {
                code: "UNSAFE_HTML_CONTENT_REJECTED",
                message: format!(
                    "HTML content contains forbidden executable pattern: '{forbidden}'"
                ),
            });
        }
    }
    Ok(raw_html.trim().to_string())
}

// =============================================================================
// P4-02-01 — THEME DOMAIN TYPES & STRICT CONFIGURATION VALIDATION
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeRole {
    Live,
    Draft,
    Archived,
}

impl ThemeRole {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Live => "live",
            Self::Draft => "draft",
            Self::Archived => "archived",
        }
    }
}

impl FromStr for ThemeRole {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "live" => Ok(Self::Live),
            "draft" => Ok(Self::Draft),
            "archived" => Ok(Self::Archived),
            other => Err(DomainError::Validation {
                code: "INVALID_THEME_ROLE",
                message: format!("Invalid theme role: '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ThemeVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl ThemeVersion {
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim().trim_start_matches('v');
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() != 3 {
            return Err(DomainError::Validation {
                code: "INVALID_THEME_VERSION",
                message: format!(
                    "Theme version '{raw}' must use semantic version MAJOR.MINOR.PATCH"
                ),
            });
        }
        let major = parts[0]
            .parse::<u32>()
            .map_err(|_| DomainError::Validation {
                code: "INVALID_THEME_VERSION",
                message: format!("Invalid major version in '{raw}'"),
            })?;
        let minor = parts[1]
            .parse::<u32>()
            .map_err(|_| DomainError::Validation {
                code: "INVALID_THEME_VERSION",
                message: format!("Invalid minor version in '{raw}'"),
            })?;
        let patch = parts[2]
            .parse::<u32>()
            .map_err(|_| DomainError::Validation {
                code: "INVALID_THEME_VERSION",
                message: format!("Invalid patch version in '{raw}'"),
            })?;
        Ok(Self {
            major,
            minor,
            patch,
        })
    }

    pub fn validate_compatibility_constraint(constraint: &str) -> Result<(), DomainError> {
        let c = constraint.trim();
        let stripped = c.trim_start_matches('^').trim_start_matches('~');
        let parsed = Self::parse(stripped)?;
        if parsed.major != STOREFRONT_THEME_CONTRACT_MAJOR {
            return Err(DomainError::Validation {
                code: "INCOMPATIBLE_THEME_VERSION",
                message: format!(
                    "Theme compatibility constraint '{constraint}' is incompatible with storefront contract v{STOREFRONT_THEME_CONTRACT_VERSION}"
                ),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThemeAsset {
    pub asset_key: String,
    pub url: String,
    pub mime_type: String,
    pub alt_text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThemeDefinition {
    pub theme_id: String,
    pub name: String,
    pub theme_version: String,
    pub compatibility_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThemeManifest {
    pub theme_id: String,
    pub name: String,
    pub theme_version: String,
    pub compatibility_version: String,
    #[serde(default)]
    pub allowed_sections: Vec<String>,
    #[serde(default)]
    pub assets: Vec<ThemeAsset>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThemeConfiguration {
    pub tokens: serde_json::Value,
    pub sections: serde_json::Value,
    #[serde(default)]
    pub layout: serde_json::Value,
    #[serde(default)]
    pub navigation: serde_json::Value,
    #[serde(default)]
    pub components: serde_json::Value,
    #[serde(default)]
    pub assets: Vec<ThemeAsset>,
    #[serde(default)]
    pub responsive: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreThemeAssignment {
    pub id: Uuid,
    pub store_id: StoreId,
    pub channel_id: ChannelId,
    pub theme_id: String,
    pub name: String,
    pub theme_version: String,
    pub compatibility_version: String,
    pub role: ThemeRole,
    pub revision: i64,
    pub published_at: Option<DateTime<Utc>>,
    pub etag_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThemeValidationResult {
    pub valid: bool,
    pub errors: Vec<String>,
    pub normalized_etag: Option<String>,
}

/// Public storefront theme payload returned by `GET /api/v1/storefront/theme`.
/// Strictly excludes drafts, admin audit IDs, secrets, and `private_metadata_json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThemeConfigurationView {
    pub theme_id: String,
    pub name: String,
    pub theme_version: String,
    pub compatibility_version: String,
    pub locale: String,
    pub revision: i64,
    pub etag: String,
    pub is_system_default: bool,
    pub tokens: serde_json::Value,
    pub sections: serde_json::Value,
    pub layout: serde_json::Value,
    pub navigation: serde_json::Value,
    pub components: serde_json::Value,
    pub assets: Vec<ThemeAsset>,
    pub responsive: serde_json::Value,
}

pub type PublishedTheme = ThemeConfigurationView;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertThemeDraftInput {
    #[serde(default)]
    pub channel_id: Option<ChannelId>,
    pub theme_id: String,
    pub name: String,
    pub theme_version: String,
    pub compatibility_version: String,
    pub locale: String,
    pub config: ThemeConfiguration,
    #[serde(default)]
    pub private_metadata: Option<serde_json::Value>,
}

fn validate_json_tree_safe(val: &serde_json::Value, depth: usize) -> Result<(), DomainError> {
    if depth > MAX_THEME_JSON_DEPTH {
        return Err(DomainError::Validation {
            code: "THEME_CONFIG_DEPTH_EXCEEDED",
            message: format!("Theme configuration nesting depth exceeds {MAX_THEME_JSON_DEPTH}"),
        });
    }
    match val {
        serde_json::Value::String(s) => {
            let lower = s.to_ascii_lowercase();
            for pat in FORBIDDEN_PATTERNS {
                if lower.contains(pat) {
                    return Err(DomainError::Validation {
                        code: "UNSAFE_THEME_CONFIGURATION",
                        message: format!("Theme string contains forbidden pattern: '{pat}'"),
                    });
                }
            }
            if lower.contains("eval(") || lower.contains("new function(") {
                return Err(DomainError::Validation {
                    code: "UNSAFE_THEME_CONFIGURATION",
                    message: "Theme configuration must not contain executable JavaScript"
                        .to_string(),
                });
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                validate_json_tree_safe(item, depth + 1)?;
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if FORBIDDEN_JSON_KEYS.contains(&k.as_str()) {
                    return Err(DomainError::Validation {
                        code: "UNSAFE_THEME_CONFIGURATION",
                        message: format!("Forbidden property name in theme configuration: '{k}'"),
                    });
                }
                if k.to_ascii_lowercase().starts_with("on")
                    && k.len() > 2
                    && k.as_bytes()[2].is_ascii_alphabetic()
                {
                    return Err(DomainError::Validation {
                        code: "UNSAFE_THEME_CONFIGURATION",
                        message: format!(
                            "Event handler property '{k}' is forbidden in theme config"
                        ),
                    });
                }
                validate_json_tree_safe(v, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_theme_asset(asset: &ThemeAsset) -> Result<(), DomainError> {
    let key = asset.asset_key.trim();
    if key.is_empty()
        || key.len() > 80
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(DomainError::Validation {
            code: "INVALID_THEME_ASSET_KEY",
            message: "Theme asset_key must be 1..=80 safe identifier characters".to_string(),
        });
    }
    if !ALLOWED_ASSET_MIMES.contains(&asset.mime_type.as_str()) {
        return Err(DomainError::Validation {
            code: "UNSUPPORTED_THEME_ASSET_MIME",
            message: format!("Unsupported theme asset MIME type: '{}'", asset.mime_type),
        });
    }
    let url = asset.url.trim();
    if !(url.starts_with("https://") || url.starts_with("/assets/"))
        || url.contains("..")
        || url.to_ascii_lowercase().contains("javascript:")
    {
        return Err(DomainError::Validation {
            code: "INVALID_THEME_ASSET_URL",
            message:
                "Theme asset URL must use https:// or relative /assets/ path without traversal"
                    .to_string(),
        });
    }
    if let Some(ref alt) = asset.alt_text {
        validate_and_sanitize_html(alt)?;
    }
    Ok(())
}

/// Strictly validates a theme definition and configuration against schema, allowlists,
/// compatibility rules, and XSS/code-execution guards (`P4-02-01`).
pub fn validate_theme_configuration(
    def: &ThemeDefinition,
    config: &ThemeConfiguration,
) -> Result<ThemeValidationResult, DomainError> {
    let tid = def.theme_id.trim();
    if tid.len() < 3
        || tid.len() > 80
        || !tid
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(DomainError::Validation {
            code: "INVALID_THEME_ID",
            message:
                "theme_id must be 3..=80 lowercase alphanumeric, hyphen, or underscore characters"
                    .to_string(),
        });
    }
    if def.name.trim().is_empty() || def.name.trim().len() > 120 {
        return Err(DomainError::Validation {
            code: "INVALID_THEME_NAME",
            message: "Theme name must be between 1 and 120 characters".to_string(),
        });
    }
    let _ = ThemeVersion::parse(&def.theme_version)?;
    ThemeVersion::validate_compatibility_constraint(&def.compatibility_version)?;

    let serialized = serde_json::to_vec(config).map_err(|e| DomainError::Validation {
        code: "INVALID_THEME_JSON",
        message: format!("Failed to serialize theme configuration: {e}"),
    })?;
    if serialized.len() > MAX_THEME_CONFIG_BYTES {
        return Err(DomainError::Validation {
            code: "THEME_CONFIG_TOO_LARGE",
            message: format!(
                "Theme configuration exceeds maximum size of {MAX_THEME_CONFIG_BYTES} bytes"
            ),
        });
    }

    // Tokens must be a JSON object containing only allowlisted top-level token categories
    let tokens_obj = config
        .tokens
        .as_object()
        .ok_or_else(|| DomainError::Validation {
            code: "INVALID_THEME_TOKENS",
            message: "Theme tokens must be a JSON object".to_string(),
        })?;
    for key in tokens_obj.keys() {
        if !ALLOWED_TOKEN_TOP_KEYS.contains(&key.as_str()) {
            return Err(DomainError::Validation {
                code: "UNKNOWN_THEME_TOKEN_CATEGORY",
                message: format!("Unknown or disallowed theme token category: '{key}'"),
            });
        }
    }

    // Sections must be an object where every section type is allowlisted
    let sections_obj = config
        .sections
        .as_object()
        .ok_or_else(|| DomainError::Validation {
            code: "INVALID_THEME_SECTIONS",
            message: "Theme sections must be a JSON object".to_string(),
        })?;
    for (section_key, section_val) in sections_obj {
        if let Some(sec_type) = section_val.get("type").and_then(|v| v.as_str()) {
            if !ALLOWED_SECTION_TYPES.contains(&sec_type) {
                return Err(DomainError::Validation {
                    code: "DISALLOWED_THEME_SECTION_TYPE",
                    message: format!(
                        "Section '{section_key}' uses disallowed component type '{sec_type}'"
                    ),
                });
            }
        }
    }

    validate_json_tree_safe(&config.tokens, 0)?;
    validate_json_tree_safe(&config.sections, 0)?;
    validate_json_tree_safe(&config.layout, 0)?;
    validate_json_tree_safe(&config.navigation, 0)?;
    validate_json_tree_safe(&config.components, 0)?;
    validate_json_tree_safe(&config.responsive, 0)?;

    for asset in &config.assets {
        validate_theme_asset(asset)?;
    }

    let mut hasher = Sha256::new();
    hasher.update(def.theme_id.as_bytes());
    hasher.update(b":");
    hasher.update(def.theme_version.as_bytes());
    hasher.update(b":");
    hasher.update(&serialized);
    let etag = hex::encode(hasher.finalize());

    Ok(ThemeValidationResult {
        valid: true,
        errors: Vec::new(),
        normalized_etag: Some(etag),
    })
}

/// Genuine documented FERQORA Editorial v1.0.0 system default storefront theme.
/// Uses the WCAG AA/AAA validated color palette from `docs/04-extensions-themes-ux.md`.
#[must_use]
pub fn system_default_theme_view(locale: &str) -> ThemeConfigurationView {
    let tokens = serde_json::json!({
        "colors": {
            "bg_canvas": "#FAFAFA",
            "bg_surface": "#FFFFFF",
            "text_primary": "#111827",
            "text_secondary": "#4B5563",
            "brand_primary": "#1D4ED8",
            "brand_primary_hover": "#1E40AF",
            "text_on_brand": "#FFFFFF",
            "border_subtle": "#E5E7EB"
        },
        "typography": {
            "font_heading": "Inter, system-ui, sans-serif",
            "font_body": "Inter, system-ui, sans-serif",
            "base_size_px": 16
        },
        "spacing": {
            "container_max_width_px": 1280,
            "section_gap_px": 64
        },
        "radii": {
            "card_px": 8,
            "button_px": 6
        }
    });
    let sections = serde_json::json!({
        "announcement": {
            "type": "announcement_bar",
            "enabled": true,
            "text": "Free standard shipping on qualifying orders"
        },
        "hero": {
            "type": "hero",
            "enabled": true,
            "heading": "FERQORA Open Commerce",
            "cta_label": "Shop Catalog",
            "cta_href": "/products"
        },
        "catalog": {
            "type": "featured_products",
            "enabled": true,
            "limit": 8
        }
    });
    let layout = serde_json::json!({
        "header_sticky": true,
        "footer_columns": 3,
        "grid_columns_desktop": 4
    });
    let navigation = serde_json::json!({
        "header_menu": "main-header",
        "footer_menu": "main-footer"
    });
    let components = serde_json::json!({
        "product_card": { "show_sku": false, "show_badge": true },
        "cart_drawer": { "enabled": true }
    });
    let responsive = serde_json::json!({
        "mobile_grid_columns": 2,
        "tablet_grid_columns": 3,
        "desktop_grid_columns": 4
    });

    let mut hasher = Sha256::new();
    hasher.update(b"ferqora-editorial-default:1.0.0:");
    hasher.update(locale.as_bytes());
    let etag = hex::encode(hasher.finalize());

    ThemeConfigurationView {
        theme_id: "ferqora-editorial-default".to_string(),
        name: "FERQORA Editorial Default".to_string(),
        theme_version: "1.0.0".to_string(),
        compatibility_version: "^1.0.0".to_string(),
        locale: locale.to_string(),
        revision: 1,
        etag,
        is_system_default: true,
        tokens,
        sections,
        layout,
        navigation,
        components,
        assets: Vec::new(),
        responsive,
    }
}

// =============================================================================
// P4-02-02 — POSTGRESQL THEME REPOSITORY & STOREFRONT RESOLUTION
// =============================================================================

pub struct PgThemeRepository;

impl PgThemeRepository {
    /// Creates or updates a store-scoped draft theme instance and appends a validated `theme_settings` revision.
    pub async fn upsert_store_theme_draft(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_user_id: Option<UserId>,
        request_id: RequestId,
        input: &UpsertThemeDraftInput,
    ) -> Result<StoreThemeAssignment, DomainError> {
        let def = ThemeDefinition {
            theme_id: input.theme_id.trim().to_string(),
            name: input.name.trim().to_string(),
            theme_version: input.theme_version.trim().to_string(),
            compatibility_version: input.compatibility_version.trim().to_string(),
        };
        let validation = validate_theme_configuration(&def, &input.config)?;
        let etag = validation.normalized_etag.unwrap_or_default();
        let locale = input.locale.trim();
        if locale.len() < 2 || locale.len() > 16 {
            return Err(DomainError::Validation {
                code: "INVALID_LOCALE",
                message: "Theme locale must be between 2 and 16 characters".to_string(),
            });
        }

        let mut tx = pool.begin().await?;
        let channel_uuid = if let Some(ch) = input.channel_id {
            let exists: Option<(Uuid,)> =
                sqlx::query_as("SELECT id FROM sales_channels WHERE store_id = $1 AND id = $2")
                    .bind(scope.store_id().as_uuid())
                    .bind(ch.as_uuid())
                    .fetch_optional(&mut *tx)
                    .await?;
            exists
                .ok_or_else(|| DomainError::NotFound {
                    code: "SALES_CHANNEL_NOT_FOUND",
                    message: format!("Sales channel '{ch}' not found in store scope"),
                })?
                .0
        } else {
            let default_ch: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM sales_channels WHERE store_id = $1 AND active = true ORDER BY created_at ASC LIMIT 1",
            )
            .bind(scope.store_id().as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
            default_ch
                .ok_or_else(|| DomainError::NotFound {
                    code: "SALES_CHANNEL_NOT_FOUND",
                    message: "No active sales channel found for store".to_string(),
                })?
                .0
        };

        let existing: Option<(Uuid, String)> = sqlx::query_as(
            r#"
            SELECT id, role
              FROM theme_instances
             WHERE store_id = $1 AND channel_id = $2 AND theme_id = $3 AND theme_version = $4
             FOR UPDATE
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(channel_uuid)
        .bind(&def.theme_id)
        .bind(&def.theme_version)
        .fetch_optional(&mut *tx)
        .await?;

        let (instance_id, role) = if let Some((id, role_str)) = existing {
            sqlx::query(
                r#"
                UPDATE theme_instances
                   SET name = $1,
                       compatibility_version = $2,
                       etag_sha256 = $3,
                       updated_at = now()
                 WHERE store_id = $4 AND id = $5
                "#,
            )
            .bind(&def.name)
            .bind(&def.compatibility_version)
            .bind(&etag)
            .bind(scope.store_id().as_uuid())
            .bind(id)
            .execute(&mut *tx)
            .await?;
            (id, ThemeRole::from_str(&role_str)?)
        } else {
            let new_id = Uuid::new_v4();
            sqlx::query(
                r#"
                INSERT INTO theme_instances (
                    id, store_id, channel_id, theme_id, name, theme_version,
                    compatibility_version, role, etag_sha256
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'draft', $8)
                "#,
            )
            .bind(new_id)
            .bind(scope.store_id().as_uuid())
            .bind(channel_uuid)
            .bind(&def.theme_id)
            .bind(&def.name)
            .bind(&def.theme_version)
            .bind(&def.compatibility_version)
            .bind(&etag)
            .execute(&mut *tx)
            .await?;
            (new_id, ThemeRole::Draft)
        };

        let (max_rev,): (Option<i64>,) = sqlx::query_as(
            "SELECT MAX(revision) FROM theme_settings WHERE store_id = $1 AND theme_instance_id = $2 AND locale_code = $3",
        )
        .bind(scope.store_id().as_uuid())
        .bind(instance_id)
        .bind(locale)
        .fetch_one(&mut *tx)
        .await?;
        let next_rev = max_rev.unwrap_or(0) + 1;

        let assets_val =
            serde_json::to_value(&input.config.assets).unwrap_or_else(|_| serde_json::json!([]));
        let private_meta = input
            .private_metadata
            .clone()
            .unwrap_or_else(|| serde_json::json!({}));

        // Compute revision-aware ETag so every published update changes ETag deterministically
        let mut rev_hasher = Sha256::new();
        rev_hasher.update(etag.as_bytes());
        rev_hasher.update(format!(":{locale}:{next_rev}").as_bytes());
        let final_etag = hex::encode(rev_hasher.finalize());

        sqlx::query(
            r#"
            INSERT INTO theme_settings (
                id, store_id, theme_instance_id, locale_code, revision,
                tokens_json, sections_json, layout_json, navigation_json,
                components_json, assets_json, responsive_json, private_metadata_json,
                updated_by
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(scope.store_id().as_uuid())
        .bind(instance_id)
        .bind(locale)
        .bind(next_rev)
        .bind(&input.config.tokens)
        .bind(&input.config.sections)
        .bind(&input.config.layout)
        .bind(&input.config.navigation)
        .bind(&input.config.components)
        .bind(&assets_val)
        .bind(&input.config.responsive)
        .bind(&private_meta)
        .bind(actor_user_id.map(UserId::as_uuid))
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE theme_instances SET etag_sha256 = $1, updated_at = now() WHERE store_id = $2 AND id = $3",
        )
        .bind(&final_etag)
        .bind(scope.store_id().as_uuid())
        .bind(instance_id)
        .execute(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_user_id
                    .map(|u| u.to_string())
                    .unwrap_or_else(|| "system".to_string()),
                action: "theme.configuration_saved".to_string(),
                target_type: "theme_instance".to_string(),
                target_id: instance_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "theme_id": def.theme_id,
                    "theme_version": def.theme_version,
                    "locale": locale,
                    "revision": next_rev
                }),
            },
        )
        .await?;

        tx.commit().await?;

        Ok(StoreThemeAssignment {
            id: instance_id,
            store_id: scope.store_id(),
            channel_id: ChannelId::from_uuid(channel_uuid),
            theme_id: def.theme_id,
            name: def.name,
            theme_version: def.theme_version,
            compatibility_version: def.compatibility_version,
            role,
            revision: next_rev,
            published_at: None,
            etag_sha256: Some(final_etag),
        })
    }

    /// Publishes a store-owned theme instance (`role = 'live'`), archiving any prior live theme on the channel.
    pub async fn publish_theme(
        pool: &PgPool,
        scope: StoreScopeGuard,
        theme_instance_id: Uuid,
        actor_user_id: Option<UserId>,
        request_id: RequestId,
    ) -> Result<StoreThemeAssignment, DomainError> {
        let mut tx = pool.begin().await?;
        type ThemeRow = (Uuid, String, String, String, String, Option<String>);
        let row: Option<ThemeRow> = sqlx::query_as(
            r#"
            SELECT channel_id, theme_id, name, theme_version, compatibility_version, etag_sha256
              FROM theme_instances
             WHERE store_id = $1 AND id = $2
             FOR UPDATE
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(theme_instance_id)
        .fetch_optional(&mut *tx)
        .await?;

        let (channel_uuid, theme_id, name, theme_version, compat_ver, etag_opt) =
            row.ok_or_else(|| DomainError::NotFound {
                code: "THEME_NOT_FOUND",
                message: format!("Theme instance '{theme_instance_id}' not found in store scope"),
            })?;

        ThemeVersion::validate_compatibility_constraint(&compat_ver)?;

        // Demote any currently live theme on this store + channel to archived
        sqlx::query(
            r#"
            UPDATE theme_instances
               SET role = 'archived',
                   updated_at = now()
             WHERE store_id = $1 AND channel_id = $2 AND role = 'live' AND id <> $3
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(channel_uuid)
        .bind(theme_instance_id)
        .execute(&mut *tx)
        .await?;

        let now = Utc::now();
        sqlx::query(
            r#"
            UPDATE theme_instances
               SET role = 'live',
                   published_at = $1,
                   updated_at = $1
             WHERE store_id = $2 AND id = $3
            "#,
        )
        .bind(now)
        .bind(scope.store_id().as_uuid())
        .bind(theme_instance_id)
        .execute(&mut *tx)
        .await?;

        let (max_rev,): (Option<i64>,) = sqlx::query_as(
            "SELECT MAX(revision) FROM theme_settings WHERE store_id = $1 AND theme_instance_id = $2",
        )
        .bind(scope.store_id().as_uuid())
        .bind(theme_instance_id)
        .fetch_one(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_user_id
                    .map(|u| u.to_string())
                    .unwrap_or_else(|| "system".to_string()),
                action: "theme.published".to_string(),
                target_type: "theme_instance".to_string(),
                target_id: theme_instance_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "theme_id": theme_id,
                    "theme_version": theme_version,
                    "published_at": now
                }),
            },
        )
        .await?;

        tx.commit().await?;

        Ok(StoreThemeAssignment {
            id: theme_instance_id,
            store_id: scope.store_id(),
            channel_id: ChannelId::from_uuid(channel_uuid),
            theme_id,
            name,
            theme_version,
            compatibility_version: compat_ver,
            role: ThemeRole::Live,
            revision: max_rev.unwrap_or(1),
            published_at: Some(now),
            etag_sha256: etag_opt,
        })
    }

    /// Unpublishes a live theme back to `draft` state so storefront resolution falls back cleanly.
    pub async fn unpublish_theme(
        pool: &PgPool,
        scope: StoreScopeGuard,
        theme_instance_id: Uuid,
        actor_user_id: Option<UserId>,
        request_id: RequestId,
    ) -> Result<(), DomainError> {
        let mut tx = pool.begin().await?;
        let res = sqlx::query(
            r#"
            UPDATE theme_instances
               SET role = 'draft',
                   published_at = NULL,
                   updated_at = now()
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(theme_instance_id)
        .execute(&mut *tx)
        .await?;

        if res.rows_affected() == 0 {
            return Err(DomainError::NotFound {
                code: "THEME_NOT_FOUND",
                message: format!("Theme instance '{theme_instance_id}' not found in store scope"),
            });
        }

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_user_id
                    .map(|u| u.to_string())
                    .unwrap_or_else(|| "system".to_string()),
                action: "theme.unpublished".to_string(),
                target_type: "theme_instance".to_string(),
                target_id: theme_instance_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({ "role": "draft" }),
            },
        )
        .await?;

        tx.commit().await?;
        Ok(())
    }

    /// Resolves the active published (`role = 'live'`) storefront theme for `scope` (`GET /api/v1/storefront/theme`).
    /// Strictly returns only validated public storefront data and falls back to the genuine system default theme
    /// when no published theme exists for the store.
    pub async fn resolve_storefront_published_theme(
        pool: &PgPool,
        scope: StoreScopeGuard,
        requested_locale: Option<&str>,
    ) -> Result<ThemeConfigurationView, DomainError> {
        let locale = requested_locale
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("en-US");
        if locale.len() < 2 || locale.len() > 16 {
            return Err(DomainError::Validation {
                code: "INVALID_LOCALE",
                message: "Query parameter 'locale' must be between 2 and 16 characters".to_string(),
            });
        }

        type LiveThemeRow = (Uuid, String, String, String, String, Option<String>);
        let live_row: Option<LiveThemeRow> = sqlx::query_as(
            r#"
            SELECT id, theme_id, name, theme_version, compatibility_version, etag_sha256
              FROM theme_instances
             WHERE store_id = $1
               AND role = 'live'
             ORDER BY published_at DESC NULLS LAST, updated_at DESC
             LIMIT 1
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .fetch_optional(pool)
        .await?;

        let Some((instance_id, theme_id, name, theme_version, compat_ver, _stored_etag)) = live_row
        else {
            return Ok(system_default_theme_view(locale));
        };

        type SettingsRow = (
            String,
            i64,
            serde_json::Value,
            serde_json::Value,
            serde_json::Value,
            serde_json::Value,
            serde_json::Value,
            serde_json::Value,
            serde_json::Value,
        );
        // Never select private_metadata_json or updated_by on the public storefront read path!
        let settings_row: Option<SettingsRow> = sqlx::query_as(
            r#"
            SELECT locale_code, revision, tokens_json, sections_json, layout_json,
                   navigation_json, components_json, assets_json, responsive_json
              FROM theme_settings
             WHERE store_id = $1
               AND theme_instance_id = $2
               AND locale_code = $3
             ORDER BY revision DESC
             LIMIT 1
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(instance_id)
        .bind(locale)
        .fetch_optional(pool)
        .await?;

        let settings_row = match settings_row {
            Some(r) => Some(r),
            None => {
                sqlx::query_as(
                    r#"
                    SELECT locale_code, revision, tokens_json, sections_json, layout_json,
                           navigation_json, components_json, assets_json, responsive_json
                      FROM theme_settings
                     WHERE store_id = $1
                       AND theme_instance_id = $2
                     ORDER BY CASE WHEN locale_code = 'en-US' THEN 0 ELSE 1 END, revision DESC
                     LIMIT 1
                    "#,
                )
                .bind(scope.store_id().as_uuid())
                .bind(instance_id)
                .fetch_optional(pool)
                .await?
            }
        };

        let Some((
            resolved_locale,
            revision,
            tokens,
            sections,
            layout,
            navigation,
            components,
            assets_json,
            responsive,
        )) = settings_row
        else {
            return Ok(system_default_theme_view(locale));
        };

        let assets: Vec<ThemeAsset> = serde_json::from_value(assets_json).unwrap_or_default();
        let config = ThemeConfiguration {
            tokens,
            sections,
            layout,
            navigation,
            components,
            assets,
            responsive,
        };
        let def = ThemeDefinition {
            theme_id: theme_id.clone(),
            name: name.clone(),
            theme_version: theme_version.clone(),
            compatibility_version: compat_ver.clone(),
        };
        let validation = validate_theme_configuration(&def, &config)?;
        let base_etag = validation.normalized_etag.unwrap_or_default();
        let mut etag_hasher = Sha256::new();
        etag_hasher.update(base_etag.as_bytes());
        etag_hasher.update(format!(":{resolved_locale}:{revision}").as_bytes());
        let etag = hex::encode(etag_hasher.finalize());

        Ok(ThemeConfigurationView {
            theme_id,
            name,
            theme_version,
            compatibility_version: compat_ver,
            locale: resolved_locale,
            revision,
            etag,
            is_system_default: false,
            tokens: config.tokens,
            sections: config.sections,
            layout: config.layout,
            navigation: config.navigation,
            components: config.components,
            assets: config.assets,
            responsive: config.responsive,
        })
    }

    /// Lists all theme instances belonging to `scope` for the Merchant Admin Theme Manager
    /// (`GET /api/v1/admin/themes`), bounded by `limit` and strictly excluding `private_metadata_json`.
    pub async fn list_store_themes(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: PaginationLimit,
    ) -> Result<Vec<ThemeInstanceSummary>, DomainError> {
        type ThemeListRow = (
            Uuid,
            String,
            String,
            String,
            String,
            String,
            Option<String>,
            Option<DateTime<Utc>>,
            DateTime<Utc>,
            Option<String>,
            Option<i64>,
            Option<serde_json::Value>,
            Option<serde_json::Value>,
            Option<serde_json::Value>,
            Option<serde_json::Value>,
            Option<serde_json::Value>,
        );
        let rows: Vec<ThemeListRow> = sqlx::query_as(
            r#"
            SELECT ti.id, ti.theme_id, ti.name, ti.role, ti.theme_version,
                   ti.compatibility_version, ti.etag_sha256, ti.published_at, ti.updated_at,
                   ts.locale_code, ts.revision, ts.tokens_json, ts.sections_json,
                   ts.layout_json, ts.navigation_json, ts.components_json
              FROM theme_instances ti
              LEFT JOIN LATERAL (
                  SELECT locale_code, revision, tokens_json, sections_json,
                         layout_json, navigation_json, components_json
                    FROM theme_settings
                   WHERE store_id = ti.store_id
                     AND theme_instance_id = ti.id
                   ORDER BY revision DESC
                   LIMIT 1
              ) ts ON TRUE
             WHERE ti.store_id = $1
             ORDER BY CASE ti.role WHEN 'live' THEN 0 WHEN 'draft' THEN 1 ELSE 2 END,
                      ti.updated_at DESC, ti.id ASC
             LIMIT $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(limit.get())
        .fetch_all(pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| ThemeInstanceSummary {
                id: r.0,
                store_id: scope.store_id(),
                theme_id: r.1,
                name: r.2,
                role: r.3,
                theme_version: r.4,
                compatibility_version: r.5,
                etag: r.6,
                published_at: r.7,
                updated_at: r.8,
                locale: r.9.unwrap_or_else(|| "en-US".to_string()),
                revision: r.10.unwrap_or(1),
                tokens: r.11.unwrap_or_else(|| serde_json::json!({})),
                sections: r.12.unwrap_or_else(|| serde_json::json!({})),
                layout: r.13.unwrap_or_else(|| serde_json::json!({})),
                navigation: r.14.unwrap_or_else(|| serde_json::json!({})),
                components: r.15.unwrap_or_else(|| serde_json::json!({})),
            })
            .collect())
    }
}

/// Merchant Admin summary of a store theme instance (draft/live/archived), excluding private metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThemeInstanceSummary {
    pub id: Uuid,
    pub store_id: StoreId,
    pub theme_id: String,
    pub name: String,
    pub role: String,
    pub theme_version: String,
    pub compatibility_version: String,
    pub etag: Option<String>,
    pub published_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
    pub locale: String,
    pub revision: i64,
    pub tokens: serde_json::Value,
    pub sections: serde_json::Value,
    pub layout: serde_json::Value,
    pub navigation: serde_json::Value,
    pub components: serde_json::Value,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_validator_blocks_xss_vectors_and_allows_safe_markup() {
        let safe = "<p>Merino wool <strong>hoodie</strong> for cold weather.</p>";
        assert_eq!(validate_and_sanitize_html(safe).unwrap(), safe);

        assert!(validate_and_sanitize_html("<script>alert(1)</script>").is_err());
        assert!(validate_and_sanitize_html("<img src=x onerror=alert(1)>").is_err());
        assert!(validate_and_sanitize_html("<a href=\"javascript:evil()\">Click</a>").is_err());
        assert!(
            validate_and_sanitize_html("<iframe src=\"https://evil.example\"></iframe>").is_err()
        );
    }

    #[test]
    fn theme_validator_rejects_xss_unknown_tokens_and_incompatible_versions() {
        let valid_def = ThemeDefinition {
            theme_id: "editorial-pro".to_string(),
            name: "Editorial Pro".to_string(),
            theme_version: "1.2.0".to_string(),
            compatibility_version: "^1.0.0".to_string(),
        };
        let valid_cfg = ThemeConfiguration {
            tokens: serde_json::json!({ "colors": { "brand_primary": "#1D4ED8" } }),
            sections: serde_json::json!({ "hero": { "type": "hero", "heading": "Welcome" } }),
            layout: serde_json::json!({ "header_sticky": true }),
            navigation: serde_json::json!({ "header_menu": "main-header" }),
            components: serde_json::json!({}),
            assets: vec![ThemeAsset {
                asset_key: "logo".to_string(),
                url: "https://cdn.ferqora.app/logo.webp".to_string(),
                mime_type: "image/webp".to_string(),
                alt_text: Some("Store logo".to_string()),
            }],
            responsive: serde_json::json!({ "mobile_grid_columns": 2 }),
        };
        let res = validate_theme_configuration(&valid_def, &valid_cfg).unwrap();
        assert!(res.valid);
        assert!(res.normalized_etag.is_some());

        // Incompatible major version rejected
        let mut bad_ver = valid_def.clone();
        bad_ver.compatibility_version = "^2.0.0".to_string();
        assert!(validate_theme_configuration(&bad_ver, &valid_cfg).is_err());

        // Unknown token category rejected
        let mut bad_tok = valid_cfg.clone();
        bad_tok.tokens = serde_json::json!({ "executable_script": "alert(1)" });
        assert!(validate_theme_configuration(&valid_def, &bad_tok).is_err());

        // Disallowed section type rejected
        let mut bad_sec = valid_cfg.clone();
        bad_sec.sections = serde_json::json!({ "evil": { "type": "raw_js_widget" } });
        assert!(validate_theme_configuration(&valid_def, &bad_sec).is_err());

        // XSS in section value rejected
        let mut xss_sec = valid_cfg.clone();
        xss_sec.sections = serde_json::json!({ "hero": { "type": "hero", "heading": "<script>alert(1)</script>" } });
        assert!(validate_theme_configuration(&valid_def, &xss_sec).is_err());
    }
}
