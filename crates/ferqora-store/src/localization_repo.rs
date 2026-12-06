//! PostgreSQL 16 Store Localization Settings Repository (`ferqora-store`).
//!
//! Manages canonical BCP 47 storefront locales, fallback chains, language-switcher visibility,
//! and store IANA timezone without ever activating countries or overriding platform market blocks.

use chrono::{DateTime, Utc};
use ferqora_foundation::{
    validate_iana_timezone, DomainError, LocaleTag, UserId, PLATFORM_FALLBACK_LOCALE,
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::StoreScopeGuard;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreLocalizationSettingsView {
    pub store_id: Uuid,
    pub default_locale: String,
    pub fallback_locale: String,
    pub enabled_locales: Vec<String>,
    pub show_language_switcher: bool,
    pub default_timezone: String,
    pub currency_display_mode: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertStoreLocalizationSettingsInput {
    pub default_locale: String,
    pub fallback_locale: String,
    pub enabled_locales: Vec<String>,
    pub show_language_switcher: bool,
    pub default_timezone: String,
    pub currency_display_mode: Option<String>,
}

pub struct PgStoreLocalizationRepository;

impl PgStoreLocalizationRepository {
    pub async fn get_settings(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<StoreLocalizationSettingsView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        if let Some(row) = sqlx::query(
            r#"
            SELECT store_id, default_locale, fallback_locale, enabled_locales,
                   show_language_switcher, default_timezone, currency_display_mode, updated_at
              FROM store_localization_settings
             WHERE store_id = $1
            "#,
        )
        .bind(store_uuid)
        .fetch_optional(pool)
        .await?
        {
            return Ok(StoreLocalizationSettingsView {
                store_id: row.try_get("store_id")?,
                default_locale: row.try_get("default_locale")?,
                fallback_locale: row.try_get("fallback_locale")?,
                enabled_locales: row.try_get("enabled_locales")?,
                show_language_switcher: row.try_get("show_language_switcher")?,
                default_timezone: row.try_get("default_timezone")?,
                currency_display_mode: row.try_get("currency_display_mode")?,
                updated_at: row.try_get("updated_at")?,
            });
        }

        // Fallback cleanly to `stores` baseline row when no explicit v16 row exists yet
        let store_row = sqlx::query(
            "SELECT id, default_locale, timezone, updated_at FROM stores WHERE id = $1",
        )
        .bind(store_uuid)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| DomainError::NotFound {
            code: "STORE_NOT_FOUND",
            message: format!("Store {store_uuid} not found"),
        })?;
        let def_loc: String = store_row.try_get("default_locale")?;
        let canonical_def = LocaleTag::parse(&def_loc)
            .map(|t| t.canonical)
            .unwrap_or_else(|_| PLATFORM_FALLBACK_LOCALE.to_string());
        let tz: String = store_row.try_get("timezone")?;
        let updated_at: DateTime<Utc> = store_row.try_get("updated_at")?;

        Ok(StoreLocalizationSettingsView {
            store_id: store_uuid,
            default_locale: canonical_def.clone(),
            fallback_locale: PLATFORM_FALLBACK_LOCALE.to_string(),
            enabled_locales: vec![canonical_def],
            show_language_switcher: true,
            default_timezone: tz,
            currency_display_mode: "symbol_and_code".to_string(),
            updated_at,
        })
    }

    pub async fn upsert_settings(
        pool: &PgPool,
        scope: StoreScopeGuard,
        input: UpsertStoreLocalizationSettingsInput,
        actor_id: UserId,
    ) -> Result<StoreLocalizationSettingsView, DomainError> {
        let default_tag = LocaleTag::parse(&input.default_locale)?;
        let fallback_tag = LocaleTag::parse(&input.fallback_locale)?;
        let valid_tz = validate_iana_timezone(&input.default_timezone)?;

        let display_mode = input
            .currency_display_mode
            .as_deref()
            .unwrap_or("symbol_and_code")
            .trim()
            .to_ascii_lowercase();
        if !matches!(
            display_mode.as_str(),
            "symbol_and_code" | "code_only" | "locale_symbol"
        ) {
            return Err(DomainError::Validation {
                code: "INVALID_CURRENCY_DISPLAY_MODE",
                message: format!("Unsupported currency_display_mode '{display_mode}'"),
            });
        }

        if input.enabled_locales.is_empty() || input.enabled_locales.len() > 30 {
            return Err(DomainError::Validation {
                code: "INVALID_ENABLED_LOCALES",
                message: "enabled_locales must contain between 1 and 30 valid BCP 47 locales"
                    .to_string(),
            });
        }

        let mut canonical_enabled = Vec::with_capacity(input.enabled_locales.len());
        for raw in &input.enabled_locales {
            let tag = LocaleTag::parse(raw)?;
            if !canonical_enabled
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(&tag.canonical))
            {
                canonical_enabled.push(tag.canonical);
            }
        }
        if !canonical_enabled
            .iter()
            .any(|l| l.eq_ignore_ascii_case(&default_tag.canonical))
        {
            canonical_enabled.insert(0, default_tag.canonical.clone());
        }

        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;

        let row = sqlx::query(
            r#"
            INSERT INTO store_localization_settings (
                store_id, default_locale, fallback_locale, enabled_locales,
                show_language_switcher, default_timezone, currency_display_mode, updated_by
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            ON CONFLICT (store_id)
            DO UPDATE SET
                default_locale = EXCLUDED.default_locale,
                fallback_locale = EXCLUDED.fallback_locale,
                enabled_locales = EXCLUDED.enabled_locales,
                show_language_switcher = EXCLUDED.show_language_switcher,
                default_timezone = EXCLUDED.default_timezone,
                currency_display_mode = EXCLUDED.currency_display_mode,
                updated_by = EXCLUDED.updated_by,
                updated_at = now()
            RETURNING store_id, default_locale, fallback_locale, enabled_locales,
                      show_language_switcher, default_timezone, currency_display_mode, updated_at
            "#,
        )
        .bind(store_uuid)
        .bind(&default_tag.canonical)
        .bind(&fallback_tag.canonical)
        .bind(&canonical_enabled)
        .bind(input.show_language_switcher)
        .bind(&valid_tz)
        .bind(&display_mode)
        .bind(actor_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;

        // Keep stores.default_locale & stores.timezone synchronized
        sqlx::query(
            "UPDATE stores SET default_locale = $1, timezone = $2, updated_at = now() WHERE id = $3",
        )
        .bind(&default_tag.canonical)
        .bind(&valid_tz)
        .bind(store_uuid)
        .execute(&mut *tx)
        .await?;

        // Sync store `locales` table cleanly
        sqlx::query("UPDATE locales SET active = false, is_default = false WHERE store_id = $1")
            .bind(store_uuid)
            .execute(&mut *tx)
            .await?;
        for loc in &canonical_enabled {
            let is_def = loc.eq_ignore_ascii_case(&default_tag.canonical);
            sqlx::query(
                r#"
                INSERT INTO locales (store_id, locale_code, name, is_default, active)
                VALUES ($1, $2, $2, $3, true)
                ON CONFLICT (store_id, locale_code)
                DO UPDATE SET is_default = EXCLUDED.is_default, active = true
                "#,
            )
            .bind(store_uuid)
            .bind(loc)
            .bind(is_def)
            .execute(&mut *tx)
            .await?;
        }

        tx.commit().await?;

        Ok(StoreLocalizationSettingsView {
            store_id: row.try_get("store_id")?,
            default_locale: row.try_get("default_locale")?,
            fallback_locale: row.try_get("fallback_locale")?,
            enabled_locales: row.try_get("enabled_locales")?,
            show_language_switcher: row.try_get("show_language_switcher")?,
            default_timezone: row.try_get("default_timezone")?,
            currency_display_mode: row.try_get("currency_display_mode")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}
