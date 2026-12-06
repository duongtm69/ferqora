//! PostgreSQL 16 Localized Merchant Catalog & Customs Metadata Repository (`ferqora-catalog`).
//!
//! Guarantees:
//! - One canonical product/variant/inventory identity across all locales (zero duplicate products or stock).
//! - Editing or translating any non-default locale NEVER overwrites canonical default-language product rows.
//! - Locale-specific unique slugs enforced via PostgreSQL partial unique index (`LOCALIZED_SLUG_CONFLICT`).
//! - Machine-generated translations cannot publish without explicit merchant approval (`MACHINE_TRANSLATION_APPROVAL_REQUIRED`).
//! - Strict XSS/script rejection in translated HTML and fields.
//! - Merchant-managed variant customs metadata validated against ISO 3166 & ISO 4217 without inventing tariffs or duties.

use std::str::FromStr;

use chrono::{DateTime, Utc};
use ferqora_foundation::{
    lookup_country, validate_localized_slug, validate_translation_publication, CurrencyCode,
    DomainError, LocaleTag, TranslationEntityType, TranslationStatus, UserId,
    MAX_TRANSLATION_IMPORT_ITEMS, MAX_TRANSLATION_TEXT_BYTES,
};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogTranslationRecord {
    pub id: Uuid,
    pub store_id: Uuid,
    pub entity_type: TranslationEntityType,
    pub entity_id: Uuid,
    pub locale_code: String,
    pub title: Option<String>,
    pub description_sanitized_html: Option<String>,
    pub slug: Option<String>,
    pub seo_title: Option<String>,
    pub seo_description: Option<String>,
    pub alt_text: Option<String>,
    pub content_json: serde_json::Value,
    pub status: TranslationStatus,
    pub is_machine_generated: bool,
    pub version: i32,
    pub updated_by: Option<Uuid>,
    pub approved_by: Option<Uuid>,
    pub approved_at: Option<DateTime<Utc>>,
    pub published_by: Option<Uuid>,
    pub published_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertCatalogTranslationInput {
    pub entity_type: TranslationEntityType,
    pub entity_id: Uuid,
    pub locale_code: String,
    pub title: Option<String>,
    pub description_sanitized_html: Option<String>,
    pub slug: Option<String>,
    pub seo_title: Option<String>,
    pub seo_description: Option<String>,
    pub alt_text: Option<String>,
    pub content_json: Option<serde_json::Value>,
    pub status: Option<TranslationStatus>,
    pub is_machine_generated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportCatalogTranslationsResult {
    pub imported_count: usize,
    pub items: Vec<CatalogTranslationRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishedLocalizedSlugEntry {
    pub entity_type: String,
    pub entity_id: Uuid,
    pub canonical_handle: String,
    pub locale_code: String,
    pub localized_slug: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VariantCustomsMetadataView {
    pub variant_id: Uuid,
    pub sku: String,
    pub country_of_origin: Option<String>,
    pub customs_description: Option<String>,
    pub hs_tariff_code: Option<String>,
    pub declared_value_minor: Option<i64>,
    pub declared_value_currency: Option<String>,
    pub weight_grams: Option<i32>,
    pub length_mm: Option<i32>,
    pub width_mm: Option<i32>,
    pub height_mm: Option<i32>,
    pub legal_disclaimer: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertVariantCustomsMetadataInput {
    pub country_of_origin: Option<String>,
    pub customs_description: Option<String>,
    pub hs_tariff_code: Option<String>,
    pub declared_value_minor: Option<i64>,
    pub declared_value_currency: Option<String>,
}

fn reject_unsafe_html_or_oversized(field_name: &str, value: &str) -> Result<(), DomainError> {
    if value.len() > MAX_TRANSLATION_TEXT_BYTES {
        return Err(DomainError::Validation {
            code: "TRANSLATION_CONTENT_TOO_LARGE",
            message: format!(
                "Field '{field_name}' exceeds maximum allowed size of {MAX_TRANSLATION_TEXT_BYTES} bytes"
            ),
        });
    }
    let lower = value.to_ascii_lowercase();
    for forbidden in [
        "<script",
        "</script",
        "javascript:",
        "vbscript:",
        "onerror=",
        "onload=",
        "onclick=",
        "onmouseover=",
        "<iframe",
        "<object",
        "<embed",
        "data:text/html",
    ] {
        if lower.contains(forbidden) {
            return Err(DomainError::Validation {
                code: "UNSAFE_TRANSLATION_HTML",
                message: format!(
                    "Field '{field_name}' contains disallowed active script or HTML content ('{forbidden}')"
                ),
            });
        }
    }
    Ok(())
}

fn validate_hs_tariff_code(raw: &str) -> Result<String, DomainError> {
    let cleaned = raw.trim();
    if cleaned.len() < 4
        || cleaned.len() > 14
        || !cleaned.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    {
        return Err(DomainError::Validation {
            code: "INVALID_HS_TARIFF_CODE",
            message: format!(
                "HS/tariff reference '{cleaned}' must be 4-14 digits (optional dots, e.g. '6109.10')"
            ),
        });
    }
    Ok(cleaned.to_string())
}

pub struct PgCatalogLocalizationRepository;

impl PgCatalogLocalizationRepository {
    fn map_row(row: &sqlx::postgres::PgRow) -> Result<CatalogTranslationRecord, DomainError> {
        Ok(CatalogTranslationRecord {
            id: row.try_get("id")?,
            store_id: row.try_get("store_id")?,
            entity_type: TranslationEntityType::from_str(
                &row.try_get::<String, _>("entity_type")?,
            )?,
            entity_id: row.try_get("entity_id")?,
            locale_code: row.try_get("locale_code")?,
            title: row.try_get("title")?,
            description_sanitized_html: row.try_get("description_sanitized_html")?,
            slug: row.try_get("slug")?,
            seo_title: row.try_get("seo_title")?,
            seo_description: row.try_get("seo_description")?,
            alt_text: row.try_get("alt_text")?,
            content_json: row.try_get("content_json")?,
            status: TranslationStatus::from_str(&row.try_get::<String, _>("status")?)?,
            is_machine_generated: row.try_get("is_machine_generated")?,
            version: row.try_get("version")?,
            updated_by: row.try_get("updated_by")?,
            approved_by: row.try_get("approved_by")?,
            approved_at: row.try_get("approved_at")?,
            published_by: row.try_get("published_by")?,
            published_at: row.try_get("published_at")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }

    async fn verify_entity_belongs_to_store(
        pool: &PgPool,
        store_uuid: Uuid,
        entity_type: TranslationEntityType,
        entity_id: Uuid,
    ) -> Result<(), DomainError> {
        let exists: (bool,) = match entity_type {
            TranslationEntityType::Product => {
                sqlx::query_as(
                    "SELECT EXISTS (SELECT 1 FROM products WHERE store_id = $1 AND id = $2)",
                )
                .bind(store_uuid)
                .bind(entity_id)
                .fetch_one(pool)
                .await?
            }
            TranslationEntityType::Variant => sqlx::query_as(
                "SELECT EXISTS (SELECT 1 FROM product_variants WHERE store_id = $1 AND id = $2)",
            )
            .bind(store_uuid)
            .bind(entity_id)
            .fetch_one(pool)
            .await?,
            TranslationEntityType::Category | TranslationEntityType::Collection => {
                sqlx::query_as(
                    "SELECT EXISTS (SELECT 1 FROM categories WHERE store_id = $1 AND id = $2)",
                )
                .bind(store_uuid)
                .bind(entity_id)
                .fetch_one(pool)
                .await?
            }
            TranslationEntityType::Media => {
                sqlx::query_as(
                    "SELECT EXISTS (SELECT 1 FROM product_media WHERE store_id = $1 AND id = $2)",
                )
                .bind(store_uuid)
                .bind(entity_id)
                .fetch_one(pool)
                .await?
            }
            TranslationEntityType::ContentBlock => (true,),
        };
        if !exists.0 {
            return Err(DomainError::NotFound {
                code: "CATALOG_ENTITY_NOT_FOUND",
                message: format!(
                    "{} {} not found in authenticated store scope",
                    entity_type.as_str(),
                    entity_id
                ),
            });
        }
        Ok(())
    }

    /// Upserts a localized translation record without touching the canonical product/variant/category row.
    /// Machine-generated content is forced to `needs_review` and cannot be directly published.
    pub async fn upsert_translation(
        pool: &PgPool,
        scope: StoreScopeGuard,
        input: UpsertCatalogTranslationInput,
        actor_id: UserId,
    ) -> Result<CatalogTranslationRecord, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let locale = LocaleTag::parse(&input.locale_code)?;
        Self::verify_entity_belongs_to_store(pool, store_uuid, input.entity_type, input.entity_id)
            .await?;

        if let Some(ref v) = input.title {
            reject_unsafe_html_or_oversized("title", v)?;
        }
        if let Some(ref v) = input.description_sanitized_html {
            reject_unsafe_html_or_oversized("description_sanitized_html", v)?;
        }
        if let Some(ref v) = input.seo_title {
            reject_unsafe_html_or_oversized("seo_title", v)?;
        }
        if let Some(ref v) = input.seo_description {
            reject_unsafe_html_or_oversized("seo_description", v)?;
        }
        if let Some(ref v) = input.alt_text {
            reject_unsafe_html_or_oversized("alt_text", v)?;
        }

        let validated_slug = match input
            .slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => Some(validate_localized_slug(s)?),
            None => None,
        };

        let requested_status = input.status.unwrap_or(if input.is_machine_generated {
            TranslationStatus::NeedsReview
        } else {
            TranslationStatus::Draft
        });

        // Never allow direct publish via upsert (must go through explicit publish endpoint!)
        let effective_status = if input.is_machine_generated {
            if requested_status == TranslationStatus::Published {
                return Err(DomainError::Forbidden {
                    code: "MACHINE_TRANSLATION_APPROVAL_REQUIRED",
                    message: "Machine-generated translations cannot be auto-published; save as needs_review and explicitly approve first".to_string(),
                });
            }
            TranslationStatus::NeedsReview
        } else if requested_status == TranslationStatus::Published {
            return Err(DomainError::Forbidden {
                code: "EXPLICIT_TRANSLATION_PUBLISH_REQUIRED",
                message:
                    "Translations must be explicitly published via the publish workflow endpoint"
                        .to_string(),
            });
        } else {
            requested_status
        };

        let content_json = input.content_json.unwrap_or_else(|| serde_json::json!({}));
        if content_json.to_string().len() > MAX_TRANSLATION_TEXT_BYTES {
            return Err(DomainError::Validation {
                code: "TRANSLATION_CONTENT_TOO_LARGE",
                message: "content_json exceeds maximum allowed size".to_string(),
            });
        }

        let res = sqlx::query(
            r#"
            INSERT INTO catalog_translations (
                id, store_id, entity_type, entity_id, locale_code,
                title, description_sanitized_html, slug, seo_title, seo_description, alt_text,
                content_json, status, is_machine_generated, version, updated_by
            ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, $9, $10, $11,
                $12, $13, $14, 1, $15
            )
            ON CONFLICT (store_id, entity_type, entity_id, locale_code)
            DO UPDATE SET
                title = COALESCE(EXCLUDED.title, catalog_translations.title),
                description_sanitized_html = COALESCE(EXCLUDED.description_sanitized_html, catalog_translations.description_sanitized_html),
                slug = COALESCE(EXCLUDED.slug, catalog_translations.slug),
                seo_title = COALESCE(EXCLUDED.seo_title, catalog_translations.seo_title),
                seo_description = COALESCE(EXCLUDED.seo_description, catalog_translations.seo_description),
                alt_text = COALESCE(EXCLUDED.alt_text, catalog_translations.alt_text),
                content_json = EXCLUDED.content_json,
                status = EXCLUDED.status,
                is_machine_generated = EXCLUDED.is_machine_generated,
                approved_by = CASE WHEN EXCLUDED.is_machine_generated THEN NULL ELSE catalog_translations.approved_by END,
                approved_at = CASE WHEN EXCLUDED.is_machine_generated THEN NULL ELSE catalog_translations.approved_at END,
                version = catalog_translations.version + 1,
                updated_by = EXCLUDED.updated_by,
                updated_at = now()
            RETURNING *
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_uuid)
        .bind(input.entity_type.as_str())
        .bind(input.entity_id)
        .bind(&locale.canonical)
        .bind(input.title.as_deref())
        .bind(input.description_sanitized_html.as_deref())
        .bind(validated_slug.as_deref())
        .bind(input.seo_title.as_deref())
        .bind(input.seo_description.as_deref())
        .bind(input.alt_text.as_deref())
        .bind(&content_json)
        .bind(effective_status.as_str())
        .bind(input.is_machine_generated)
        .bind(actor_id.as_uuid())
        .fetch_one(pool)
        .await;

        match res {
            Ok(row) => Self::map_row(&row),
            Err(sqlx::Error::Database(db_err))
                if db_err.constraint()
                    == Some("uq_catalog_translations_store_entity_locale_slug") =>
            {
                Err(DomainError::Conflict {
                    code: "LOCALIZED_SLUG_CONFLICT",
                    message: format!(
                        "Localized slug '{}' is already in use for locale '{}' in this store",
                        validated_slug.as_deref().unwrap_or(""),
                        locale.canonical
                    ),
                })
            }
            Err(err) => Err(DomainError::from(err)),
        }
    }

    pub async fn approve_translation(
        pool: &PgPool,
        scope: StoreScopeGuard,
        translation_id: Uuid,
        actor_id: UserId,
    ) -> Result<CatalogTranslationRecord, DomainError> {
        let row = sqlx::query(
            r#"
            UPDATE catalog_translations
               SET status = 'approved',
                   approved_by = $1,
                   approved_at = now(),
                   updated_by = $1,
                   updated_at = now()
             WHERE store_id = $2 AND id = $3
            RETURNING *
            "#,
        )
        .bind(actor_id.as_uuid())
        .bind(scope.store_id().as_uuid())
        .bind(translation_id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| DomainError::NotFound {
            code: "TRANSLATION_NOT_FOUND",
            message: format!("Translation {translation_id} not found in store scope"),
        })?;
        Self::map_row(&row)
    }

    pub async fn publish_translation(
        pool: &PgPool,
        scope: StoreScopeGuard,
        translation_id: Uuid,
        actor_id: UserId,
    ) -> Result<CatalogTranslationRecord, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let existing_row =
            sqlx::query("SELECT * FROM catalog_translations WHERE store_id = $1 AND id = $2")
                .bind(store_uuid)
                .bind(translation_id)
                .fetch_optional(pool)
                .await?
                .ok_or_else(|| DomainError::NotFound {
                    code: "TRANSLATION_NOT_FOUND",
                    message: format!("Translation {translation_id} not found in store scope"),
                })?;
        let existing = Self::map_row(&existing_row)?;

        // Blocks publishing machine-generated translations unless explicitly approved!
        validate_translation_publication(existing.is_machine_generated, existing.approved_by)?;

        let updated = sqlx::query(
            r#"
            UPDATE catalog_translations
               SET status = 'published',
                   published_by = $1,
                   published_at = now(),
                   updated_by = $1,
                   updated_at = now()
             WHERE store_id = $2 AND id = $3
            RETURNING *
            "#,
        )
        .bind(actor_id.as_uuid())
        .bind(store_uuid)
        .bind(translation_id)
        .fetch_one(pool)
        .await?;
        Self::map_row(&updated)
    }

    pub async fn list_translations(
        pool: &PgPool,
        scope: StoreScopeGuard,
        entity_type: Option<TranslationEntityType>,
        locale_code: Option<&str>,
    ) -> Result<Vec<CatalogTranslationRecord>, DomainError> {
        let canonical_locale = match locale_code.map(str::trim).filter(|s| !s.is_empty()) {
            Some(l) => Some(LocaleTag::parse(l)?.canonical),
            None => None,
        };
        let rows = sqlx::query(
            r#"
            SELECT * FROM catalog_translations
             WHERE store_id = $1
               AND ($2::text IS NULL OR entity_type = $2)
               AND ($3::text IS NULL OR locale_code = $3)
             ORDER BY entity_type ASC, locale_code ASC, updated_at DESC
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(entity_type.map(TranslationEntityType::as_str))
        .bind(canonical_locale.as_deref())
        .fetch_all(pool)
        .await?;
        rows.iter().map(Self::map_row).collect()
    }

    /// Resolves the best matching published translation (or draft if `allow_draft_preview`)
    /// following the deterministic loop-free `fallback_chain`.
    pub async fn resolve_entity_translation(
        pool: &PgPool,
        scope: StoreScopeGuard,
        entity_type: TranslationEntityType,
        entity_id: Uuid,
        fallback_chain: &[String],
        allow_draft_preview: bool,
    ) -> Result<Option<CatalogTranslationRecord>, DomainError> {
        let rows = sqlx::query(
            r#"
            SELECT * FROM catalog_translations
             WHERE store_id = $1
               AND entity_type = $2
               AND entity_id = $3
               AND locale_code = ANY($4)
               AND ($5::boolean OR status = 'published')
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(entity_type.as_str())
        .bind(entity_id)
        .bind(fallback_chain)
        .bind(allow_draft_preview)
        .fetch_all(pool)
        .await?;

        let records: Vec<CatalogTranslationRecord> =
            rows.iter().map(Self::map_row).collect::<Result<_, _>>()?;

        for target_loc in fallback_chain {
            if let Some(found) = records
                .iter()
                .find(|r| r.locale_code.eq_ignore_ascii_case(target_loc))
            {
                return Ok(Some(found.clone()));
            }
        }
        Ok(None)
    }

    /// Resolves a product canonical handle from a published localized slug (or returns None).
    pub async fn resolve_product_id_by_localized_slug(
        pool: &PgPool,
        scope: StoreScopeGuard,
        locale_code: &str,
        slug: &str,
    ) -> Result<Option<Uuid>, DomainError> {
        let loc = LocaleTag::parse(locale_code)?;
        let row: Option<(Uuid,)> = sqlx::query_as(
            r#"
            SELECT entity_id
              FROM catalog_translations
             WHERE store_id = $1
               AND entity_type = 'product'
               AND locale_code = $2
               AND slug = $3
               AND status = 'published'
             LIMIT 1
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(&loc.canonical)
        .bind(slug.trim().to_lowercase())
        .fetch_optional(pool)
        .await?;
        Ok(row.map(|r| r.0))
    }

    /// Lists ONLY `published` localized product & category slugs for SEO `sitemap.xml` & `hreflang`.
    /// Never exposes `draft` or `needs_review` translations to crawlers.
    pub async fn list_published_sitemap_translations(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<Vec<PublishedLocalizedSlugEntry>, DomainError> {
        let rows = sqlx::query(
            r#"
            SELECT ct.entity_type, ct.entity_id,
                   COALESCE(p.handle, c.handle, '') AS canonical_handle,
                   ct.locale_code,
                   COALESCE(ct.slug, p.handle, c.handle, '') AS localized_slug,
                   ct.updated_at
              FROM catalog_translations ct
              LEFT JOIN products p ON ct.entity_type = 'product' AND p.id = ct.entity_id AND p.store_id = ct.store_id AND p.status = 'active'
              LEFT JOIN categories c ON ct.entity_type = 'category' AND c.id = ct.entity_id AND c.store_id = ct.store_id AND c.active = true
             WHERE ct.store_id = $1
               AND ct.entity_type IN ('product', 'category')
               AND ct.status = 'published'
               AND (p.id IS NOT NULL OR c.id IS NOT NULL)
             ORDER BY ct.entity_type ASC, canonical_handle ASC, ct.locale_code ASC
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .fetch_all(pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(PublishedLocalizedSlugEntry {
                entity_type: r.try_get("entity_type")?,
                entity_id: r.try_get("entity_id")?,
                canonical_handle: r.try_get("canonical_handle")?,
                locale_code: r.try_get("locale_code")?,
                localized_slug: r.try_get("localized_slug")?,
                updated_at: r.try_get("updated_at")?,
            });
        }
        Ok(out)
    }

    /// Validates and imports a bounded batch of translations. Imported items NEVER auto-publish;
    /// machine-generated imports are forced to `needs_review`.
    pub async fn import_translations(
        pool: &PgPool,
        scope: StoreScopeGuard,
        items: Vec<UpsertCatalogTranslationInput>,
        actor_id: UserId,
    ) -> Result<ImportCatalogTranslationsResult, DomainError> {
        if items.is_empty() || items.len() > MAX_TRANSLATION_IMPORT_ITEMS {
            return Err(DomainError::Validation {
                code: "INVALID_TRANSLATION_IMPORT_BATCH",
                message: format!(
                    "Translation import batch must contain 1..={MAX_TRANSLATION_IMPORT_ITEMS} entries"
                ),
            });
        }

        let mut saved = Vec::with_capacity(items.len());
        for mut item in items {
            // Imported bundles never bypass review/publish controls
            if item.is_machine_generated {
                item.status = Some(TranslationStatus::NeedsReview);
            } else if item.status == Some(TranslationStatus::Published) {
                item.status = Some(TranslationStatus::Draft);
            }
            let rec = Self::upsert_translation(pool, scope, item, actor_id).await?;
            saved.push(rec);
        }

        Ok(ImportCatalogTranslationsResult {
            imported_count: saved.len(),
            items: saved,
        })
    }

    // =========================================================================
    // MERCHANT-MANAGED VARIANT CUSTOMS & CROSS-BORDER METADATA
    // =========================================================================

    pub async fn upsert_variant_customs_metadata(
        pool: &PgPool,
        scope: StoreScopeGuard,
        variant_id: Uuid,
        input: UpsertVariantCustomsMetadataInput,
    ) -> Result<VariantCustomsMetadataView, DomainError> {
        let country_of_origin = match input
            .country_of_origin
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(cc) => {
                let upper = cc.to_ascii_uppercase();
                if lookup_country(&upper).is_none() {
                    return Err(DomainError::Validation {
                        code: "INVALID_ORIGIN_COUNTRY_CODE",
                        message: format!("Unknown ISO 3166 country_of_origin '{upper}'"),
                    });
                }
                Some(upper)
            }
            None => None,
        };

        let hs_tariff_code = match input
            .hs_tariff_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(code) => Some(validate_hs_tariff_code(code)?),
            None => None,
        };

        if let Some(ref desc) = input.customs_description {
            reject_unsafe_html_or_oversized("customs_description", desc)?;
        }

        let (declared_minor, declared_ccy) = match (
            input.declared_value_minor,
            input.declared_value_currency.as_deref(),
        ) {
            (None, None) => (None, None),
            (Some(minor), Some(ccy)) => {
                if minor < 0 {
                    return Err(DomainError::Validation {
                        code: "INVALID_DECLARED_VALUE",
                        message: "declared_value_minor cannot be negative".to_string(),
                    });
                }
                let parsed_ccy = CurrencyCode::from_str(ccy.trim())?;
                (Some(minor), Some(parsed_ccy.as_str().to_string()))
            }
            _ => {
                return Err(DomainError::Validation {
                        code: "INCOMPLETE_DECLARED_VALUE",
                        message: "Both declared_value_minor and declared_value_currency must be provided together".to_string(),
                    });
            }
        };

        let row = sqlx::query(
            r#"
            UPDATE product_variants
               SET country_of_origin = $1,
                   customs_description = $2,
                   hs_tariff_code = $3,
                   declared_value_minor = $4,
                   declared_value_currency = $5,
                   updated_at = now()
             WHERE store_id = $6 AND id = $7
            RETURNING id, sku, trim(country_of_origin) AS country_of_origin,
                      customs_description, hs_tariff_code, declared_value_minor,
                      trim(declared_value_currency) AS declared_value_currency,
                      weight_grams, length_mm, width_mm, height_mm
            "#,
        )
        .bind(country_of_origin.as_deref())
        .bind(input.customs_description.as_deref())
        .bind(hs_tariff_code.as_deref())
        .bind(declared_minor)
        .bind(declared_ccy.as_deref())
        .bind(scope.store_id().as_uuid())
        .bind(variant_id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| DomainError::NotFound {
            code: "VARIANT_NOT_FOUND",
            message: format!("Product variant {variant_id} not found in store scope"),
        })?;

        Ok(VariantCustomsMetadataView {
            variant_id: row.try_get("id")?,
            sku: row.try_get("sku")?,
            country_of_origin: row.try_get("country_of_origin")?,
            customs_description: row.try_get("customs_description")?,
            hs_tariff_code: row.try_get("hs_tariff_code")?,
            declared_value_minor: row.try_get("declared_value_minor")?,
            declared_value_currency: row.try_get("declared_value_currency")?,
            weight_grams: row.try_get("weight_grams")?,
            length_mm: row.try_get("length_mm")?,
            width_mm: row.try_get("width_mm")?,
            height_mm: row.try_get("height_mm")?,
            legal_disclaimer: "Merchant-declared customs metadata only. FERQORA does not verify legal accuracy of HS codes or origin declarations and does not calculate customs duties or import tariffs.",
        })
    }
}
