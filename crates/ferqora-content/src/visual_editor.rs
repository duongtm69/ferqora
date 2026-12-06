//! Wave 2 M2.1: Visual Drag-and-Drop Theme Section Editor (`theme_page_layouts`,
//! `theme_layout_revisions`), strict draft/publish isolation, XSS sanitization,
//! ETag generation, and 1-click revision rollback.

use chrono::{DateTime, Utc};
use ferqora_foundation::{DomainError, RequestId, StoreId, UserId};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    validate_and_sanitize_html, ALLOWED_SECTION_TYPES, FORBIDDEN_JSON_KEYS, MAX_THEME_CONFIG_BYTES,
    MAX_THEME_JSON_DEPTH,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThemePageLayoutView {
    pub id: Uuid,
    pub store_id: StoreId,
    pub page_key: String,
    pub draft_sections: serde_json::Value,
    pub published_sections: Option<serde_json::Value>,
    pub published_version: i32,
    pub published_etag: Option<String>,
    pub draft_updated_at: DateTime<Utc>,
    pub published_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThemeLayoutRevisionView {
    pub id: Uuid,
    pub page_key: String,
    pub version: i32,
    pub sections: serde_json::Value,
    pub etag: String,
    pub published_by: Option<UserId>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorefrontPublishedLayoutView {
    pub page_key: String,
    pub version: i32,
    pub etag: String,
    pub sections: serde_json::Value,
    pub published_at: DateTime<Utc>,
}

pub fn validate_page_key(raw: &str) -> Result<String, DomainError> {
    let key = raw.trim().to_ascii_lowercase();
    if key.len() < 2
        || key.len() > 64
        || !key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err(DomainError::Validation {
            code: "INVALID_PAGE_KEY",
            message: "page_key must match ^[a-z0-9_-]{2,64}$".to_string(),
        });
    }
    Ok(key)
}

fn sanitize_json_value(val: &mut serde_json::Value, depth: usize) -> Result<(), DomainError> {
    if depth > MAX_THEME_JSON_DEPTH {
        return Err(DomainError::Validation {
            code: "THEME_LAYOUT_TOO_DEEP",
            message: format!("Layout JSON depth cannot exceed {MAX_THEME_JSON_DEPTH}"),
        });
    }
    match val {
        serde_json::Value::String(s) => {
            *s = validate_and_sanitize_html(s)?;
            Ok(())
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                sanitize_json_value(item, depth + 1)?;
            }
            Ok(())
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if FORBIDDEN_JSON_KEYS.contains(&k.as_str()) {
                    return Err(DomainError::Validation {
                        code: "FORBIDDEN_JSON_KEY",
                        message: format!("Forbidden JSON key '{k}'"),
                    });
                }
                sanitize_json_value(v, depth + 1)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub fn sanitize_and_validate_sections(
    sections: &serde_json::Value,
) -> Result<serde_json::Value, DomainError> {
    let encoded = serde_json::to_vec(sections).unwrap_or_default();
    if encoded.len() > MAX_THEME_CONFIG_BYTES {
        return Err(DomainError::Validation {
            code: "THEME_LAYOUT_TOO_LARGE",
            message: format!("Layout JSON exceeds max {MAX_THEME_CONFIG_BYTES} bytes"),
        });
    }
    let mut cloned = sections.clone();
    let arr = cloned
        .as_array_mut()
        .ok_or_else(|| DomainError::Validation {
            code: "INVALID_LAYOUT_SECTIONS",
            message: "sections must be a JSON array of section blocks".to_string(),
        })?;
    if arr.len() > 64 {
        return Err(DomainError::Validation {
            code: "TOO_MANY_LAYOUT_SECTIONS",
            message: "At most 64 sections per page layout are allowed".to_string(),
        });
    }
    for sec in arr.iter_mut() {
        let obj = sec.as_object().ok_or_else(|| DomainError::Validation {
            code: "INVALID_SECTION_OBJECT",
            message: "Each section entry must be a JSON object".to_string(),
        })?;
        let sec_type =
            obj.get("type")
                .and_then(|v| v.as_str())
                .ok_or_else(|| DomainError::Validation {
                    code: "MISSING_SECTION_TYPE",
                    message: "Each section requires a string 'type' field".to_string(),
                })?;
        if !ALLOWED_SECTION_TYPES.contains(&sec_type) {
            return Err(DomainError::Validation {
                code: "UNSUPPORTED_SECTION_TYPE",
                message: format!("Unsupported section type '{sec_type}'"),
            });
        }
        sanitize_json_value(sec, 1)?;
    }
    Ok(cloned)
}

fn compute_layout_etag(page_key: &str, version: i32, sections: &serde_json::Value) -> String {
    let serialized = serde_json::to_vec(sections).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(page_key.as_bytes());
    hasher.update(b":");
    hasher.update(version.to_string().as_bytes());
    hasher.update(b":");
    hasher.update(&serialized);
    let digest = hex::encode(hasher.finalize());
    format!("\"layout-{page_key}-v{version}-{}\"", &digest[..16])
}

pub struct PgThemeLayoutRepository;

impl PgThemeLayoutRepository {
    pub async fn get_admin_layout(
        pool: &PgPool,
        scope: StoreScopeGuard,
        page_key: &str,
    ) -> Result<ThemePageLayoutView, DomainError> {
        let key = validate_page_key(page_key)?;
        let store_uuid = scope.store_id().as_uuid();
        type Row = (
            Uuid,
            serde_json::Value,
            Option<serde_json::Value>,
            i32,
            Option<String>,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
        );
        let row: Option<Row> = sqlx::query_as(
            r#"
            SELECT id, draft_sections_json, published_sections_json, published_version,
                   published_etag, draft_updated_at, published_at
              FROM theme_page_layouts
             WHERE store_id = $1 AND page_key = $2
            "#,
        )
        .bind(store_uuid)
        .bind(&key)
        .fetch_optional(pool)
        .await?;

        match row {
            Some((id, draft, pub_sec, pub_ver, pub_etag, d_at, p_at)) => Ok(ThemePageLayoutView {
                id,
                store_id: scope.store_id(),
                page_key: key,
                draft_sections: draft,
                published_sections: pub_sec,
                published_version: pub_ver,
                published_etag: pub_etag,
                draft_updated_at: d_at,
                published_at: p_at,
            }),
            None => Ok(ThemePageLayoutView {
                id: Uuid::nil(),
                store_id: scope.store_id(),
                page_key: key,
                draft_sections: serde_json::json!([]),
                published_sections: None,
                published_version: 0,
                published_etag: None,
                draft_updated_at: Utc::now(),
                published_at: None,
            }),
        }
    }

    pub async fn save_draft_layout(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        page_key: &str,
        raw_sections: &serde_json::Value,
    ) -> Result<ThemePageLayoutView, DomainError> {
        let key = validate_page_key(page_key)?;
        let sanitized = sanitize_and_validate_sections(raw_sections)?;
        let store_uuid = scope.store_id().as_uuid();

        let mut tx = pool.begin().await?;
        let id = Uuid::new_v4();
        type Row = (
            Uuid,
            serde_json::Value,
            Option<serde_json::Value>,
            i32,
            Option<String>,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
        );
        let row: Row = sqlx::query_as(
            r#"
            INSERT INTO theme_page_layouts (
                id, store_id, page_key, draft_sections_json, draft_updated_at, updated_by
            ) VALUES ($1, $2, $3, $4, now(), $5)
            ON CONFLICT (store_id, page_key) DO UPDATE SET
                draft_sections_json = EXCLUDED.draft_sections_json,
                draft_updated_at = now(),
                updated_by = EXCLUDED.updated_by
            RETURNING id, draft_sections_json, published_sections_json, published_version,
                      published_etag, draft_updated_at, published_at
            "#,
        )
        .bind(id)
        .bind(store_uuid)
        .bind(&key)
        .bind(&sanitized)
        .bind(actor_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "theme.layout.draft_saved".to_string(),
                target_type: "theme_page_layout".to_string(),
                target_id: row.0.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({ "page_key": key }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(ThemePageLayoutView {
            id: row.0,
            store_id: scope.store_id(),
            page_key: key,
            draft_sections: row.1,
            published_sections: row.2,
            published_version: row.3,
            published_etag: row.4,
            draft_updated_at: row.5,
            published_at: row.6,
        })
    }

    pub async fn publish_layout(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        page_key: &str,
    ) -> Result<ThemePageLayoutView, DomainError> {
        let key = validate_page_key(page_key)?;
        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;

        let existing: Option<(Uuid, serde_json::Value, i32)> = sqlx::query_as(
            "SELECT id, draft_sections_json, published_version FROM theme_page_layouts WHERE store_id = $1 AND page_key = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(&key)
        .fetch_optional(&mut *tx)
        .await?;

        let (layout_id, draft_sections, cur_ver) =
            existing.ok_or_else(|| DomainError::NotFound {
                code: "THEME_LAYOUT_NOT_FOUND",
                message: format!("No draft layout saved for page '{key}'"),
            })?;
        let next_ver = cur_ver + 1;
        let etag = compute_layout_etag(&key, next_ver, &draft_sections);

        type Row = (
            Uuid,
            serde_json::Value,
            Option<serde_json::Value>,
            i32,
            Option<String>,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
        );
        let updated: Row = sqlx::query_as(
            r#"
            UPDATE theme_page_layouts
               SET published_sections_json = $1,
                   published_version = $2,
                   published_etag = $3,
                   published_at = now(),
                   updated_by = $4
             WHERE store_id = $5 AND id = $6
            RETURNING id, draft_sections_json, published_sections_json, published_version,
                      published_etag, draft_updated_at, published_at
            "#,
        )
        .bind(&draft_sections)
        .bind(next_ver)
        .bind(&etag)
        .bind(actor_id.as_uuid())
        .bind(store_uuid)
        .bind(layout_id)
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO theme_layout_revisions (
                id, store_id, layout_id, page_key, version, sections_json, etag, published_by
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_uuid)
        .bind(layout_id)
        .bind(&key)
        .bind(next_ver)
        .bind(&draft_sections)
        .bind(&etag)
        .bind(actor_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "theme.layout.published".to_string(),
                target_type: "theme_page_layout".to_string(),
                target_id: layout_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({ "page_key": key, "version": next_ver, "etag": etag }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(ThemePageLayoutView {
            id: updated.0,
            store_id: scope.store_id(),
            page_key: key,
            draft_sections: updated.1,
            published_sections: updated.2,
            published_version: updated.3,
            published_etag: updated.4,
            draft_updated_at: updated.5,
            published_at: updated.6,
        })
    }

    pub async fn list_revisions(
        pool: &PgPool,
        scope: StoreScopeGuard,
        page_key: &str,
    ) -> Result<Vec<ThemeLayoutRevisionView>, DomainError> {
        let key = validate_page_key(page_key)?;
        let store_uuid = scope.store_id().as_uuid();
        type RevRow = (
            Uuid,
            String,
            i32,
            serde_json::Value,
            String,
            Option<Uuid>,
            DateTime<Utc>,
        );
        let rows: Vec<RevRow> = sqlx::query_as(
            r#"
            SELECT id, page_key, version, sections_json, etag, published_by, created_at
              FROM theme_layout_revisions
             WHERE store_id = $1 AND page_key = $2
             ORDER BY version DESC
             LIMIT 50
            "#,
        )
        .bind(store_uuid)
        .bind(&key)
        .fetch_all(pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(
                |(id, page_key, version, sections, etag, published_by, created_at)| {
                    ThemeLayoutRevisionView {
                        id,
                        page_key,
                        version,
                        sections,
                        etag,
                        published_by: published_by.map(UserId::from_uuid),
                        created_at,
                    }
                },
            )
            .collect())
    }

    pub async fn rollback_revision(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        page_key: &str,
        target_version: i32,
    ) -> Result<ThemePageLayoutView, DomainError> {
        let key = validate_page_key(page_key)?;
        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;

        let rev_row: Option<(Uuid, serde_json::Value)> = sqlx::query_as(
            "SELECT layout_id, sections_json FROM theme_layout_revisions WHERE store_id = $1 AND page_key = $2 AND version = $3",
        )
        .bind(store_uuid)
        .bind(&key)
        .bind(target_version)
        .fetch_optional(&mut *tx)
        .await?;

        let (layout_id, target_sections) = rev_row.ok_or_else(|| DomainError::NotFound {
            code: "THEME_REVISION_NOT_FOUND",
            message: format!("Revision v{target_version} for page '{key}' not found"),
        })?;

        let (cur_ver,): (i32,) = sqlx::query_as(
            "SELECT published_version FROM theme_page_layouts WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(layout_id)
        .fetch_one(&mut *tx)
        .await?;

        let next_ver = cur_ver + 1;
        let etag = compute_layout_etag(&key, next_ver, &target_sections);

        type Row = (
            Uuid,
            serde_json::Value,
            Option<serde_json::Value>,
            i32,
            Option<String>,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
        );
        let updated: Row = sqlx::query_as(
            r#"
            UPDATE theme_page_layouts
               SET draft_sections_json = $1,
                   published_sections_json = $1,
                   published_version = $2,
                   published_etag = $3,
                   draft_updated_at = now(),
                   published_at = now(),
                   updated_by = $4
             WHERE store_id = $5 AND id = $6
            RETURNING id, draft_sections_json, published_sections_json, published_version,
                      published_etag, draft_updated_at, published_at
            "#,
        )
        .bind(&target_sections)
        .bind(next_ver)
        .bind(&etag)
        .bind(actor_id.as_uuid())
        .bind(store_uuid)
        .bind(layout_id)
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO theme_layout_revisions (
                id, store_id, layout_id, page_key, version, sections_json, etag, published_by
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_uuid)
        .bind(layout_id)
        .bind(&key)
        .bind(next_ver)
        .bind(&target_sections)
        .bind(&etag)
        .bind(actor_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "theme.layout.rolled_back".to_string(),
                target_type: "theme_page_layout".to_string(),
                target_id: layout_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "page_key": key,
                    "rolled_back_to": target_version,
                    "new_version": next_ver,
                    "etag": etag,
                }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(ThemePageLayoutView {
            id: updated.0,
            store_id: scope.store_id(),
            page_key: key,
            draft_sections: updated.1,
            published_sections: updated.2,
            published_version: updated.3,
            published_etag: updated.4,
            draft_updated_at: updated.5,
            published_at: updated.6,
        })
    }

    /// Storefront read strictly serves ONLY `published_sections_json` (never unpublished `draft_sections_json`).
    pub async fn get_storefront_published_layout(
        pool: &PgPool,
        scope: StoreScopeGuard,
        page_key: &str,
    ) -> Result<Option<StorefrontPublishedLayoutView>, DomainError> {
        let key = validate_page_key(page_key)?;
        let store_uuid = scope.store_id().as_uuid();
        type Row = (serde_json::Value, i32, String, DateTime<Utc>);
        let row: Option<Row> = sqlx::query_as(
            r#"
            SELECT published_sections_json, published_version, published_etag, published_at
              FROM theme_page_layouts
             WHERE store_id = $1
               AND page_key = $2
               AND published_sections_json IS NOT NULL
               AND published_etag IS NOT NULL
               AND published_at IS NOT NULL
            "#,
        )
        .bind(store_uuid)
        .bind(&key)
        .fetch_optional(pool)
        .await?;

        Ok(row.map(
            |(sections, version, etag, published_at)| StorefrontPublishedLayoutView {
                page_key: key,
                version,
                etag,
                sections,
                published_at,
            },
        ))
    }
}
