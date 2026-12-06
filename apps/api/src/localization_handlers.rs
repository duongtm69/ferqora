//! Global Merchant Experience & Localization HTTP Handlers (`apps/api/src/localization_handlers.rs`).
//!
//! Implements P5-12E endpoints:
//! - Admin Store Localization: `GET/PUT /api/v1/admin/localization/settings`
//! - Admin Catalog Translations: `GET/PUT /api/v1/admin/localization/translations`,
//!   `POST /api/v1/admin/localization/translations/{translation_id}/approve`,
//!   `POST /api/v1/admin/localization/translations/{translation_id}/publish`,
//!   `GET /api/v1/admin/localization/translations/export`,
//!   `POST /api/v1/admin/localization/translations/import`
//! - Admin Variant Customs Metadata: `PUT /api/v1/admin/products/variants/{variant_id}/customs`
//! - Storefront Localization Config & Locale Resolution: `GET /api/v1/storefront/localization`

use std::str::FromStr;

use axum::{
    extract::{Extension, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::Utc;
use ferqora_catalog::{
    PgCatalogLocalizationRepository, ProductView, UpsertCatalogTranslationInput,
    UpsertVariantCustomsMetadataInput,
};
use ferqora_content::validate_and_sanitize_html;
use ferqora_foundation::{
    resolve_locale, DomainError, LocaleResolutionInput, LocaleTag, TranslationEntityType,
    TranslationStatus,
};
use ferqora_identity::{PermissionScope, RbacPolicyEnforcer};
use ferqora_observability::RequestTraceContext;
use ferqora_store::{
    PgStoreLocalizationRepository, StoreScopeGuard, UpsertStoreLocalizationSettingsInput,
};
use serde::Deserialize;
use sqlx::PgPool;
use uuid::Uuid;

use crate::{
    extract_staff_principal, extract_storefront_principal, require_step_up_header, staff_user_id,
    ApiAppState, HttpAppError,
};

#[derive(Debug, Deserialize)]
pub(crate) struct ListTranslationsQuery {
    #[serde(default)]
    pub entity_type: Option<String>,
    #[serde(default)]
    pub locale: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpsertTranslationBody {
    pub entity_type: String,
    pub entity_id: Uuid,
    pub locale_code: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description_html: Option<String>,
    #[serde(default)]
    pub slug: Option<String>,
    #[serde(default)]
    pub seo_title: Option<String>,
    #[serde(default)]
    pub seo_description: Option<String>,
    #[serde(default)]
    pub alt_text: Option<String>,
    #[serde(default)]
    pub content_json: Option<serde_json::Value>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub is_machine_generated: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ImportTranslationsBody {
    pub items: Vec<UpsertTranslationBody>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct StorefrontLocalizationQuery {
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub customer_locale: Option<String>,
}

/// Overlays ONLY `published` translations onto `ProductView` entries using deterministic
/// loop-free locale fallback. Preserves canonical product ID, variant IDs, inventory, and
/// transaction currency untouched.
pub(crate) async fn overlay_published_product_translations(
    pool: &PgPool,
    scope: StoreScopeGuard,
    requested_locale: &str,
    products: &mut [ProductView],
) -> Result<(), DomainError> {
    let tag = LocaleTag::parse(requested_locale)?;
    let settings = PgStoreLocalizationRepository::get_settings(pool, scope).await?;
    let fallback_chain = tag.fallback_chain(&settings.default_locale, &settings.fallback_locale);

    for prod in products {
        if let Some(tr) = PgCatalogLocalizationRepository::resolve_entity_translation(
            pool,
            scope,
            TranslationEntityType::Product,
            prod.id.as_uuid(),
            &fallback_chain,
            false,
        )
        .await?
        {
            if let Some(title) = tr.title.filter(|s| !s.trim().is_empty()) {
                prod.title = title;
            }
            if let Some(desc) = tr
                .description_sanitized_html
                .filter(|s| !s.trim().is_empty())
            {
                prod.description_html = Some(desc);
            }
            if let Some(seo_t) = tr.seo_title.filter(|s| !s.trim().is_empty()) {
                prod.merchandising.seo_title = Some(seo_t);
            }
            if let Some(seo_d) = tr.seo_description.filter(|s| !s.trim().is_empty()) {
                prod.merchandising.seo_description = Some(seo_d);
            }
        }
        for variant in &mut prod.variants {
            if let Some(vtr) = PgCatalogLocalizationRepository::resolve_entity_translation(
                pool,
                scope,
                TranslationEntityType::Variant,
                variant.id.as_uuid(),
                &fallback_chain,
                false,
            )
            .await?
            {
                if let Some(vtitle) = vtr.title.filter(|s| !s.trim().is_empty()) {
                    variant.title = vtitle;
                }
            }
        }
    }
    Ok(())
}

/// `GET /api/v1/admin/localization/settings`
pub(crate) async fn handle_admin_get_localization_settings(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let settings = PgStoreLocalizationRepository::get_settings(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(settings)))
}

/// `PUT /api/v1/admin/localization/settings`
pub(crate) async fn handle_admin_upsert_localization_settings(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<UpsertStoreLocalizationSettingsInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(
        &headers,
        trace.request_id,
        "Store localization configuration",
    )?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let actor = staff_user_id(&principal);
    let updated = PgStoreLocalizationRepository::upsert_settings(&state.pool, scope, body, actor)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(updated)))
}

/// `GET /api/v1/admin/localization/translations`
pub(crate) async fn handle_admin_list_translations(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(query): Query<ListTranslationsQuery>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CatalogRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let entity_type = match query
        .entity_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(
            TranslationEntityType::from_str(raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        ),
        None => None,
    };

    let items = PgCatalogLocalizationRepository::list_translations(
        &state.pool,
        scope,
        entity_type,
        query.locale.as_deref(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let mut published = 0usize;
    let mut approved = 0usize;
    let mut needs_review = 0usize;
    let mut draft = 0usize;
    let mut not_translated = 0usize;
    for item in &items {
        match item.status {
            TranslationStatus::Published => published += 1,
            TranslationStatus::Approved => approved += 1,
            TranslationStatus::NeedsReview => needs_review += 1,
            TranslationStatus::Draft => draft += 1,
            TranslationStatus::NotTranslated => not_translated += 1,
        }
    }

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "items": items,
            "completeness": {
                "total": items.len(),
                "published": published,
                "approved": approved,
                "needs_review": needs_review,
                "draft": draft,
                "not_translated": not_translated,
            }
        })),
    ))
}

fn convert_translation_body(
    body: UpsertTranslationBody,
) -> Result<UpsertCatalogTranslationInput, DomainError> {
    let entity_type = TranslationEntityType::from_str(&body.entity_type)?;
    let status = match body
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(TranslationStatus::from_str(raw)?),
        None => None,
    };
    let sanitized_html = match body.description_html {
        Some(raw) if !raw.trim().is_empty() => Some(validate_and_sanitize_html(&raw)?),
        other => other,
    };
    Ok(UpsertCatalogTranslationInput {
        entity_type,
        entity_id: body.entity_id,
        locale_code: body.locale_code,
        title: body.title,
        description_sanitized_html: sanitized_html,
        slug: body.slug,
        seo_title: body.seo_title,
        seo_description: body.seo_description,
        alt_text: body.alt_text,
        content_json: body.content_json,
        status,
        is_machine_generated: body.is_machine_generated,
    })
}

/// `PUT /api/v1/admin/localization/translations`
pub(crate) async fn handle_admin_upsert_translation(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<UpsertTranslationBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Catalog translation edit")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CatalogWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let input = convert_translation_body(body)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let actor = staff_user_id(&principal);

    let saved =
        PgCatalogLocalizationRepository::upsert_translation(&state.pool, scope, input, actor)
            .await
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(saved)))
}

/// `POST /api/v1/admin/localization/translations/{translation_id}/approve`
pub(crate) async fn handle_admin_approve_translation(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(translation_id): Path<Uuid>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Catalog translation approval")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CatalogWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let actor = staff_user_id(&principal);
    let approved = PgCatalogLocalizationRepository::approve_translation(
        &state.pool,
        scope,
        translation_id,
        actor,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(approved)))
}

/// `POST /api/v1/admin/localization/translations/{translation_id}/publish`
pub(crate) async fn handle_admin_publish_translation(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(translation_id): Path<Uuid>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(
        &headers,
        trace.request_id,
        "Catalog translation publication",
    )?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CatalogWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let actor = staff_user_id(&principal);
    let published = PgCatalogLocalizationRepository::publish_translation(
        &state.pool,
        scope,
        translation_id,
        actor,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(published)))
}

/// `GET /api/v1/admin/localization/translations/export`
pub(crate) async fn handle_admin_export_translations(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(query): Query<ListTranslationsQuery>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CatalogRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgCatalogLocalizationRepository::list_translations(
        &state.pool,
        scope,
        None,
        query.locale.as_deref(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "bundle_schema_version": "ferqora-translations-bundle-v1",
            "exported_at": Utc::now().to_rfc3339(),
            "store_id": scope.store_id().as_uuid(),
            "count": items.len(),
            "items": items,
        })),
    ))
}

/// `POST /api/v1/admin/localization/translations/import`
pub(crate) async fn handle_admin_import_translations(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<ImportTranslationsBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Catalog translation import")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CatalogWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let mut converted = Vec::with_capacity(body.items.len());
    for item in body.items {
        converted.push(
            convert_translation_body(item)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        );
    }

    let actor = staff_user_id(&principal);
    let result =
        PgCatalogLocalizationRepository::import_translations(&state.pool, scope, converted, actor)
            .await
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(result)))
}

/// `PUT /api/v1/admin/products/variants/{variant_id}/customs`
pub(crate) async fn handle_admin_upsert_variant_customs(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(variant_id): Path<Uuid>,
    Json(body): Json<UpsertVariantCustomsMetadataInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(
        &headers,
        trace.request_id,
        "Variant customs metadata update",
    )?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CatalogWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let updated = PgCatalogLocalizationRepository::upsert_variant_customs_metadata(
        &state.pool,
        scope,
        variant_id,
        body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(updated)))
}

/// `GET /api/v1/storefront/localization`
/// Returns store localization config & deterministic locale resolution (zero extra PII collected;
/// locale NEVER infers country activation, transaction currency, or tax jurisdiction).
pub(crate) async fn handle_storefront_localization(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(query): Query<StorefrontLocalizationQuery>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = principal.store_scope();

    // Validate requested locale explicitly if supplied (blocks path traversal/malformed tags!)
    if let Some(ref raw) = query.locale {
        LocaleTag::parse(raw).map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    }
    if let Some(ref raw) = query.customer_locale {
        LocaleTag::parse(raw).map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    }

    let settings = PgStoreLocalizationRepository::get_settings(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let accept_lang = headers.get("accept-language").and_then(|v| v.to_str().ok());

    let resolution = resolve_locale(&LocaleResolutionInput {
        customer_preference: query.customer_locale.as_deref(),
        storefront_selected: query.locale.as_deref(),
        accept_language_header: accept_lang,
        merchant_default: &settings.default_locale,
        merchant_fallback: &settings.fallback_locale,
        enabled_locales: &settings.enabled_locales,
    });

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "default_locale": settings.default_locale,
            "fallback_locale": settings.fallback_locale,
            "enabled_locales": settings.enabled_locales,
            "show_language_switcher": settings.show_language_switcher,
            "default_timezone": settings.default_timezone,
            "currency_display_mode": settings.currency_display_mode,
            "resolved_locale": resolution.resolved_locale,
            "direction": resolution.direction,
            "resolution_source": resolution.source,
            "fallback_chain": resolution.fallback_chain,
            "browser_suggested_locale": resolution.browser_suggested_locale,
            "locale_independence_note": "Display locale does not imply commercial country support, transaction currency conversion, or tax jurisdiction.",
        })),
    ))
}
