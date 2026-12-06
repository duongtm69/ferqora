//! Wave 2 (`FERQORA Community v1.1`) HTTP Handlers (`apps/api/src/wave2_handlers.rs`).

use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::Utc;
use ferqora_content::PgThemeLayoutRepository;
use ferqora_customer::{PgStoreCreditRepository, RecordStoreCreditEntryInput};
use ferqora_extension::{
    CreateBulkJobInput, PgAdapterConfigRepository, PgBulkJobRepository,
    UpsertStoreAdapterConfigInput,
};
use ferqora_foundation::{CurrencyCode, CustomerId, DomainError};
use ferqora_identity::{PermissionScope, RbacPolicyEnforcer};
use ferqora_inventory::{
    PgInventoryRoutingRepository, SimulateRoutingInput, UpsertRoutingPolicyInput,
};
use ferqora_observability::{PgAnalyticsRepository, RequestTraceContext};
use ferqora_payment::{IssueGiftCardInput, PgGiftCardRepository, RedeemGiftCardInput};
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    extract_staff_principal, extract_storefront_principal, require_step_up_header, staff_user_id,
    ApiAppState, HttpAppError,
};

#[derive(Debug, Deserialize)]
pub(crate) struct SaveThemeLayoutBody {
    pub sections: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub(crate) struct StoreCreditQuery {
    pub currency: Option<CurrencyCode>,
}

/// `GET /api/v1/storefront/themes/layouts/{page_key}`
pub(crate) async fn handle_storefront_get_theme_layout(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(page_key): Path<String>,
) -> Result<Response, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let published = PgThemeLayoutRepository::get_storefront_published_layout(
        &state.pool,
        principal.store_scope(),
        &page_key,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let Some(layout) = published else {
        return Err(HttpAppError::from_domain(
            DomainError::NotFound {
                code: "THEME_LAYOUT_NOT_PUBLISHED",
                message: format!("Published layout for '{page_key}' not found"),
            },
            trace.request_id,
        ));
    };

    if let Some(if_none_match) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    {
        if if_none_match.trim() == layout.etag {
            return Ok((StatusCode::NOT_MODIFIED, [(header::ETAG, layout.etag)]).into_response());
        }
    }

    Ok((
        StatusCode::OK,
        [
            (header::ETAG, layout.etag.clone()),
            (
                header::CACHE_CONTROL,
                "public, max-age=30, must-revalidate".to_string(),
            ),
        ],
        Json(layout),
    )
        .into_response())
}

/// `GET /api/v1/admin/themes/layouts/{page_key}`
pub(crate) async fn handle_admin_get_theme_layout(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(page_key): Path<String>,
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
    let view = PgThemeLayoutRepository::get_admin_layout(&state.pool, scope, &page_key)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(view)))
}

/// `PUT /api/v1/admin/themes/layouts/{page_key}`
pub(crate) async fn handle_admin_save_theme_layout_draft(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(page_key): Path<String>,
    Json(body): Json<SaveThemeLayoutBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::ThemesWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let view = PgThemeLayoutRepository::save_draft_layout(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &page_key,
        &body.sections,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(view)))
}

/// `POST /api/v1/admin/themes/layouts/{page_key}/publish`
pub(crate) async fn handle_admin_publish_theme_layout(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(page_key): Path<String>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::ThemesWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let view = PgThemeLayoutRepository::publish_layout(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &page_key,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(view)))
}

/// `GET /api/v1/admin/themes/layouts/{page_key}/revisions`
pub(crate) async fn handle_admin_list_theme_layout_revisions(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(page_key): Path<String>,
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
    let items = PgThemeLayoutRepository::list_revisions(&state.pool, scope, &page_key)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

/// `POST /api/v1/admin/themes/layouts/{page_key}/revisions/{version}/rollback`
pub(crate) async fn handle_admin_rollback_theme_layout(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path((page_key, version)): Path<(String, i32)>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::ThemesWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let view = PgThemeLayoutRepository::rollback_revision(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &page_key,
        version,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(view)))
}

/// `GET /api/v1/admin/inventory/routing-policy`
pub(crate) async fn handle_admin_get_routing_policy(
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
        PermissionScope::InventoryRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let view = PgInventoryRoutingRepository::get_policy(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(view)))
}

/// `PUT /api/v1/admin/inventory/routing-policy`
pub(crate) async fn handle_admin_upsert_routing_policy(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<UpsertRoutingPolicyInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::InventoryWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let view = PgInventoryRoutingRepository::upsert_policy(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(view)))
}

/// `POST /api/v1/admin/inventory/routing-policy/simulate`
pub(crate) async fn handle_admin_simulate_routing_policy(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<SimulateRoutingInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::InventoryRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let plan = PgInventoryRoutingRepository::simulate_routing(&state.pool, scope, &body)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(plan)))
}

/// `GET /api/v1/admin/gift-cards`
pub(crate) async fn handle_admin_list_gift_cards(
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
        PermissionScope::OrdersRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let items = PgGiftCardRepository::list_gift_cards(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

/// `POST /api/v1/admin/gift-cards`
pub(crate) async fn handle_admin_issue_gift_card(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<IssueGiftCardInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::RefundsApprove,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let card = PgGiftCardRepository::issue_gift_card(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::CREATED, Json(card)))
}

/// `POST /api/v1/admin/gift-cards/{gift_card_id}/redeem`
pub(crate) async fn handle_admin_redeem_gift_card(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(gift_card_id): Path<Uuid>,
    Json(body): Json<RedeemGiftCardInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::OrdersWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let res = PgGiftCardRepository::redeem_gift_card(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        gift_card_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(res)))
}

/// `GET /api/v1/admin/customers/{customer_id}/store-credit`
pub(crate) async fn handle_admin_get_customer_store_credit(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(customer_id): Path<Uuid>,
    Query(query): Query<StoreCreditQuery>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CustomersRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let view = PgStoreCreditRepository::get_balance_and_entries(
        &state.pool,
        scope,
        CustomerId::from_uuid(customer_id),
        query.currency.unwrap_or(CurrencyCode::USD),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(view)))
}

/// `POST /api/v1/admin/customers/{customer_id}/store-credit`
pub(crate) async fn handle_admin_record_customer_store_credit(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(customer_id): Path<Uuid>,
    Json(body): Json<RecordStoreCreditEntryInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CustomersManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let entry = PgStoreCreditRepository::record_entry(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        CustomerId::from_uuid(customer_id),
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::CREATED, Json(entry)))
}

/// `GET /api/v1/admin/bulk-jobs`
pub(crate) async fn handle_admin_list_bulk_jobs(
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
        PermissionScope::CatalogRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let items = PgBulkJobRepository::list_jobs(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

/// `POST /api/v1/admin/bulk-jobs`
pub(crate) async fn handle_admin_create_bulk_job(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateBulkJobInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CatalogWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let job = PgBulkJobRepository::create_job(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::ACCEPTED, Json(job)))
}

/// `GET /api/v1/admin/bulk-jobs/{job_id}`
pub(crate) async fn handle_admin_get_bulk_job(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(job_id): Path<Uuid>,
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
    let job = PgBulkJobRepository::get_job(&state.pool, scope, job_id)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(job)))
}

/// `GET /api/v1/admin/analytics/cohorts`
pub(crate) async fn handle_admin_get_cohort_analytics(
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
        PermissionScope::OrdersRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let items = PgAnalyticsRepository::get_cohort_retention(&state.pool, scope.store_id())
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

/// `GET /api/v1/admin/analytics/funnel`
pub(crate) async fn handle_admin_get_funnel_analytics(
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
        PermissionScope::OrdersRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let items = PgAnalyticsRepository::get_checkout_funnel(&state.pool, scope.store_id())
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

/// `POST /api/v1/admin/analytics/refresh`
pub(crate) async fn handle_admin_refresh_analytics(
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
        PermissionScope::OrdersRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let summary = PgAnalyticsRepository::refresh_store_aggregates(&state.pool, scope.store_id())
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(summary)))
}

/// `GET /api/v1/admin/adapters/{adapter_kind}`
pub(crate) async fn handle_admin_get_adapter_config(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(adapter_kind): Path<String>,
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
    let cfg = PgAdapterConfigRepository::get_config(&state.pool, scope, &adapter_kind)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(cfg)))
}

/// `PUT /api/v1/admin/adapters/{adapter_kind}`
pub(crate) async fn handle_admin_upsert_adapter_config(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(adapter_kind): Path<String>,
    Json(body): Json<UpsertStoreAdapterConfigInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Store adapter configuration")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::ThemesWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let cfg = PgAdapterConfigRepository::upsert_config(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        state.config.master_key.expose_secret().as_bytes(),
        &adapter_kind,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(cfg)))
}
