//! Transactional Email Notification Configuration, Test Dispatch & Delivery Audit
//! Admin HTTP Handlers (`apps/api/src/notification_handlers.rs`).

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::Utc;
use ferqora_extension::{PgEmailNotificationRepository, UpsertEmailConfigInput};
use ferqora_foundation::{DomainError, IdempotencyOutcome, PaginationLimit, PgIdempotencyStore};
use ferqora_identity::{PermissionScope, RbacPolicyEnforcer};
use ferqora_observability::RequestTraceContext;
use serde::{Deserialize, Serialize};

use crate::{
    extract_idempotency_key, extract_staff_principal, require_step_up_header, staff_user_id,
    ApiAppState, HttpAppError,
};

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct SendTestEmailBody {
    pub recipient_email: String,
    pub locale: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct EmailDeliveriesQuery {
    pub limit: Option<u32>,
}

/// `GET /api/v1/admin/settings/notifications/email`
/// Returns redacted transactional email provider settings (never returns credentials).
pub(crate) async fn handle_admin_get_email_config(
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

    let view = PgEmailNotificationRepository::get_admin_config_view(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(view)))
}

/// `PUT /api/v1/admin/settings/notifications/email`
/// Updates encrypted (`FQMF2`) transactional email provider configuration. Requires Step-Up MFA.
pub(crate) async fn handle_admin_upsert_email_config(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<UpsertEmailConfigInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(
        &headers,
        trace.request_id,
        "Transactional email provider configuration",
    )?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    let view = PgEmailNotificationRepository::upsert_config_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        state.config.master_key.expose_secret().as_bytes(),
        1,
        state.config.env.is_production_like(),
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(view)))
}

/// `POST /api/v1/admin/settings/notifications/email/test`
/// Idempotently queues a transactional test email delivery. Requires Step-Up MFA & `Idempotency-Key`.
pub(crate) async fn handle_admin_send_test_email(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<SendTestEmailBody>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Transactional test email send")?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = "POST /admin/settings/notifications/email/test";
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    if let IdempotencyOutcome::Replay {
        status_code,
        response_json,
    } = PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_email_test",
        route_key,
        &idem_key,
        &payload_bytes,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
    {
        tx.commit()
            .await
            .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
        let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::ACCEPTED);
        return Ok((status, Json(response_json)).into_response());
    }

    let delivery = PgEmailNotificationRepository::enqueue_test_email_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        state.config.master_key.expose_secret().as_bytes(),
        1,
        &body.recipient_email,
        body.locale.as_deref(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&delivery).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_email_test",
        route_key,
        &idem_key,
        StatusCode::ACCEPTED.as_u16(),
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::ACCEPTED, Json(delivery)).into_response())
}

/// `GET /api/v1/admin/notifications/email/deliveries`
/// Lists redacted transactional email deliveries for the authenticated merchant store.
pub(crate) async fn handle_admin_list_email_deliveries(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(query): Query<EmailDeliveriesQuery>,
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

    let limit = PaginationLimit::new(query.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let items = PgEmailNotificationRepository::list_deliveries(&state.pool, scope, limit)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}
