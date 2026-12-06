//! Global Foreign-Exchange (FX) & Currency Conversion HTTP Handlers (`apps/api/src/fx_handlers.rs`).
//!
//! Implements P5-12F endpoints:
//! - Admin FX Provider Governance:
//!   - `GET /api/v1/admin/fx/providers`
//!   - `PUT /api/v1/admin/fx/providers/{provider_code}`
//! - Admin Store FX Conversion, Spread & Fee Policy:
//!   - `GET /api/v1/admin/fx/policy`
//!   - `PUT /api/v1/admin/fx/policy`
//! - Admin FX Rate Observations (`TEST_ONLY` synthetic fixture guard):
//!   - `GET /api/v1/admin/fx/rates`
//!   - `POST /api/v1/admin/fx/rates`
//! - Admin Settlement Conversion Evidence & Zero-PII FX Audit Trail:
//!   - `POST /api/v1/admin/fx/settlements`
//!   - `GET /api/v1/admin/fx/audits`
//! - Storefront FX Capabilities, Display Preview & Executable Transaction Quote Lifecycle:
//!   - `GET /api/v1/storefront/fx/capabilities`
//!   - `POST /api/v1/storefront/fx/display-preview`
//!   - `POST /api/v1/storefront/fx/quotes`
//!   - `GET /api/v1/storefront/fx/quotes/{quote_id}`
//!   - `POST /api/v1/storefront/fx/quotes/{quote_id}/accept`

use std::str::FromStr;

use axum::{
    extract::{Extension, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::Utc;
use ferqora_foundation::{CurrencyCode, Money};
use ferqora_identity::{PermissionScope, RbacPolicyEnforcer};
use ferqora_observability::RequestTraceContext;
use ferqora_payment::{
    CreateTransactionFxQuoteInput, PaymentProviderLifecycleState, PgFxGovernanceRepository,
    RecordFxRateObservationInput, RecordSettlementConversionInput, UpsertFxProviderConfigInput,
    UpsertStoreFxPolicyInput,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    extract_staff_principal, extract_storefront_principal, require_step_up_header, staff_user_id,
    ApiAppState, HttpAppError,
};

#[derive(Debug, Deserialize)]
pub(crate) struct ListFxAuditsQuery {
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct DisplayFxPreviewBody {
    pub source_currency: String,
    pub source_amount_minor: i64,
    pub target_currency: String,
}

/// `GET /api/v1/admin/fx/providers`
pub(crate) async fn handle_admin_list_fx_providers(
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

    let items = PgFxGovernanceRepository::list_providers(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let active_count = items
        .iter()
        .filter(|p| p.lifecycle_state == PaymentProviderLifecycleState::Active)
        .count();

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "production_fx_providers_active": active_count,
            "real_fx_api_calls": 0,
            "real_fx_conversions_executed": 0,
            "items": items,
        })),
    ))
}

/// `PUT /api/v1/admin/fx/providers/{provider_code}`
pub(crate) async fn handle_admin_upsert_fx_provider(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(provider_code): Path<String>,
    Json(body): Json<UpsertFxProviderConfigInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "FX provider governance update")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let actor = Some(staff_user_id(&principal).as_uuid());
    let corr = trace.request_id.as_uuid().to_string();
    let updated = PgFxGovernanceRepository::upsert_provider(
        &state.pool,
        scope,
        &provider_code,
        body,
        actor,
        &corr,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(updated)))
}

/// `GET /api/v1/admin/fx/policy`
pub(crate) async fn handle_admin_get_fx_policy(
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

    let policy = PgFxGovernanceRepository::get_store_policy(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(policy)))
}

/// `PUT /api/v1/admin/fx/policy`
pub(crate) async fn handle_admin_upsert_fx_policy(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<UpsertStoreFxPolicyInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Store FX policy update")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let actor = Some(staff_user_id(&principal).as_uuid());
    let corr = trace.request_id.as_uuid().to_string();
    let updated =
        PgFxGovernanceRepository::upsert_store_policy(&state.pool, scope, body, actor, &corr)
            .await
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(updated)))
}

/// `GET /api/v1/admin/fx/rates`
pub(crate) async fn handle_admin_list_fx_rates(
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

    let items = PgFxGovernanceRepository::list_rate_observations(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

/// `POST /api/v1/admin/fx/rates`
pub(crate) async fn handle_admin_record_fx_rate(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<RecordFxRateObservationInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Record FX rate observation")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let actor = Some(staff_user_id(&principal).as_uuid());
    let corr = trace.request_id.as_uuid().to_string();
    let recorded =
        PgFxGovernanceRepository::record_rate_observation(&state.pool, scope, body, actor, &corr)
            .await
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::CREATED, Json(recorded)))
}

/// `POST /api/v1/admin/fx/settlements`
pub(crate) async fn handle_admin_record_fx_settlement(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<RecordSettlementConversionInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Record FX settlement evidence")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::OrdersWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let actor = Some(staff_user_id(&principal).as_uuid());
    let corr = trace.request_id.as_uuid().to_string();
    let rec = PgFxGovernanceRepository::record_settlement_conversion(
        &state.pool,
        scope,
        body,
        actor,
        &corr,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::CREATED, Json(rec)))
}

/// `GET /api/v1/admin/fx/audits`
pub(crate) async fn handle_admin_list_fx_audits(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(query): Query<ListFxAuditsQuery>,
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

    let items =
        PgFxGovernanceRepository::list_audits(&state.pool, scope, query.limit.unwrap_or(50))
            .await
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

/// `GET /api/v1/storefront/fx/capabilities`
pub(crate) async fn handle_storefront_fx_capabilities(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = principal.store_scope();

    let policy = PgFxGovernanceRepository::get_store_policy(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "base_currency": policy.base_currency.as_str(),
            "allowed_display_currencies": policy.allowed_display_currencies,
            "allowed_transaction_currencies": policy.allowed_transaction_currencies,
            "display_conversion_enabled": policy.display_conversion_enabled,
            "transaction_conversion_enabled": policy.transaction_conversion_enabled,
            "rounding_mode": policy.rounding_mode,
            "spread_bps": policy.spread_bps,
            "fixed_fee_minor": policy.fixed_fee_minor,
            "fixed_fee_currency": policy.fixed_fee_currency,
            "proportional_fee_bps": policy.proportional_fee_bps,
            "fee_recipient": policy.fee_recipient,
            "policy_version": policy.policy_version,
            "locale_switch_never_converts_currency": true,
            "display_conversion_is_indicative_only": true,
        })),
    ))
}

/// `POST /api/v1/storefront/fx/display-preview`
pub(crate) async fn handle_storefront_fx_display_preview(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<DisplayFxPreviewBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = principal.store_scope();

    let src_ccy = CurrencyCode::from_str(body.source_currency.trim())
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let dst_ccy = CurrencyCode::from_str(body.target_currency.trim())
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let src_money = Money::new(body.source_amount_minor, src_ccy)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let preview = PgFxGovernanceRepository::preview_display_conversion(
        &state.pool,
        scope,
        src_money,
        dst_ccy,
        Utc::now(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(preview)))
}

/// `POST /api/v1/storefront/fx/quotes`
pub(crate) async fn handle_storefront_create_fx_quote(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateTransactionFxQuoteInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = principal.store_scope();

    let corr = trace.request_id.as_uuid().to_string();
    let quote =
        PgFxGovernanceRepository::create_transaction_quote(&state.pool, scope, body, None, &corr)
            .await
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::CREATED, Json(quote)))
}

/// `GET /api/v1/storefront/fx/quotes/{quote_id}`
pub(crate) async fn handle_storefront_get_fx_quote(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(quote_id): Path<Uuid>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = principal.store_scope();

    let quote = PgFxGovernanceRepository::get_quote(&state.pool, scope, quote_id)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(quote)))
}

/// `POST /api/v1/storefront/fx/quotes/{quote_id}/accept`
pub(crate) async fn handle_storefront_accept_fx_quote(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(quote_id): Path<Uuid>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = principal.store_scope();

    let corr = trace.request_id.as_uuid().to_string();
    let accepted = PgFxGovernanceRepository::accept_transaction_quote(
        &state.pool,
        scope,
        quote_id,
        None,
        &corr,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(accepted)))
}
