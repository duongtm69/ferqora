//! Wave 3 (`FERQORA Enterprise v2.0`) HTTP Handlers (`apps/api/src/wave3_handlers.rs`).

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use chrono::Utc;
use ferqora_catalog::{PgBundleRepository, UpsertBundleInput};
use ferqora_customer::{
    AddB2bMemberInput, CreateB2bOrganizationInput, PgB2bOrganizationRepository,
};
use ferqora_extension::{PgWasmPolicyRepository, RegisterWasmPolicyInput};
use ferqora_foundation::VariantId;
use ferqora_identity::{
    encrypt_secret_aead_fqmf2, PermissionScope, PgEnterpriseIdentityRepository, RbacPolicyEnforcer,
    ScimUpsertUserInput, SecretAeadContext, UpsertSsoProviderInput,
};
use ferqora_inventory::PgBundleInventoryRepository;
use ferqora_observability::{PgSiemRepository, RequestTraceContext};
use ferqora_orders::{
    ClosePosShiftInput, CreateB2bQuoteInput, CreatePosRegisterInput, OfflinePosSaleItem,
    OpenPosShiftInput, PgB2bQuoteRepository, PgPosRepository,
};
use ferqora_tax::{IssueEInvoiceInput, PgEInvoiceRepository};
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    extract_staff_principal, require_step_up_header, staff_user_id, ApiAppState, HttpAppError,
};

#[derive(Debug, Deserialize)]
pub(crate) struct ConvertQuoteBody {
    pub customer_email: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ReserveBundleBody {
    pub parent_variant_id: VariantId,
    pub quantity: i32,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ExecuteWasmBody {
    pub arg0: i64,
    pub arg1: i64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PosOfflineSyncBody {
    pub items: Vec<OfflinePosSaleItem>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpsertSiemBody {
    pub endpoint_url: String,
    pub enabled: bool,
    pub auth_token: Option<String>,
}

pub(crate) async fn handle_admin_list_b2b_orgs(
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
        PermissionScope::CustomersRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let items = PgB2bOrganizationRepository::list_organizations(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

pub(crate) async fn handle_admin_create_b2b_org(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateB2bOrganizationInput>,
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
    let view = PgB2bOrganizationRepository::create_organization(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::CREATED, Json(view)))
}

pub(crate) async fn handle_admin_add_b2b_member(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(organization_id): Path<Uuid>,
    Json(body): Json<AddB2bMemberInput>,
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
    let view = PgB2bOrganizationRepository::add_member(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        organization_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::CREATED, Json(view)))
}

pub(crate) async fn handle_admin_create_b2b_quote(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateB2bQuoteInput>,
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
    let view = PgB2bQuoteRepository::create_quote(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::CREATED, Json(view)))
}

pub(crate) async fn handle_admin_convert_b2b_quote(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(quote_id): Path<Uuid>,
    Json(body): Json<ConvertQuoteBody>,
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
    let view = PgB2bQuoteRepository::approve_and_convert_quote(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        quote_id,
        &body.customer_email,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(view)))
}

pub(crate) async fn handle_admin_list_bundles(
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
    let items = PgBundleRepository::list_bundles(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

pub(crate) async fn handle_admin_upsert_bundle(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<UpsertBundleInput>,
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
    let view = PgBundleRepository::upsert_bundle(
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

pub(crate) async fn handle_admin_reserve_bundle(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<ReserveBundleBody>,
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
    let reservations = PgBundleInventoryRepository::reserve_bundle_atomic(
        &state.pool,
        scope,
        body.parent_variant_id,
        body.quantity,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "reservations": reservations })),
    ))
}

pub(crate) async fn handle_admin_register_wasm_hook(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<RegisterWasmPolicyInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::AppsManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let view = PgWasmPolicyRepository::register_hook(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::CREATED, Json(view)))
}

pub(crate) async fn handle_admin_execute_wasm_hook(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(hook_id): Path<Uuid>,
    Json(body): Json<ExecuteWasmBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::AppsManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let view =
        PgWasmPolicyRepository::execute_hook(&state.pool, scope, hook_id, body.arg0, body.arg1)
            .await
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(view)))
}

pub(crate) async fn handle_admin_create_pos_register(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreatePosRegisterInput>,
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
    let view = PgPosRepository::create_register(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::CREATED, Json(view)))
}

pub(crate) async fn handle_admin_open_pos_shift(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<OpenPosShiftInput>,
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
    let view = PgPosRepository::open_shift(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::CREATED, Json(view)))
}

pub(crate) async fn handle_admin_sync_pos_offline(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(shift_id): Path<Uuid>,
    Json(body): Json<PosOfflineSyncBody>,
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
    let view = PgPosRepository::sync_offline_transactions(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        shift_id,
        &body.items,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(view)))
}

pub(crate) async fn handle_admin_close_pos_shift(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(shift_id): Path<Uuid>,
    Json(body): Json<ClosePosShiftInput>,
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
    let view = PgPosRepository::close_shift(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        shift_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(view)))
}

pub(crate) async fn handle_admin_upsert_sso_provider(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<UpsertSsoProviderInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Enterprise SSO configuration")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StaffManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let view = PgEnterpriseIdentityRepository::upsert_sso_provider(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        state.config.master_key.expose_secret().as_bytes(),
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(view)))
}

pub(crate) async fn handle_admin_scim_upsert_user(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<ScimUpsertUserInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StaffManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let view = PgEnterpriseIdentityRepository::scim_upsert_user(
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

pub(crate) async fn handle_admin_issue_einvoice(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<IssueEInvoiceInput>,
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
    let view = PgEInvoiceRepository::issue_for_order(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::CREATED, Json(view)))
}

pub(crate) async fn handle_admin_upsert_siem_sink(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(sink_kind): Path<String>,
    Json(body): Json<UpsertSiemBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "SIEM sink configuration")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let store_uuid = scope.store_id().as_uuid();
    let (ct_opt, hint_opt): (Option<Vec<u8>>, Option<String>) = if let Some(tok) = body
        .auth_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let ct = encrypt_secret_aead_fqmf2(
            state.config.master_key.expose_secret().as_bytes(),
            SecretAeadContext {
                purpose: "siem_auth_token_v1",
                key_version: 1,
                owner_id: store_uuid,
                subject_id: store_uuid,
            },
            tok.as_bytes(),
        )
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
        let suffix: String = tok
            .chars()
            .rev()
            .take(4)
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        (Some(ct), Some(format!("****{suffix}")))
    } else {
        (None, None)
    };
    let view = PgSiemRepository::upsert_sink_config(
        &state.pool,
        scope.store_id(),
        staff_user_id(&principal),
        trace.request_id,
        ferqora_observability::siem::UpsertSiemSinkInput {
            sink_kind: &sink_kind,
            endpoint_url: &body.endpoint_url,
            enabled: body.enabled,
            token_ciphertext: ct_opt.as_deref(),
            token_hint: hint_opt.as_deref(),
        },
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(view)))
}

pub(crate) async fn handle_admin_export_siem_audit(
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
        PermissionScope::AuditRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let ndjson = PgSiemRepository::export_audit_ndjson(&state.pool, scope.store_id(), 200)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((
        StatusCode::OK,
        [("content-type", "application/x-ndjson")],
        ndjson,
    ))
}
