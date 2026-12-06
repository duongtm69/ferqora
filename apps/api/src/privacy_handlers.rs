//! Global Privacy & Data Governance HTTP Handlers (`apps/api/src/privacy_handlers.rs`).
//!
//! Implements P5-12D Admin Governance & Storefront Customer Privacy Portal endpoints:
//! - Data Classification Inventory: `GET /api/v1/admin/privacy/inventory`
//! - Admin DSAR Lifecycle: `GET/POST /api/v1/admin/privacy/dsar`, `GET /api/v1/admin/privacy/dsar/{dsar_id}`,
//!   `POST .../verify`, `POST .../export`, `GET /api/v1/admin/privacy/exports/{export_id}/download`,
//!   `POST .../rectify`, `POST .../erase`, `POST /api/v1/admin/privacy/tombstones/reapply`
//! - Retention & Legal Holds: `GET/PUT /api/v1/admin/privacy/retention-policies`,
//!   `POST /api/v1/admin/privacy/retention-policies/evaluate`,
//!   `GET/POST /api/v1/admin/privacy/legal-holds`, `POST /api/v1/admin/privacy/legal-holds/{hold_id}/release`
//! - Cross-Border Region Policies: `GET /api/v1/admin/privacy/regions`,
//!   `PUT /api/v1/admin/privacy/regions/{region_code}`
//! - Privacy Audits: `GET /api/v1/admin/privacy/audits`
//! - Storefront Privacy Portal: `POST /api/v1/storefront/privacy/dsar`,
//!   `GET /api/v1/storefront/privacy/dsar/{dsar_id}`,
//!   `POST /api/v1/storefront/privacy/dsar/{dsar_id}/verify`,
//!   `GET /api/v1/storefront/privacy/exports/{export_id}/download`,
//!   `GET/PUT /api/v1/storefront/privacy/preferences`

use std::str::FromStr;

use axum::{
    extract::{Extension, Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::{DateTime, Utc};
use ferqora_customer::{
    normalize_and_hash_email, CreateDsarRequestInput, CreateLegalHoldInput,
    PgPrivacyGovernanceRepository, PrivacyExportFormat, RecordConsentInput, RectifyCustomerInput,
    UpsertDataRegionPolicyInput, UpsertRetentionPolicyInput,
};
use ferqora_foundation::{
    global_data_inventory, CommunicationClass, CustomerId, DataSubjectType, DataTransferStatus,
    DomainError, DsarRequestType, LawfulBasis, PrivacyDataCategory, ResidencyConstraint,
    RetentionAction, TenantOwnership, PRIVACY_POLICY_VERSION,
};
use ferqora_identity::{PermissionScope, RbacPolicyEnforcer};
use ferqora_observability::RequestTraceContext;
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    extract_staff_principal, extract_storefront_principal, require_step_up_header, staff_user_id,
    ApiAppState, AppEnvironment, HttpAppError,
};

#[derive(Debug, Deserialize)]
pub(crate) struct PrivacyListQuery {
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AdminCreateDsarBody {
    pub request_type: String,
    #[serde(default = "default_subject_type")]
    pub subject_type: String,
    pub subject_email: String,
    #[serde(default)]
    pub subject_customer_id: Option<Uuid>,
    #[serde(default)]
    pub pre_verified: bool,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

fn default_subject_type() -> String {
    "customer".to_string()
}

#[derive(Debug, Deserialize)]
pub(crate) struct VerifyDsarBody {
    #[serde(default)]
    pub challenge_token: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GenerateExportBody {
    #[serde(default = "default_export_format")]
    pub format: String,
    #[serde(default = "default_export_ttl_seconds")]
    pub ttl_seconds: i64,
}

fn default_export_format() -> String {
    "json".to_string()
}

fn default_export_ttl_seconds() -> i64 {
    86_400
}

#[derive(Debug, Deserialize)]
pub(crate) struct AdminUpsertRetentionPolicyBody {
    #[serde(default)]
    pub platform_wide: bool,
    pub data_category: String,
    pub record_type: String,
    pub purpose: String,
    #[serde(default = "default_ownership")]
    pub ownership: String,
    pub policy_reference: String,
    pub start_event: String,
    #[serde(default)]
    pub retention_days: Option<i32>,
    pub action: String,
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub effective_from: Option<DateTime<Utc>>,
    #[serde(default)]
    pub effective_until: Option<DateTime<Utc>>,
}

fn default_ownership() -> String {
    "merchant".to_string()
}

#[derive(Debug, Deserialize)]
pub(crate) struct EvaluateRetentionBody {
    pub data_category: String,
    pub record_type: String,
    pub purpose: String,
    pub event_occurred_at: DateTime<Utc>,
    #[serde(default)]
    pub subject_customer_id: Option<Uuid>,
    #[serde(default)]
    pub order_id: Option<Uuid>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AdminUpsertRegionPolicyBody {
    #[serde(default)]
    pub platform_wide: bool,
    #[serde(default)]
    pub country_code: Option<String>,
    pub data_location: String,
    pub processing_location: String,
    #[serde(default = "default_residency_constraint")]
    pub residency_constraint: String,
    pub transfer_status: String,
    #[serde(default)]
    pub subprocessor_category: Option<String>,
    #[serde(default)]
    pub legal_basis_ref: Option<String>,
    #[serde(default)]
    pub owner_authorization_ref: Option<String>,
    #[serde(default)]
    pub specialist_clearance_ref: Option<String>,
}

fn default_residency_constraint() -> String {
    "none_configured".to_string()
}

#[derive(Debug, Deserialize)]
pub(crate) struct StorefrontCreateDsarBody {
    pub request_type: String,
    pub email: String,
    #[serde(default)]
    pub idempotency_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct StorefrontUpdatePreferenceBody {
    pub consent_type: String,
    pub granted: bool,
    #[serde(default = "default_lawful_basis")]
    pub lawful_basis: String,
    #[serde(default = "default_comm_class")]
    pub communication_class: String,
    #[serde(default = "default_policy_version")]
    pub policy_version: String,
}

fn default_lawful_basis() -> String {
    "consent".to_string()
}

fn default_comm_class() -> String {
    "optional_marketing".to_string()
}

fn default_policy_version() -> String {
    PRIVACY_POLICY_VERSION.to_string()
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// `GET /api/v1/admin/privacy/inventory`
pub(crate) async fn handle_admin_privacy_inventory(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let _scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CustomersRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let entries = global_data_inventory();
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "policy_version": PRIVACY_POLICY_VERSION,
            "schema_version": 15,
            "responsibility_boundary_note": "FERQORA provides technical privacy controls only; legal controller/processor roles require qualified counsel review per deployment and jurisdiction.",
            "active_data_residency_regions": 0,
            "countries_marked_supported": 0,
            "entries": entries,
        })),
    ))
}

/// `GET /api/v1/admin/privacy/dsar`
pub(crate) async fn handle_admin_list_dsar(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(query): Query<PrivacyListQuery>,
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

    let items = PgPrivacyGovernanceRepository::list_dsar_requests(
        &state.pool,
        scope,
        query.limit.unwrap_or(50),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

/// `POST /api/v1/admin/privacy/dsar`
pub(crate) async fn handle_admin_create_dsar(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<AdminCreateDsarBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "DSAR request creation")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CustomersManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let request_type = DsarRequestType::from_str(&body.request_type)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let subject_type = DataSubjectType::from_str(&body.subject_type)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idempotency_key = body
        .idempotency_key
        .or_else(|| header_str(&headers, "idempotency-key").map(ToString::to_string))
        .unwrap_or_else(|| format!("admin-dsar-{}", Uuid::new_v4()));
    let actor = staff_user_id(&principal);

    let result = PgPrivacyGovernanceRepository::create_dsar_request(
        &state.pool,
        scope,
        CreateDsarRequestInput {
            request_type,
            subject_type,
            subject_email: body.subject_email,
            subject_customer_id: body.subject_customer_id.map(CustomerId::from_uuid),
            requester_channel: "merchant_admin".to_string(),
            pre_verified_by_authenticated_session: body.pre_verified,
            idempotency_key,
            correlation_id: trace.correlation_id.as_uuid(),
            requested_by_actor_type: "staff".to_string(),
            requested_by_actor_id: Some(actor.to_string()),
        },
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let status = if result.replayed {
        StatusCode::OK
    } else {
        StatusCode::CREATED
    };
    Ok((status, Json(result)))
}

/// `GET /api/v1/admin/privacy/dsar/{dsar_id}`
pub(crate) async fn handle_admin_get_dsar(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(dsar_id): Path<Uuid>,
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

    let dsar = PgPrivacyGovernanceRepository::get_dsar_request(&state.pool, scope, dsar_id)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(dsar)))
}

/// `POST /api/v1/admin/privacy/dsar/{dsar_id}/verify`
pub(crate) async fn handle_admin_verify_dsar(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(dsar_id): Path<Uuid>,
    Json(body): Json<VerifyDsarBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "DSAR identity verification")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CustomersManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let actor = staff_user_id(&principal);
    let updated = PgPrivacyGovernanceRepository::verify_dsar_identity(
        &state.pool,
        scope,
        dsar_id,
        body.challenge_token.as_deref(),
        Some(actor),
        trace.correlation_id.as_uuid(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(updated)))
}

/// `POST /api/v1/admin/privacy/dsar/{dsar_id}/export`
pub(crate) async fn handle_admin_generate_dsar_export(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(dsar_id): Path<Uuid>,
    Json(body): Json<GenerateExportBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "DSAR export generation")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CustomersManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let format = PrivacyExportFormat::from_str(&body.format)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let actor = staff_user_id(&principal);

    let generated = PgPrivacyGovernanceRepository::generate_privacy_export(
        &state.pool,
        scope,
        dsar_id,
        format,
        body.ttl_seconds,
        state.config.master_key.expose_secret().as_bytes(),
        Some(actor),
        trace.correlation_id.as_uuid(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::CREATED, Json(generated)))
}

/// `GET /api/v1/admin/privacy/exports/{export_id}/download`
pub(crate) async fn handle_admin_download_privacy_export(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(export_id): Path<Uuid>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "DSAR export download")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CustomersManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let token = header_str(&headers, "x-ferqora-export-token").ok_or_else(|| {
        HttpAppError::from_domain(
            DomainError::Unauthorized {
                code: "MISSING_EXPORT_DOWNLOAD_TOKEN",
                message: "X-Ferqora-Export-Token header is required".to_string(),
            },
            trace.request_id,
        )
    })?;
    let actor = staff_user_id(&principal);

    let dl = PgPrivacyGovernanceRepository::download_privacy_export(
        &state.pool,
        scope,
        export_id,
        token,
        state.config.master_key.expose_secret().as_bytes(),
        "staff",
        Some(&actor.to_string()),
        trace.correlation_id.as_uuid(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(dl.content_type),
    );
    if let Ok(val) = HeaderValue::from_str(&dl.artifact.payload_sha256) {
        resp_headers.insert("x-ferqora-export-sha256", val);
    }
    resp_headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );

    Ok((StatusCode::OK, resp_headers, dl.payload_bytes))
}

/// `POST /api/v1/admin/privacy/dsar/{dsar_id}/rectify`
pub(crate) async fn handle_admin_rectify_dsar(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(dsar_id): Path<Uuid>,
    Json(body): Json<RectifyCustomerInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "DSAR customer rectification")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CustomersManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let actor = staff_user_id(&principal);
    let updated = PgPrivacyGovernanceRepository::execute_dsar_rectification(
        &state.pool,
        scope,
        dsar_id,
        body,
        actor,
        trace.correlation_id.as_uuid(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(updated)))
}

/// `POST /api/v1/admin/privacy/dsar/{dsar_id}/erase`
pub(crate) async fn handle_admin_erase_dsar(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(dsar_id): Path<Uuid>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "DSAR erasure execution")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CustomersManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let actor = staff_user_id(&principal);
    let result = PgPrivacyGovernanceRepository::execute_dsar_erasure(
        &state.pool,
        scope,
        dsar_id,
        actor,
        trace.correlation_id.as_uuid(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(result)))
}

/// `POST /api/v1/admin/privacy/tombstones/reapply`
pub(crate) async fn handle_admin_reapply_tombstones(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(
        &headers,
        trace.request_id,
        "Erasure tombstone re-application",
    )?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let actor = staff_user_id(&principal);
    let summary = PgPrivacyGovernanceRepository::reapply_erasure_tombstones(
        &state.pool,
        scope,
        Some(actor),
        trace.correlation_id.as_uuid(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(summary)))
}

/// `GET /api/v1/admin/privacy/retention-policies`
pub(crate) async fn handle_admin_list_retention_policies(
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

    let policies = PgPrivacyGovernanceRepository::list_retention_policies(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "default_destructive_policies_seeded": 0,
            "unknown_policy_behavior": "RETENTION_POLICY_CONFIGURATION_REQUIRED",
            "policies": policies,
        })),
    ))
}

/// `PUT /api/v1/admin/privacy/retention-policies`
pub(crate) async fn handle_admin_upsert_retention_policy(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<AdminUpsertRetentionPolicyBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Retention policy update")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let data_category = PrivacyDataCategory::from_str(&body.data_category)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let ownership = TenantOwnership::from_str(&body.ownership)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let action = RetentionAction::from_str(&body.action)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let actor = staff_user_id(&principal);

    let saved = PgPrivacyGovernanceRepository::upsert_retention_policy(
        &state.pool,
        scope,
        UpsertRetentionPolicyInput {
            platform_wide: body.platform_wide,
            data_category,
            record_type: body.record_type,
            purpose: body.purpose,
            ownership,
            policy_reference: body.policy_reference,
            start_event: body.start_event,
            retention_days: body.retention_days,
            action,
            active: body.active,
            effective_from: body.effective_from,
            effective_until: body.effective_until,
        },
        actor,
        trace.correlation_id.as_uuid(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(saved)))
}

/// `POST /api/v1/admin/privacy/retention-policies/evaluate`
pub(crate) async fn handle_admin_evaluate_retention_policy(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<EvaluateRetentionBody>,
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

    let category = PrivacyDataCategory::from_str(&body.data_category)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let result = PgPrivacyGovernanceRepository::evaluate_store_retention(
        &state.pool,
        scope,
        category,
        &body.record_type,
        &body.purpose,
        body.event_occurred_at,
        body.subject_customer_id,
        body.order_id,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(result)))
}

/// `GET /api/v1/admin/privacy/legal-holds`
pub(crate) async fn handle_admin_list_legal_holds(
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

    let holds = PgPrivacyGovernanceRepository::list_legal_holds(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(serde_json::json!({ "items": holds }))))
}

/// `POST /api/v1/admin/privacy/legal-holds`
pub(crate) async fn handle_admin_create_legal_hold(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateLegalHoldInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Legal hold placement")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CustomersManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let actor = staff_user_id(&principal);
    let hold = PgPrivacyGovernanceRepository::create_legal_hold(
        &state.pool,
        scope,
        body,
        actor,
        trace.correlation_id.as_uuid(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::CREATED, Json(hold)))
}

/// `POST /api/v1/admin/privacy/legal-holds/{hold_id}/release`
pub(crate) async fn handle_admin_release_legal_hold(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(hold_id): Path<Uuid>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Legal hold release")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CustomersManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let actor = staff_user_id(&principal);
    let hold = PgPrivacyGovernanceRepository::release_legal_hold(
        &state.pool,
        scope,
        hold_id,
        actor,
        trace.correlation_id.as_uuid(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(hold)))
}

/// `GET /api/v1/admin/privacy/regions`
pub(crate) async fn handle_admin_list_privacy_regions(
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

    let regions = PgPrivacyGovernanceRepository::list_data_region_policies(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let active_approved = regions
        .iter()
        .filter(|r| r.transfer_status == DataTransferStatus::Approved)
        .count();

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "active_data_residency_regions": active_approved,
            "items": regions,
        })),
    ))
}

/// `PUT /api/v1/admin/privacy/regions/{region_code}`
pub(crate) async fn handle_admin_upsert_privacy_region(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(region_code): Path<String>,
    Json(body): Json<AdminUpsertRegionPolicyBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Data residency region update")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let residency_constraint = ResidencyConstraint::from_str(&body.residency_constraint)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let transfer_status = DataTransferStatus::from_str(&body.transfer_status)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let actor = staff_user_id(&principal);

    let saved = PgPrivacyGovernanceRepository::upsert_data_region_policy(
        &state.pool,
        scope,
        UpsertDataRegionPolicyInput {
            platform_wide: body.platform_wide,
            region_code,
            country_code: body.country_code,
            data_location: body.data_location,
            processing_location: body.processing_location,
            residency_constraint,
            transfer_status,
            subprocessor_category: body.subprocessor_category,
            legal_basis_ref: body.legal_basis_ref,
            owner_authorization_ref: body.owner_authorization_ref,
            specialist_clearance_ref: body.specialist_clearance_ref,
        },
        actor,
        trace.correlation_id.as_uuid(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(saved)))
}

/// `GET /api/v1/admin/privacy/audits`
pub(crate) async fn handle_admin_list_privacy_audits(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(query): Query<PrivacyListQuery>,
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

    let audits = PgPrivacyGovernanceRepository::list_privacy_audits(
        &state.pool,
        scope,
        query.limit.unwrap_or(100),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": audits }))))
}

// =============================================================================
// STOREFRONT CUSTOMER / GUEST PRIVACY PORTAL HANDLERS
// =============================================================================

/// `POST /api/v1/storefront/privacy/dsar`
/// Anti-enumeration intake: identical response shape whether or not an account exists.
pub(crate) async fn handle_storefront_create_dsar(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<StorefrontCreateDsarBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = principal.store_scope();

    let request_type = DsarRequestType::from_str(&body.request_type)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idempotency_key = body
        .idempotency_key
        .or_else(|| header_str(&headers, "idempotency-key").map(ToString::to_string))
        .unwrap_or_else(|| format!("sf-dsar-{}", Uuid::new_v4()));

    let res = PgPrivacyGovernanceRepository::create_dsar_request(
        &state.pool,
        scope,
        CreateDsarRequestInput {
            request_type,
            subject_type: DataSubjectType::Customer,
            subject_email: body.email,
            subject_customer_id: None,
            requester_channel: "storefront_customer".to_string(),
            pre_verified_by_authenticated_session: false,
            idempotency_key,
            correlation_id: trace.correlation_id.as_uuid(),
            requested_by_actor_type: "storefront_subject".to_string(),
            requested_by_actor_id: None,
        },
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    // Anti-enumeration: never expose subject_customer_id or whether email matched an account!
    let mut payload = serde_json::json!({
        "dsar_id": res.dsar.id,
        "request_type": res.dsar.request_type.as_str(),
        "status": res.dsar.status.as_str(),
        "verification_required": res.dsar.verification_status != "verified",
        "replayed": res.replayed,
        "message": "Your privacy request has been received. If matching records exist for this store, identity verification is required before fulfillment."
    });
    if state.config.env != AppEnvironment::Production {
        if let Some(tok) = res.verification_challenge_token {
            payload["verification_challenge_token"] = serde_json::Value::String(tok);
        }
    }

    Ok((StatusCode::ACCEPTED, Json(payload)))
}

/// `GET /api/v1/storefront/privacy/dsar/{dsar_id}`
/// Requires `X-Ferqora-Customer-Email` matching the DSAR subject hash in store scope.
pub(crate) async fn handle_storefront_get_dsar(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(dsar_id): Path<Uuid>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = principal.store_scope();

    let email = header_str(&headers, "x-ferqora-customer-email").ok_or_else(|| {
        HttpAppError::from_domain(
            DomainError::Unauthorized {
                code: "CUSTOMER_IDENTITY_HEADER_REQUIRED",
                message: "X-Ferqora-Customer-Email header is required".to_string(),
            },
            trace.request_id,
        )
    })?;
    let dsar = PgPrivacyGovernanceRepository::get_dsar_request(&state.pool, scope, dsar_id)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    if normalize_and_hash_email(email) != dsar.subject_email_sha256 {
        // Anti-enumeration & cross-customer isolation: return identical 404
        return Err(HttpAppError::from_domain(
            DomainError::NotFound {
                code: "DSAR_NOT_FOUND",
                message: format!("DSAR request {dsar_id} not found in store scope"),
            },
            trace.request_id,
        ));
    }

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "dsar_id": dsar.id,
            "request_type": dsar.request_type.as_str(),
            "status": dsar.status.as_str(),
            "verification_status": dsar.verification_status,
            "reason_code": dsar.reason_code,
            "resolution_summary": dsar.resolution_summary,
            "external_dependencies": dsar.external_dependencies_json,
            "created_at": dsar.created_at,
            "updated_at": dsar.updated_at,
            "completed_at": dsar.completed_at,
        })),
    ))
}

/// `POST /api/v1/storefront/privacy/dsar/{dsar_id}/verify`
pub(crate) async fn handle_storefront_verify_dsar(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(dsar_id): Path<Uuid>,
    Json(body): Json<VerifyDsarBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = principal.store_scope();

    let token = body.challenge_token.as_deref().ok_or_else(|| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "CHALLENGE_TOKEN_REQUIRED",
                message: "challenge_token is required".to_string(),
            },
            trace.request_id,
        )
    })?;

    let updated = PgPrivacyGovernanceRepository::verify_dsar_identity(
        &state.pool,
        scope,
        dsar_id,
        Some(token),
        None,
        trace.correlation_id.as_uuid(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "dsar_id": updated.id,
            "status": updated.status.as_str(),
            "verification_status": updated.verification_status,
            "verified_at": updated.verified_at,
        })),
    ))
}

/// `GET /api/v1/storefront/privacy/exports/{export_id}/download`
pub(crate) async fn handle_storefront_download_export(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(export_id): Path<Uuid>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = principal.store_scope();

    let token = header_str(&headers, "x-ferqora-export-token").ok_or_else(|| {
        HttpAppError::from_domain(
            DomainError::Unauthorized {
                code: "MISSING_EXPORT_DOWNLOAD_TOKEN",
                message: "X-Ferqora-Export-Token header is required".to_string(),
            },
            trace.request_id,
        )
    })?;

    let dl = PgPrivacyGovernanceRepository::download_privacy_export(
        &state.pool,
        scope,
        export_id,
        token,
        state.config.master_key.expose_secret().as_bytes(),
        "customer",
        None,
        trace.correlation_id.as_uuid(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(dl.content_type),
    );
    if let Ok(val) = HeaderValue::from_str(&dl.artifact.payload_sha256) {
        resp_headers.insert("x-ferqora-export-sha256", val);
    }
    resp_headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );

    Ok((StatusCode::OK, resp_headers, dl.payload_bytes))
}

async fn resolve_verified_storefront_customer(
    pool: &sqlx::PgPool,
    store_id: Uuid,
    headers: &HeaderMap,
) -> Result<CustomerId, DomainError> {
    let cid_str =
        header_str(headers, "x-ferqora-customer-id").ok_or_else(|| DomainError::Unauthorized {
            code: "CUSTOMER_IDENTITY_HEADER_REQUIRED",
            message: "X-Ferqora-Customer-Id and X-Ferqora-Customer-Email headers are required"
                .to_string(),
        })?;
    let email = header_str(headers, "x-ferqora-customer-email").ok_or_else(|| {
        DomainError::Unauthorized {
            code: "CUSTOMER_IDENTITY_HEADER_REQUIRED",
            message: "X-Ferqora-Customer-Id and X-Ferqora-Customer-Email headers are required"
                .to_string(),
        }
    })?;
    let cid = Uuid::parse_str(cid_str).map_err(|_| DomainError::Validation {
        code: "INVALID_CUSTOMER_ID",
        message: "Invalid X-Ferqora-Customer-Id UUID".to_string(),
    })?;

    let matched: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM customers WHERE store_id = $1 AND id = $2 AND lower(trim(email)) = lower(trim($3))",
    )
    .bind(store_id)
    .bind(cid)
    .bind(email)
    .fetch_optional(pool)
    .await?;

    matched
        .map(|(id,)| CustomerId::from_uuid(id))
        .ok_or_else(|| DomainError::Forbidden {
            code: "CUSTOMER_PREFERENCE_ACCESS_DENIED",
            message: "Customer identity verification failed for preference access".to_string(),
        })
}

/// `GET /api/v1/storefront/privacy/preferences`
pub(crate) async fn handle_storefront_get_preferences(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = principal.store_scope();

    let customer_id =
        resolve_verified_storefront_customer(&state.pool, scope.store_id().as_uuid(), &headers)
            .await
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let prefs = PgPrivacyGovernanceRepository::effective_customer_preferences(
        &state.pool,
        scope,
        customer_id,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(prefs)))
}

/// `PUT /api/v1/storefront/privacy/preferences`
pub(crate) async fn handle_storefront_update_preferences(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<StorefrontUpdatePreferenceBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = principal.store_scope();

    let customer_id =
        resolve_verified_storefront_customer(&state.pool, scope.store_id().as_uuid(), &headers)
            .await
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let lawful_basis = LawfulBasis::from_str(&body.lawful_basis)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let comm_class = CommunicationClass::from_str(&body.communication_class)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let _recorded = PgPrivacyGovernanceRepository::record_customer_consent(
        &state.pool,
        scope,
        RecordConsentInput {
            customer_id,
            consent_type: body.consent_type,
            granted: body.granted,
            lawful_basis,
            communication_class: comm_class,
            policy_version: body.policy_version,
            source: "storefront_privacy_portal".to_string(),
            ip_hash: None,
            collection_context_json: serde_json::json!({
                "pre_checked_marketing_forbidden": true
            }),
        },
        trace.correlation_id.as_uuid(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let prefs = PgPrivacyGovernanceRepository::effective_customer_preferences(
        &state.pool,
        scope,
        customer_id,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(prefs)))
}
