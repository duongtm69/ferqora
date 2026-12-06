//! Strictly Read-Only Global Market Readiness HTTP Handlers (`apps/api/src/readiness_handlers.rs`).
//!
//! Security, RBAC & Non-Activation Invariants (`P5-12G-03`):
//! - STRICTLY `GET`-ONLY: zero mutation endpoints, zero hidden DB writes, zero audit inserts on GET.
//! - Every database query runs inside `SET TRANSACTION READ ONLY` via `GlobalReadinessAggregationService`.
//! - Platform Governance Data (`overview`, `approvals`, platform-scoped `countries/{code}`, `matrix`,
//!   `evidence`, `audits`) requires FERQORA's existing highest platform governance authority:
//!   active MFA-verified `StaffSession` + `PermissionScope::AuditRead` + `PermissionScope::StoreManage`
//!   + `users.is_platform_admin = true`. Zero existing role permissions are widened.
//! - `StoreMarket` scoped views (`?scope=store_market`) strictly derive `store_id` from the
//!   authenticated principal (`principal.store_id()`); any client-supplied `store_id` mismatch is
//!   rejected immediately with `403 CROSS_TENANT_ACCESS_DENIED` without probing store existence.
//! - Release Governance Posture (`has_server_side_branch_protection`, `has_server_side_env_protection`,
//!   `release_workflow_quarantined`) is NEVER accepted from HTTP query parameters or headers and is
//!   derived strictly server-side (fail-closed when unverified).

use axum::{
    extract::{Extension, Path, Query, State},
    http::{HeaderMap, StatusCode, Uri},
    response::IntoResponse,
    Json,
};
use chrono::{DateTime, Utc};
use ferqora_foundation::{
    CountryCode, DomainError, FulfillmentMode, PaymentRailMode, ProductKind, StoreId,
};
use ferqora_identity::{PermissionScope, PrincipalContext, RbacPolicyEnforcer};
use ferqora_observability::RequestTraceContext;
use serde::Deserialize;
use uuid::Uuid;

use crate::{
    extract_staff_principal,
    readiness_service::{
        parse_evidence_classification, parse_evidence_kind, parse_evidence_status,
        parse_owner_approval_status, parse_readiness_audit_event_kind, parse_readiness_domain_id,
        parse_readiness_scope_filter, parse_readiness_status, parse_release_action,
        validate_auth_id, validate_subdivision_format, GlobalReadinessAggregationService,
        ReadinessApiScopeFilter, ReadinessAuditsFilter, ReadinessCountryDetailOptions,
        ReadinessEvidenceFilter, ReadinessMatrixFilter, ReadinessOwnerApprovalsFilter,
        READINESS_LIST_MAX_LIMIT, READINESS_MATRIX_MAX_LIMIT,
    },
    staff_user_id, ApiAppState, HttpAppError,
};

const FORBIDDEN_POSTURE_QUERY_KEYS: [&str; 6] = [
    "has_server_side_branch_protection",
    "has_server_side_env_protection",
    "release_workflow_quarantined",
    "commercial_authorization_granted",
    "bypass_gates",
    "override_release_posture",
];

fn reject_forbidden_client_posture_params(
    uri: &Uri,
    request_id: ferqora_foundation::RequestId,
) -> Result<(), HttpAppError> {
    if let Some(raw_q) = uri.query() {
        for pair in raw_q.split('&') {
            if let Some(raw_key) = pair.split('=').next() {
                let key = raw_key.trim().to_ascii_lowercase();
                if FORBIDDEN_POSTURE_QUERY_KEYS.contains(&key.as_str()) {
                    return Err(HttpAppError::from_domain(
                        DomainError::Validation {
                            code: "CLIENT_SUPPLIED_POSTURE_FORBIDDEN",
                            message: "Release governance posture and authorization flags are server-derived and cannot be supplied by clients".to_string(),
                        },
                        request_id,
                    ));
                }
            }
        }
    }
    Ok(())
}

async fn require_platform_governance_reader(
    state: &ApiAppState,
    headers: &HeaderMap,
    request_id: ferqora_foundation::RequestId,
) -> Result<PrincipalContext, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, request_id))?;

    RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::AuditRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, request_id))?;

    let has_store_manage = match &principal {
        PrincipalContext::StaffSession { permissions, .. } => {
            permissions.contains(&PermissionScope::StoreManage)
        }
        _ => false,
    };

    if !has_store_manage {
        return Err(HttpAppError::from_domain(
            DomainError::Forbidden {
                code: "PLATFORM_GOVERNANCE_READ_REQUIRED",
                message: "Platform-level governance read authority is required for this readiness resource".to_string(),
            },
            request_id,
        ));
    }

    let user_id = staff_user_id(&principal);
    let is_platform_admin =
        GlobalReadinessAggregationService::is_active_platform_admin(&state.pool, user_id)
            .await
            .map_err(|e| HttpAppError::from_domain(e, request_id))?;

    if !is_platform_admin {
        return Err(HttpAppError::from_domain(
            DomainError::Forbidden {
                code: "PLATFORM_GOVERNANCE_READ_REQUIRED",
                message: "Platform-level governance read authority is required for this readiness resource".to_string(),
            },
            request_id,
        ));
    }

    Ok(principal)
}

async fn require_store_market_reader(
    state: &ApiAppState,
    headers: &HeaderMap,
    required_scope: PermissionScope,
    requested_store_id: Option<&str>,
    request_id: ferqora_foundation::RequestId,
) -> Result<StoreId, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, request_id))?;

    RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        required_scope,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, request_id))?;

    let authorized_store_id = principal.store_id();
    if let Some(raw_store_id) = requested_store_id {
        let trimmed = raw_store_id.trim();
        let parsed = Uuid::parse_str(trimmed).map_err(|_| {
            HttpAppError::from_domain(
                DomainError::Validation {
                    code: "INVALID_STORE_ID",
                    message: "store_id must be a valid UUID".to_string(),
                },
                request_id,
            )
        })?;
        if parsed != authorized_store_id.as_uuid() {
            return Err(HttpAppError::from_domain(
                DomainError::Forbidden {
                    code: "CROSS_TENANT_ACCESS_DENIED",
                    message: "Access denied for requested store scope".to_string(),
                },
                request_id,
            ));
        }
    }

    Ok(authorized_store_id)
}

fn parse_pagination(
    raw_page: Option<&str>,
    raw_limit: Option<&str>,
    default_limit: u32,
    max_limit: u32,
) -> Result<(u32, u32), DomainError> {
    let page = match raw_page {
        Some(raw) => {
            let parsed = raw
                .trim()
                .parse::<u32>()
                .map_err(|_| DomainError::Validation {
                    code: "INVALID_PAGINATION",
                    message: "page must be a positive integer >= 1".to_string(),
                })?;
            if parsed < 1 {
                return Err(DomainError::Validation {
                    code: "INVALID_PAGINATION",
                    message: "page must be >= 1".to_string(),
                });
            }
            parsed
        }
        None => 1,
    };

    let limit = match raw_limit {
        Some(raw) => {
            let parsed = raw
                .trim()
                .parse::<u32>()
                .map_err(|_| DomainError::Validation {
                    code: "INVALID_PAGINATION",
                    message: format!("limit must be an integer between 1 and {max_limit}"),
                })?;
            if parsed < 1 || parsed > max_limit {
                return Err(DomainError::Validation {
                    code: "INVALID_PAGINATION",
                    message: format!("limit must be between 1 and {max_limit}"),
                });
            }
            parsed
        }
        None => default_limit,
    };

    Ok((page, limit))
}

fn parse_fulfillment_mode(raw: Option<&str>) -> Result<FulfillmentMode, DomainError> {
    match raw.map(str::trim) {
        None | Some("") | Some("physical") => Ok(FulfillmentMode::Physical),
        Some("mixed") => Ok(FulfillmentMode::Mixed),
        Some("digital_only") => Ok(FulfillmentMode::DigitalOnly),
        Some(other) => Err(DomainError::Validation {
            code: "INVALID_FULFILLMENT_MODE",
            message: format!(
                "Invalid fulfillment_mode '{other}'; expected physical, mixed, or digital_only"
            ),
        }),
    }
}

fn parse_payment_rail_mode(raw: Option<&str>) -> Result<PaymentRailMode, DomainError> {
    match raw.map(str::trim) {
        None | Some("") | Some("online_card_or_apm") => Ok(PaymentRailMode::OnlineCardOrApm),
        Some("manual_offline_only") => Ok(PaymentRailMode::ManualOfflineOnly),
        Some(other) => Err(DomainError::Validation {
            code: "INVALID_PAYMENT_RAIL_MODE",
            message: format!(
                "Invalid payment_rail_mode '{other}'; expected online_card_or_apm or manual_offline_only"
            ),
        }),
    }
}

fn parse_product_kind(raw: Option<&str>) -> Result<ProductKind, DomainError> {
    match raw.map(str::trim) {
        None | Some("") => Ok(ProductKind::Physical),
        Some(other) => ProductKind::parse(other),
    }
}

fn parse_rfc3339_param(name: &str, raw: &str) -> Result<DateTime<Utc>, DomainError> {
    DateTime::parse_from_rfc3339(raw.trim())
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| DomainError::Validation {
            code: "INVALID_TIMESTAMP",
            message: format!("{name} must be a valid RFC 3339 UTC timestamp"),
        })
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ReadinessOverviewQuery {
    #[serde(default)]
    pub release_action: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ReadinessCountryQuery {
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub subdivision: Option<String>,
    #[serde(default)]
    pub store_id: Option<String>,
    #[serde(default)]
    pub fulfillment_mode: Option<String>,
    #[serde(default)]
    pub payment_rail_mode: Option<String>,
    #[serde(default)]
    pub product_kind: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ReadinessMatrixQuery {
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub store_id: Option<String>,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub domain_id: Option<String>,
    #[serde(default)]
    pub fulfillment_mode: Option<String>,
    #[serde(default)]
    pub payment_rail_mode: Option<String>,
    #[serde(default)]
    pub product_kind: Option<String>,
    #[serde(default)]
    pub page: Option<String>,
    #[serde(default)]
    pub limit: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ReadinessEvidenceQuery {
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub domain_id: Option<String>,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub store_id: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub evidence_kind: Option<String>,
    #[serde(default)]
    pub classification: Option<String>,
    #[serde(default)]
    pub page: Option<String>,
    #[serde(default)]
    pub limit: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ReadinessApprovalsQuery {
    #[serde(default)]
    pub decision_id: Option<String>,
    #[serde(default)]
    pub auth_id: Option<String>,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub scope_code: Option<String>,
    #[serde(default)]
    pub page: Option<String>,
    #[serde(default)]
    pub limit: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct ReadinessAuditsQuery {
    #[serde(default)]
    pub event_kind: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub country_code: Option<String>,
    #[serde(default)]
    pub store_id: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub page: Option<String>,
    #[serde(default)]
    pub limit: Option<String>,
}

/// `GET /api/v1/admin/readiness/overview`
pub(crate) async fn handle_admin_get_readiness_overview(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    uri: Uri,
    headers: HeaderMap,
    Query(params): Query<ReadinessOverviewQuery>,
) -> Result<impl IntoResponse, HttpAppError> {
    let _principal = require_platform_governance_reader(&state, &headers, trace.request_id).await?;
    reject_forbidden_client_posture_params(&uri, trace.request_id)?;

    let release_action_filter = match params.release_action.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            parse_release_action(raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        ),
        _ => None,
    };

    let overview = GlobalReadinessAggregationService::get_readiness_overview(
        &state.pool,
        release_action_filter,
        Utc::now(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(overview)))
}

/// `GET /api/v1/admin/readiness/countries/{country_code}`
pub(crate) async fn handle_admin_get_readiness_country(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    uri: Uri,
    headers: HeaderMap,
    Path(raw_country_code): Path<String>,
    Query(params): Query<ReadinessCountryQuery>,
) -> Result<impl IntoResponse, HttpAppError> {
    reject_forbidden_client_posture_params(&uri, trace.request_id)?;

    let scope = match params.scope.as_deref() {
        Some(raw) if !raw.trim().is_empty() => parse_readiness_scope_filter(raw)
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        _ => ReadinessApiScopeFilter::PlatformCountry,
    };

    let (authorized_store_id, include_owner_approvals) = match scope {
        ReadinessApiScopeFilter::PlatformCountry => {
            let _principal =
                require_platform_governance_reader(&state, &headers, trace.request_id).await?;
            if params.store_id.is_some() {
                return Err(HttpAppError::from_domain(
                    DomainError::Validation {
                        code: "INVALID_SCOPE_FILTER",
                        message: "store_id filter is only permitted with scope=store_market"
                            .to_string(),
                    },
                    trace.request_id,
                ));
            }
            (None, true)
        }
        ReadinessApiScopeFilter::StoreMarket => {
            let store_id = require_store_market_reader(
                &state,
                &headers,
                PermissionScope::StoreRead,
                params.store_id.as_deref(),
                trace.request_id,
            )
            .await?;
            (Some(store_id), false)
        }
        ReadinessApiScopeFilter::PlatformReleaseGovernance => {
            let _principal =
                require_platform_governance_reader(&state, &headers, trace.request_id).await?;
            return Err(HttpAppError::from_domain(
                DomainError::Validation {
                    code: "INVALID_SCOPE_FILTER",
                    message: "Country detail endpoint only supports scope=platform_country or scope=store_market".to_string(),
                },
                trace.request_id,
            ));
        }
    };

    let canonical_cc = CountryCode::parse_canonical(&raw_country_code)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let subdivision = match params.subdivision.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            validate_subdivision_format(raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        ),
        _ => None,
    };

    let fulfillment_mode = parse_fulfillment_mode(params.fulfillment_mode.as_deref())
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let payment_rail_mode = parse_payment_rail_mode(params.payment_rail_mode.as_deref())
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let product_kind = parse_product_kind(params.product_kind.as_deref())
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let detail = GlobalReadinessAggregationService::get_readiness_country_detail(
        &state.pool,
        &ReadinessCountryDetailOptions {
            country_code: canonical_cc.as_str().to_string(),
            subdivision_code: subdivision,
            scope,
            authorized_store_id,
            include_owner_approvals,
            fulfillment_mode,
            payment_rail_mode,
            product_kind,
        },
        Utc::now(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(detail)))
}

/// `GET /api/v1/admin/readiness/matrix`
pub(crate) async fn handle_admin_list_readiness_matrix(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    uri: Uri,
    headers: HeaderMap,
    Query(params): Query<ReadinessMatrixQuery>,
) -> Result<impl IntoResponse, HttpAppError> {
    reject_forbidden_client_posture_params(&uri, trace.request_id)?;

    let scope = match params.scope.as_deref() {
        Some(raw) if !raw.trim().is_empty() => parse_readiness_scope_filter(raw)
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        _ => ReadinessApiScopeFilter::PlatformCountry,
    };

    let authorized_store_id = match scope {
        ReadinessApiScopeFilter::PlatformCountry => {
            let _principal =
                require_platform_governance_reader(&state, &headers, trace.request_id).await?;
            if params.store_id.is_some() {
                return Err(HttpAppError::from_domain(
                    DomainError::Validation {
                        code: "INVALID_SCOPE_FILTER",
                        message: "store_id filter is only permitted with scope=store_market"
                            .to_string(),
                    },
                    trace.request_id,
                ));
            }
            None
        }
        ReadinessApiScopeFilter::StoreMarket => Some(
            require_store_market_reader(
                &state,
                &headers,
                PermissionScope::StoreRead,
                params.store_id.as_deref(),
                trace.request_id,
            )
            .await?,
        ),
        ReadinessApiScopeFilter::PlatformReleaseGovernance => {
            let _principal =
                require_platform_governance_reader(&state, &headers, trace.request_id).await?;
            return Err(HttpAppError::from_domain(
                DomainError::Validation {
                    code: "INVALID_SCOPE_FILTER",
                    message:
                        "Matrix endpoint only supports scope=platform_country or scope=store_market"
                            .to_string(),
                },
                trace.request_id,
            ));
        }
    };

    let country_code = match params.country_code.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            CountryCode::parse_canonical(raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
                .as_str()
                .to_string(),
        ),
        _ => None,
    };

    let status = match params.status.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            parse_readiness_status(raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        ),
        _ => None,
    };

    let domain = match params.domain_id.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            parse_readiness_domain_id(raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        ),
        _ => None,
    };

    let fulfillment_mode = parse_fulfillment_mode(params.fulfillment_mode.as_deref())
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let payment_rail_mode = parse_payment_rail_mode(params.payment_rail_mode.as_deref())
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let product_kind = parse_product_kind(params.product_kind.as_deref())
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let (page, limit) = parse_pagination(
        params.page.as_deref(),
        params.limit.as_deref(),
        20,
        READINESS_MATRIX_MAX_LIMIT,
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let matrix = GlobalReadinessAggregationService::list_readiness_matrix(
        &state.pool,
        &ReadinessMatrixFilter {
            scope,
            authorized_store_id,
            country_code,
            status,
            domain,
            fulfillment_mode,
            payment_rail_mode,
            product_kind,
            page,
            limit,
        },
        Utc::now(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(matrix)))
}

/// `GET /api/v1/admin/readiness/evidence`
pub(crate) async fn handle_admin_list_readiness_evidence(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    uri: Uri,
    headers: HeaderMap,
    Query(params): Query<ReadinessEvidenceQuery>,
) -> Result<impl IntoResponse, HttpAppError> {
    reject_forbidden_client_posture_params(&uri, trace.request_id)?;

    let scope = match params.scope.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            parse_readiness_scope_filter(raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        ),
        _ => None,
    };

    let authorized_store_id = match scope {
        Some(ReadinessApiScopeFilter::StoreMarket) => Some(
            require_store_market_reader(
                &state,
                &headers,
                PermissionScope::StoreRead,
                params.store_id.as_deref(),
                trace.request_id,
            )
            .await?,
        ),
        _ => {
            let _principal =
                require_platform_governance_reader(&state, &headers, trace.request_id).await?;
            if params.store_id.is_some() {
                return Err(HttpAppError::from_domain(
                    DomainError::Validation {
                        code: "INVALID_SCOPE_FILTER",
                        message: "store_id filter is only permitted with scope=store_market"
                            .to_string(),
                    },
                    trace.request_id,
                ));
            }
            None
        }
    };

    let domain = match params.domain_id.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            parse_readiness_domain_id(raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        ),
        _ => None,
    };

    let country_code = match params.country_code.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            CountryCode::parse_canonical(raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
                .as_str()
                .to_string(),
        ),
        _ => None,
    };

    let status = match params.status.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            parse_evidence_status(raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        ),
        _ => None,
    };

    let evidence_kind = match params.evidence_kind.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            parse_evidence_kind(raw).map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        ),
        _ => None,
    };

    let classification = match params.classification.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            parse_evidence_classification(raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        ),
        _ => None,
    };

    let (page, limit) = parse_pagination(
        params.page.as_deref(),
        params.limit.as_deref(),
        25,
        READINESS_LIST_MAX_LIMIT,
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let evidence = GlobalReadinessAggregationService::list_readiness_evidence(
        &state.pool,
        &ReadinessEvidenceFilter {
            scope,
            authorized_store_id,
            domain_id: domain.map(|d| d.domain_id().to_string()),
            country_code,
            status,
            evidence_kind,
            classification,
            page,
            limit,
        },
        Utc::now(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(evidence)))
}

/// `GET /api/v1/admin/readiness/approvals`
pub(crate) async fn handle_admin_list_readiness_approvals(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    uri: Uri,
    headers: HeaderMap,
    Query(params): Query<ReadinessApprovalsQuery>,
) -> Result<impl IntoResponse, HttpAppError> {
    let _principal = require_platform_governance_reader(&state, &headers, trace.request_id).await?;
    reject_forbidden_client_posture_params(&uri, trace.request_id)?;

    let decision_id = match params.decision_id.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim();
            if trimmed.len() > 32
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(HttpAppError::from_domain(
                    DomainError::Validation {
                        code: "INVALID_DECISION_ID",
                        message: "decision_id must be 1..=32 ASCII alphanumeric/hyphen/underscore characters".to_string(),
                    },
                    trace.request_id,
                ));
            }
            Some(trimmed.to_string())
        }
        _ => None,
    };

    let auth_id = match params.auth_id.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            validate_auth_id(raw).map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        ),
        _ => None,
    };

    let country_code = match params.country_code.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            CountryCode::parse_canonical(raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
                .as_str()
                .to_string(),
        ),
        _ => None,
    };

    let status = match params.status.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            parse_owner_approval_status(raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        ),
        _ => None,
    };

    let scope_code = match params.scope_code.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim();
            if trimmed.len() > 100
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(HttpAppError::from_domain(
                    DomainError::Validation {
                        code: "INVALID_SCOPE_CODE",
                        message: "scope_code must be 1..=100 ASCII identifier characters"
                            .to_string(),
                    },
                    trace.request_id,
                ));
            }
            Some(trimmed.to_string())
        }
        _ => None,
    };

    let (page, limit) = parse_pagination(
        params.page.as_deref(),
        params.limit.as_deref(),
        25,
        READINESS_LIST_MAX_LIMIT,
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let approvals = GlobalReadinessAggregationService::list_owner_approvals(
        &state.pool,
        &ReadinessOwnerApprovalsFilter {
            decision_id,
            auth_id,
            country_code,
            status,
            scope_code,
            page,
            limit,
        },
        Utc::now(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(approvals)))
}

/// `GET /api/v1/admin/readiness/audits`
pub(crate) async fn handle_admin_list_readiness_audits(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    uri: Uri,
    headers: HeaderMap,
    Query(params): Query<ReadinessAuditsQuery>,
) -> Result<impl IntoResponse, HttpAppError> {
    reject_forbidden_client_posture_params(&uri, trace.request_id)?;

    let scope = match params.scope.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            parse_readiness_scope_filter(raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        ),
        _ => None,
    };

    let authorized_store_id = match scope {
        Some(ReadinessApiScopeFilter::StoreMarket) => Some(
            require_store_market_reader(
                &state,
                &headers,
                PermissionScope::AuditRead,
                params.store_id.as_deref(),
                trace.request_id,
            )
            .await?,
        ),
        _ => {
            let _principal =
                require_platform_governance_reader(&state, &headers, trace.request_id).await?;
            if params.store_id.is_some() {
                return Err(HttpAppError::from_domain(
                    DomainError::Validation {
                        code: "INVALID_SCOPE_FILTER",
                        message: "store_id filter is only permitted with scope=store_market"
                            .to_string(),
                    },
                    trace.request_id,
                ));
            }
            None
        }
    };

    let event_kind = match params.event_kind.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            parse_readiness_audit_event_kind(raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        ),
        _ => None,
    };

    let country_code = match params.country_code.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            CountryCode::parse_canonical(raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
                .as_str()
                .to_string(),
        ),
        _ => None,
    };

    let from = match params.from.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            parse_rfc3339_param("from", raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        ),
        _ => None,
    };

    let to = match params.to.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(
            parse_rfc3339_param("to", raw)
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        ),
        _ => None,
    };

    if let (Some(f), Some(t)) = (from, to) {
        if f > t {
            return Err(HttpAppError::from_domain(
                DomainError::Validation {
                    code: "INVALID_TIME_RANGE",
                    message: "from timestamp must be less than or equal to to timestamp"
                        .to_string(),
                },
                trace.request_id,
            ));
        }
    }

    let (page, limit) = parse_pagination(
        params.page.as_deref(),
        params.limit.as_deref(),
        25,
        READINESS_LIST_MAX_LIMIT,
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let audits = GlobalReadinessAggregationService::list_readiness_audits(
        &state.pool,
        &ReadinessAuditsFilter {
            event_kind,
            scope,
            authorized_store_id,
            country_code,
            from,
            to,
            page,
            limit,
        },
        Utc::now(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(audits)))
}
