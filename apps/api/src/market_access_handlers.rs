//! Geography Registry, International Address Validation & Central Market-Access HTTP Handlers
//! (`apps/api/src/market_access_handlers.rs`).
//!
//! Enforces strict RBAC (`StoreRead` / `StoreWrite` / `CatalogRead` / `CatalogWrite`),
//! Step-Up MFA (`X-Ferqora-Step-Up-Token`) on market-policy mutations, strict store tenant
//! isolation, fail-closed platform country activation guard (`COUNTRY_ACTIVATION_NOT_AUTHORIZED`),
//! and customer-safe error projection (zero internal screening rule disclosure).

use std::{collections::BTreeSet, str::FromStr};

use axum::{
    extract::{Extension, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::Utc;
use ferqora_cart::{PgCartRepository, UpdateCartDestinationInput};
use ferqora_foundation::{
    address_formatting_profile, all_active_countries, all_historical_and_special_countries,
    subdivisions_for_country, CartId, CountryCode, DomainError, InternationalAddress, ProductKind,
    GEOGRAPHY_DATASET_LICENSE, GEOGRAPHY_DATASET_RETRIEVED_DATE, GEOGRAPHY_DATASET_SOURCE,
    GEOGRAPHY_DATASET_VERSION, GEOGRAPHY_ISO_3166_1_PARITY, GEOGRAPHY_ISO_3166_2_OFFICIAL_PARITY,
};
use ferqora_identity::{PermissionScope, RbacPolicyEnforcer};
use ferqora_observability::RequestTraceContext;
use ferqora_store::{
    MarketAuditTargetContext, MarketCheckTargetItem, PgMarketAccessRepository,
    UpsertMerchantMarketPolicyInput, UpsertProductMarketRestrictionInput,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    extract_cart_token, extract_staff_principal, extract_storefront_principal,
    require_step_up_header, staff_user_id, ApiAppState, HttpAppError,
};

#[derive(Debug, Deserialize)]
pub(crate) struct GeographyCountriesQuery {
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub include_historical: Option<bool>,
    #[serde(default)]
    pub search: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GeographySubdivisionsQuery {
    #[serde(default)]
    pub locale: Option<String>,
    #[serde(default)]
    pub parent_code: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PlatformReadinessQuery {
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub search: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MarketAuditsQuery {
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MarketEvaluateRequestBody {
    pub country_code: String,
    #[serde(default)]
    pub subdivision_code: Option<String>,
    #[serde(default)]
    pub product_id: Option<Uuid>,
    #[serde(default)]
    pub variant_id: Option<Uuid>,
    #[serde(default)]
    pub product_kind: Option<ProductKind>,
    /// Note: Client-supplied `is_allowed` or override flags are intentionally NOT accepted.
    /// Only explicitly verifiable conditions are passed in admin explainer simulations.
    #[serde(default)]
    pub simulated_satisfied_conditions: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct StorefrontMarketEvaluateBody {
    pub country_code: String,
    #[serde(default)]
    pub subdivision_code: Option<String>,
    #[serde(default)]
    pub product_id: Option<Uuid>,
    #[serde(default)]
    pub variant_id: Option<Uuid>,
    #[serde(default)]
    pub product_kind: Option<ProductKind>,
}

#[derive(Debug, Serialize)]
pub(crate) struct StorefrontMarketDecisionView {
    pub allowed: bool,
    pub outcome: String,
    pub reason_code: String,
    pub country_code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subdivision_code: Option<String>,
    pub policy_version: String,
    pub message: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PlatformReadinessMutationBody {
    pub readiness_state: String,
    #[serde(default)]
    pub owner_authorization_ref: Option<String>,
}

/// `GET /api/v1/geography/countries`
/// Returns versioned ISO 3166-1 countries & territories from the offline embedded registry.
pub(crate) async fn handle_geography_list_countries(
    Query(params): Query<GeographyCountriesQuery>,
) -> Result<impl IntoResponse, HttpAppError> {
    let locale = params.locale.as_deref().unwrap_or("en");
    let search_lower = params
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let countries: Vec<serde_json::Value> = all_active_countries()
        .iter()
        .filter(|c| {
            let Some(ref q) = search_lower else {
                return true;
            };
            c.alpha2.to_ascii_lowercase().contains(q)
                || c.alpha3.to_ascii_lowercase().contains(q)
                || c.official_name_en.to_ascii_lowercase().contains(q)
                || c.display_name(locale).to_ascii_lowercase().contains(q)
        })
        .map(|c| {
            serde_json::json!({
                "alpha2": c.alpha2,
                "alpha3": c.alpha3,
                "numeric": c.numeric,
                "stable_id": c.stable_id,
                "source_code": c.source_code,
                "code_provenance": c.code_provenance,
                "official_name_en": c.official_name_en,
                "display_name": c.display_name(locale),
                "entity_type": c.entity_type.as_str(),
                "lifecycle_status": c.lifecycle_status.as_str(),
                "postal_code_requirement": c.postal_code_requirement.as_str(),
                "subdivision_requirement": c.subdivision_requirement.as_str(),
                "primary_subdivision_kind": c.primary_subdivision_kind,
                "advisory_postal_pattern": c.advisory_postal_pattern,
                "has_iso3166_2_subdivisions": c.has_iso3166_2_subdivisions,
            })
        })
        .collect();

    let historical = if params.include_historical.unwrap_or(false) {
        Some(
            all_historical_and_special_countries()
                .iter()
                .map(|h| {
                    serde_json::json!({
                        "alpha2": h.alpha2,
                        "alpha3": h.alpha3,
                        "numeric": h.numeric,
                        "stable_id": h.stable_id,
                        "source_code": h.source_code,
                        "code_provenance": h.code_provenance,
                        "name_en": h.name_en,
                        "lifecycle_status": h.lifecycle_status.as_str(),
                        "replacement_codes": h.replacement_codes,
                    })
                })
                .collect::<Vec<_>>(),
        )
    } else {
        None
    };

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "dataset_version": GEOGRAPHY_DATASET_VERSION,
            "source": GEOGRAPHY_DATASET_SOURCE,
            "license": GEOGRAPHY_DATASET_LICENSE,
            "retrieved_date": GEOGRAPHY_DATASET_RETRIEVED_DATE,
            "iso_3166_1_official_parity": GEOGRAPHY_ISO_3166_1_PARITY,
            "iso_3166_2_official_parity": GEOGRAPHY_ISO_3166_2_OFFICIAL_PARITY,
            "locale": locale,
            "count": countries.len(),
            "items": countries,
            "historical_and_special": historical,
        })),
    ))
}

/// `GET /api/v1/geography/countries/{code}/subdivisions`
/// Lists CLDR 49.0.0 derived subdivisions (with optional parent_code filter) and country address profile.
pub(crate) async fn handle_geography_list_subdivisions(
    Extension(trace): Extension<RequestTraceContext>,
    Path(country_code): Path<String>,
    Query(params): Query<GeographySubdivisionsQuery>,
) -> Result<impl IntoResponse, HttpAppError> {
    let cc = CountryCode::parse_canonical(&country_code)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let locale = params.locale.as_deref().unwrap_or("en");
    let profile = address_formatting_profile(cc.as_str(), locale)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let subs: Vec<serde_json::Value> =
        subdivisions_for_country(cc.as_str(), params.parent_code.as_deref())
            .into_iter()
            .map(|s| {
                serde_json::json!({
                    "code": s.code,
                    "cldr_code": s.cldr_code,
                    "short_code": s.short_code(),
                    "country_code": s.country_code,
                    "parent_code": s.parent_code,
                    "depth": s.depth,
                    "stable_id": s.stable_id,
                    "subdivision_kind": s.subdivision_kind,
                    "provenance_status": s.provenance_status.as_str(),
                    "name_source": s.name_source,
                    "name_en": s.name_en,
                    "display_name": s.display_name(locale),
                })
            })
            .collect();

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "country_code": cc.as_str(),
            "dataset_version": GEOGRAPHY_DATASET_VERSION,
            "iso_3166_2_official_parity": GEOGRAPHY_ISO_3166_2_OFFICIAL_PARITY,
            "address_profile": profile,
            "count": subs.len(),
            "items": subs,
        })),
    ))
}

/// `POST /api/v1/storefront/addresses/validate`
/// Validates and normalizes an international address server-side without rigid postal rejection.
/// Address acceptance NEVER activates a country for commercial checkout (`A6-B`).
pub(crate) async fn handle_storefront_validate_address(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<InternationalAddress>,
) -> Result<impl IntoResponse, HttpAppError> {
    let _principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let validated = body
        .validate_and_normalize()
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let profile = address_formatting_profile(validated.canonical_country.as_str(), "en")
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "valid": true,
            "does_not_activate_country": true,
            "canonical_country": validated.canonical_country.as_str(),
            "normalized_subdivision_code": validated.normalized_subdivision_code,
            "subdivision_resolution": validated.subdivision_resolution,
            "normalized_postal_code": validated.normalized_postal_code,
            "normalized_phone": validated.normalized_phone,
            "advisory_warnings": validated.advisory_warnings,
            "address_profile": profile,
            "formatted_lines": validated.preserved_address.format_display_lines("en"),
            "preserved_address": validated.preserved_address,
        })),
    ))
}

/// `PATCH /api/v1/storefront/carts/{cart_id}/destination`
/// Updates cart destination country/subdivision with central server-side market-access enforcement.
pub(crate) async fn handle_storefront_update_cart_destination(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(cart_id_str): Path<String>,
    Json(body): Json<UpdateCartDestinationInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let cart_id = CartId::from_str(&cart_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_CART_ID",
                message: "cart_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let cart = PgCartRepository::update_destination(
        &state.pool,
        principal.store_scope(),
        cart_id,
        extract_cart_token(&headers),
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(cart)))
}

/// `POST /api/v1/storefront/market-access/evaluate`
/// Evaluates server-side market eligibility for a storefront destination without leaking internal rules.
pub(crate) async fn handle_storefront_evaluate_market_access(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<StorefrontMarketEvaluateBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items: Vec<MarketCheckTargetItem> = body
        .product_id
        .map(|pid| {
            vec![MarketCheckTargetItem {
                product_id: pid,
                variant_id: body.variant_id,
                product_kind: body.product_kind.unwrap_or(ProductKind::Physical),
            }]
        })
        .unwrap_or_default();

    let decision = PgMarketAccessRepository::evaluate_items(
        &state.pool,
        principal.store_scope(),
        &body.country_code,
        body.subdivision_code.as_deref(),
        &items,
        &BTreeSet::new(),
        true,
        &trace.request_id.as_uuid().to_string(),
        Some(&MarketAuditTargetContext {
            event_kind: "policy_evaluation",
            cart_id: None,
            checkout_session_id: None,
            order_id: None,
            actor_type: "customer",
            actor_id: None,
        }),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    // Customer-safe view: never expose internal policy sources, screening metadata, or gate notes
    Ok((
        StatusCode::OK,
        Json(StorefrontMarketDecisionView {
            allowed: decision.outcome.is_permitted(),
            outcome: decision.outcome.as_str().to_string(),
            reason_code: decision.reason_code,
            country_code: decision.country_code,
            subdivision_code: decision.subdivision_code,
            policy_version: decision.policy_version,
            message: decision.customer_safe_message,
        }),
    ))
}

/// `GET /api/v1/admin/markets/platform-readiness`
/// Read-only view of FERQORA platform country readiness ledger (`A6-B`; 0 countries `SUPPORTED`).
pub(crate) async fn handle_admin_list_platform_readiness(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<PlatformReadinessQuery>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let _scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let summary = PgMarketAccessRepository::list_platform_readiness(
        &state.pool,
        params.state.as_deref(),
        params.search.as_deref(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(summary)))
}

/// `PUT /api/v1/admin/markets/platform-readiness/{country_code}`
/// Fail-closed security guard preventing store admins from activating platform country status
/// (`A6-B` country activation is NOT authorized via merchant Admin API).
pub(crate) async fn handle_admin_mutate_platform_readiness_blocked(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(country_code): Path<String>,
    Json(body): Json<PlatformReadinessMutationBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let _scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let _cc = CountryCode::parse_canonical(&country_code)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let _ = (body.readiness_state, body.owner_authorization_ref);
    Err::<StatusCode, HttpAppError>(HttpAppError::from_domain(
        DomainError::Forbidden {
            code: "COUNTRY_ACTIVATION_NOT_AUTHORIZED",
            message: "Platform country readiness status cannot be activated or modified by store admins; requires all 7 country promotion gates and written owner A6-B governance authorization".to_string(),
        },
        trace.request_id,
    ))
}

/// `GET /api/v1/admin/markets/policy`
pub(crate) async fn handle_admin_get_market_policy(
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

    let policy = PgMarketAccessRepository::get_merchant_policy(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "configured": policy.is_some(),
            "policy": policy,
        })),
    ))
}

/// `PUT /api/v1/admin/markets/policy`
/// Requires `store.manage` + Step-Up MFA (`X-Ferqora-Step-Up-Token`).
pub(crate) async fn handle_admin_upsert_market_policy(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<UpsertMerchantMarketPolicyInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(
        &headers,
        trace.request_id,
        "Merchant sales-region policy update",
    )?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let actor_id = staff_user_id(&principal);

    let policy = PgMarketAccessRepository::upsert_merchant_policy(
        &state.pool,
        scope,
        actor_id,
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(policy)))
}

/// `GET /api/v1/admin/markets/product-restrictions`
pub(crate) async fn handle_admin_list_product_restrictions(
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

    let items = PgMarketAccessRepository::list_product_restrictions(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

/// `PUT /api/v1/admin/markets/product-restrictions`
pub(crate) async fn handle_admin_upsert_product_restriction(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<UpsertProductMarketRestrictionInput>,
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
    let actor_id = staff_user_id(&principal);

    let saved = PgMarketAccessRepository::upsert_product_restriction(
        &state.pool,
        scope,
        actor_id,
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(saved)))
}

/// `DELETE /api/v1/admin/markets/product-restrictions/{id}`
pub(crate) async fn handle_admin_delete_product_restriction(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(id_str): Path<String>,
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

    let id = Uuid::parse_str(&id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_RESTRICTION_ID",
                message: "restriction id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    PgMarketAccessRepository::delete_product_restriction(&state.pool, scope, id)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/admin/markets/evaluate`
/// Explains exact 7-level market-access decision with policy source, version & conditions.
pub(crate) async fn handle_admin_evaluate_market_access(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<MarketEvaluateRequestBody>,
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
    let actor_id = staff_user_id(&principal);

    let items: Vec<MarketCheckTargetItem> = body
        .product_id
        .map(|pid| {
            vec![MarketCheckTargetItem {
                product_id: pid,
                variant_id: body.variant_id,
                product_kind: body.product_kind.unwrap_or(ProductKind::Physical),
            }]
        })
        .unwrap_or_default();
    let satisfied: BTreeSet<String> = body.simulated_satisfied_conditions.into_iter().collect();

    let decision = PgMarketAccessRepository::evaluate_items(
        &state.pool,
        scope,
        &body.country_code,
        body.subdivision_code.as_deref(),
        &items,
        &satisfied,
        true,
        &trace.request_id.as_uuid().to_string(),
        Some(&MarketAuditTargetContext {
            event_kind: "policy_evaluation",
            cart_id: None,
            checkout_session_id: None,
            order_id: None,
            actor_type: "staff",
            actor_id: Some(actor_id.as_uuid()),
        }),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(decision)))
}

/// `GET /api/v1/admin/markets/audits`
/// Returns data-minimized policy decision & config mutation audit trail (zero customer PII).
pub(crate) async fn handle_admin_list_market_audits(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<MarketAuditsQuery>,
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

    let items = PgMarketAccessRepository::list_decision_audits(
        &state.pool,
        scope,
        params.limit.unwrap_or(50),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}
