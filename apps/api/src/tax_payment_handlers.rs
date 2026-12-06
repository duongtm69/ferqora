//! Global Tax & Payment Provider Architecture HTTP Handlers (`apps/api/src/tax_payment_handlers.rs`).
//!
//! Implements P5-12C endpoints:
//! - Admin Tax Providers: `GET /api/v1/admin/tax/providers`, `PUT /api/v1/admin/tax/providers/{provider_id}`
//! - Admin Tax Jurisdictions: `GET /api/v1/admin/tax/jurisdictions`, `PUT /api/v1/admin/tax/jurisdictions/{country_code}`
//! - Admin Tax Audits: `GET /api/v1/admin/tax/audits`
//! - Storefront Tax Quote Preview: `POST /api/v1/storefront/tax/quote`
//! - Admin Payment Providers: `GET /api/v1/admin/payments/providers`, `PUT /api/v1/admin/payments/providers/{provider_id}`
//! - Storefront Payment Capabilities: `GET /api/v1/storefront/payments/capabilities`
//!
//! Security Guarantees:
//! - Strict RBAC (`StoreRead`/`StoreWrite` for tax governance, `PaymentsManage` for payment configs).
//! - Mandatory Step-Up MFA (`X-Ferqora-Step-Up-Token`) on every write/governance mutation.
//! - Zero raw provider secrets returned in API responses or written to audit logs.
//! - Fail-closed activation guards (`TAX_ACTIVATION_NOT_AUTHORIZED`,
//!   `TAX_PROVIDER_ACTIVATION_NOT_AUTHORIZED`, `PAYMENT_PROVIDER_ACTIVATION_NOT_AUTHORIZED`).

use std::str::FromStr;

use axum::{
    extract::{Extension, Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::Utc;
use ferqora_foundation::{CurrencyCode, DomainError, Money, RoundingMode};
use ferqora_identity::{
    encrypt_secret_aead_fqmf2, PermissionScope, RbacPolicyEnforcer, SecretAeadContext,
};
use ferqora_observability::RequestTraceContext;
use ferqora_payment::{
    all_payment_provider_descriptors, PaymentProvider, PaymentProviderLifecycleState,
    PgPaymentProviderGovernanceRepository, UpsertPaymentProviderConfigInput,
    PAYMENT_CAPABILITY_VERSION,
};
use ferqora_tax::{
    CustomerTaxContext, FerqoraLocalTaxAdapter, GlobalTaxCalculationContext, GlobalTaxLineInput,
    GlobalTaxProviderAdapter, PgTaxGovernanceRepository, PgTaxRepository,
    RecordTaxCalculationAuditInput, TaxAddressLocation, TaxClass, TaxProductClassification,
    TaxProviderHealthStatus, UpsertTaxJurisdictionConfigInput, UpsertTaxProviderConfigInput,
    FERQORA_LOCAL_TAX_PROVIDER_ID, GLOBAL_TAX_CAPABILITY_VERSION,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    extract_staff_principal, extract_storefront_principal, require_step_up_header, staff_user_id,
    ApiAppState, HttpAppError,
};

const AEAD_PURPOSE_TAX_PROVIDER_CREDENTIALS: &str = "tax_provider_credentials";

#[derive(Debug, Deserialize)]
pub(crate) struct TaxAuditsQuery {
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct StorefrontPaymentCapabilitiesQuery {
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub currency: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AdminUpsertTaxProviderBody {
    pub display_name: String,
    pub lifecycle_state: String,
    #[serde(default)]
    pub capability_version: Option<String>,
    #[serde(default)]
    pub supported_countries: Vec<String>,
    #[serde(default)]
    pub supported_currencies: Vec<String>,
    #[serde(default)]
    pub supported_tax_regimes: Vec<String>,
    #[serde(default)]
    pub timeout_ms: Option<i32>,
    #[serde(default)]
    pub max_retries: Option<i16>,
    #[serde(default)]
    pub fail_closed_on_outage: Option<bool>,
    #[serde(default)]
    pub credentials_secret: Option<String>,
    #[serde(default)]
    pub credential_key_id: Option<String>,
    #[serde(default)]
    pub health_status: Option<String>,
    #[serde(default)]
    pub owner_authorization_ref: Option<String>,
    #[serde(default)]
    pub specialist_clearance_ref: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AdminUpsertTaxJurisdictionBody {
    #[serde(default)]
    pub region_code: Option<String>,
    pub status: String,
    pub tax_regime: String,
    #[serde(default)]
    pub provider_id: Option<String>,
    #[serde(default)]
    pub tax_inclusive: bool,
    #[serde(default)]
    pub supports_b2b_reverse_charge: bool,
    #[serde(default)]
    pub owner_authorization_ref: Option<String>,
    #[serde(default)]
    pub specialist_clearance_ref: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct AdminUpsertPaymentProviderBody {
    pub lifecycle_state: String,
    #[serde(default)]
    pub account_reference: Option<String>,
    #[serde(default)]
    pub account_country_code: Option<String>,
    #[serde(default)]
    pub settlement_currency: Option<String>,
    #[serde(default)]
    pub enabled_payment_methods: Vec<String>,
    #[serde(default)]
    pub allowed_countries: Vec<String>,
    #[serde(default)]
    pub capture_method: Option<String>,
    #[serde(default)]
    pub health_status: Option<String>,
    #[serde(default)]
    pub credentials_secret: Option<String>,
    #[serde(default)]
    pub owner_authorization_ref: Option<String>,
    #[serde(default)]
    pub external_verification_ref: Option<String>,
    #[serde(default)]
    pub test_evidence_ref: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct StorefrontTaxQuoteLineInput {
    pub line_key: String,
    #[serde(default)]
    pub product_classification: Option<String>,
    #[serde(default)]
    pub tax_class: Option<String>,
    pub amount_minor: i64,
    #[serde(default = "default_qty")]
    pub quantity: i32,
}

const fn default_qty() -> i32 {
    1
}

#[derive(Debug, Deserialize)]
pub(crate) struct StorefrontTaxQuoteRequest {
    pub currency: String,
    pub destination_country: String,
    #[serde(default)]
    pub destination_region: Option<String>,
    #[serde(default)]
    pub destination_postal_code: Option<String>,
    #[serde(default)]
    pub shipping_amount_minor: Option<i64>,
    #[serde(default)]
    pub b2b_eligible: bool,
    #[serde(default)]
    pub tax_id_provided: bool,
    #[serde(default)]
    pub tax_id_validated: bool,
    #[serde(default)]
    pub reverse_charge_requested: bool,
    pub lines: Vec<StorefrontTaxQuoteLineInput>,
}

#[derive(Debug, Serialize)]
pub(crate) struct StorefrontPaymentCapabilityEntry {
    pub provider_id: String,
    pub display_name: String,
    pub capability_version: String,
    pub lifecycle_state: String,
    pub eligible_for_filter: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ineligibility_reason: Option<String>,
    pub supported_payment_methods: Vec<String>,
    pub supported_capture_methods: Vec<String>,
    pub supports_all_active_iso_currencies: bool,
    pub supported_presentment_currencies_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub settlement_currency: Option<String>,
    pub wire_encoding_note: String,
    pub catalog_scope_note: String,
}

/// `GET /api/v1/admin/tax/providers`
pub(crate) async fn handle_admin_list_tax_providers(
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

    let configured = PgTaxGovernanceRepository::list_provider_configs(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "capability_version": GLOBAL_TAX_CAPABILITY_VERSION,
            "default_provider_id": FERQORA_LOCAL_TAX_PROVIDER_ID,
            "configured_providers": configured,
        })),
    ))
}

/// `PUT /api/v1/admin/tax/providers/{provider_id}`
pub(crate) async fn handle_admin_upsert_tax_provider(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(provider_id): Path<String>,
    Json(body): Json<AdminUpsertTaxProviderBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Tax provider configuration")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let rt = state.stripe_runtime();
    let encrypted_credentials_b64 = if let Some(ref secret) = body.credentials_secret {
        let trimmed = secret.trim();
        if trimmed.is_empty() {
            None
        } else {
            let subject_id = Uuid::new_v4();
            let enc = encrypt_secret_aead_fqmf2(
                rt.master_key.expose_secret().as_bytes(),
                SecretAeadContext {
                    purpose: AEAD_PURPOSE_TAX_PROVIDER_CREDENTIALS,
                    key_version: rt.master_key_version,
                    owner_id: scope.store_id().as_uuid(),
                    subject_id,
                },
                trimmed.as_bytes(),
            )
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
            let hex_enc: String = enc.iter().map(|b| format!("{b:02x}")).collect();
            Some(hex_enc)
        }
    } else {
        None
    };

    let input = UpsertTaxProviderConfigInput {
        provider_id,
        display_name: body.display_name,
        lifecycle_state: body.lifecycle_state,
        capability_version: body.capability_version,
        supported_countries: body.supported_countries,
        supported_currencies: body.supported_currencies,
        supported_tax_regimes: body.supported_tax_regimes,
        timeout_ms: body.timeout_ms,
        max_retries: body.max_retries,
        fail_closed_on_outage: body.fail_closed_on_outage,
        encrypted_credentials_b64,
        credential_key_id: body.credential_key_id,
        health_status: body.health_status,
        owner_authorization_ref: body.owner_authorization_ref,
        specialist_clearance_ref: body.specialist_clearance_ref,
    };

    let view = PgTaxGovernanceRepository::upsert_provider_config(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &input,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(view)))
}

/// `GET /api/v1/admin/tax/jurisdictions`
pub(crate) async fn handle_admin_list_tax_jurisdictions(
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

    let items = PgTaxGovernanceRepository::list_jurisdiction_configs(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let active_count = items
        .iter()
        .filter(|i| i.status == ferqora_tax::TaxJurisdictionStatus::Active)
        .count();

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "active_jurisdictions_count": active_count,
            "items": items,
        })),
    ))
}

/// `PUT /api/v1/admin/tax/jurisdictions/{country_code}`
pub(crate) async fn handle_admin_upsert_tax_jurisdiction(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(country_code): Path<String>,
    Json(body): Json<AdminUpsertTaxJurisdictionBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(
        &headers,
        trace.request_id,
        "Tax jurisdiction governance update",
    )?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let input = UpsertTaxJurisdictionConfigInput {
        country_code,
        region_code: body.region_code,
        status: body.status,
        tax_regime: body.tax_regime,
        provider_id: body.provider_id,
        tax_inclusive: body.tax_inclusive,
        supports_b2b_reverse_charge: body.supports_b2b_reverse_charge,
        owner_authorization_ref: body.owner_authorization_ref,
        specialist_clearance_ref: body.specialist_clearance_ref,
        notes: body.notes,
    };

    let view = PgTaxGovernanceRepository::upsert_jurisdiction_config(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &input,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(view)))
}

/// `GET /api/v1/admin/tax/audits`
pub(crate) async fn handle_admin_list_tax_audits(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<TaxAuditsQuery>,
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

    let items = PgTaxGovernanceRepository::list_calculation_audits(
        &state.pool,
        scope,
        params.limit.unwrap_or(50),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

/// `POST /api/v1/storefront/tax/quote`
/// Deterministic, fail-closed server-side tax quote preview (explicitly marked `is_estimate: true`).
pub(crate) async fn handle_storefront_tax_quote(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<StorefrontTaxQuoteRequest>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = principal.store_scope();
    let store_uuid = scope.store_id().as_uuid();
    let currency = CurrencyCode::from_str(body.currency.trim())
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let dest_cc = body.destination_country.trim().to_ascii_uppercase();
    if dest_cc.len() != 2 || !dest_cc.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_COUNTRY_CODE",
                message: format!("Invalid destination_country '{dest_cc}'"),
            },
            trace.request_id,
        ));
    }

    let is_prod = state.config.env.is_production_like();
    let mut tx = state.pool.begin().await.map_err(|e| {
        HttpAppError::from_domain(DomainError::Database(e.to_string()), trace.request_id)
    })?;

    let juris_cfg = PgTaxGovernanceRepository::require_jurisdiction_for_checkout_in_tx(
        &mut tx,
        store_uuid,
        &dest_cc,
        body.destination_region.as_deref(),
        is_prod,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let mut health = TaxProviderHealthStatus::Healthy;
    if let Some(prov_cfg) = PgTaxGovernanceRepository::get_provider_config_in_tx(
        &mut tx,
        store_uuid,
        &juris_cfg.provider_id,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
    {
        health = prov_cfg.health_status;
    }

    let catalog = PgTaxRepository::load_catalog_snapshot_in_tx(&mut tx, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let mut lines = Vec::with_capacity(body.lines.len());
    for l in &body.lines {
        let product_classification = l
            .product_classification
            .as_deref()
            .map(TaxProductClassification::from_str)
            .transpose()
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
            .unwrap_or(TaxProductClassification::PhysicalGoods);
        let tax_class = l
            .tax_class
            .as_deref()
            .map(TaxClass::from_str)
            .transpose()
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
            .unwrap_or(TaxClass::Standard);
        let amount = Money::new(l.amount_minor, currency)
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
        lines.push(GlobalTaxLineInput {
            line_key: l.line_key.clone(),
            product_classification,
            tax_class,
            amount,
            quantity: l.quantity,
        });
    }
    let shipping_amount = body
        .shipping_amount_minor
        .map(|m| Money::new(m, currency))
        .transpose()
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let adapter = FerqoraLocalTaxAdapter::new(catalog).with_health(health);
    let calc_ctx = GlobalTaxCalculationContext {
        store_id: store_uuid,
        currency,
        origin: None,
        destination: TaxAddressLocation {
            country_code: dest_cc.clone(),
            region_code: body.destination_region.clone(),
            postal_code: body.destination_postal_code.clone(),
        },
        tax_inclusive: juris_cfg.tax_inclusive,
        supports_b2b_reverse_charge: juris_cfg.supports_b2b_reverse_charge,
        rounding_mode: RoundingMode::HalfUp,
        provider_id: juris_cfg.provider_id.clone(),
        rule_version: juris_cfg.rule_version,
        customer_context: CustomerTaxContext {
            customer_id: None,
            customer_email: None,
            tax_id_provided: body.tax_id_provided,
            tax_id_validated: body.tax_id_validated,
            b2b_eligible: body.b2b_eligible,
            reverse_charge_requested: body.reverse_charge_requested,
            exemption_certificate_ref: None,
        },
        lines,
        shipping_amount,
        shipping_tax_class: TaxClass::Standard,
        timestamp: Utc::now(),
    };

    let quote = adapter
        .calculate_tax(&calc_ctx)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    PgTaxGovernanceRepository::record_calculation_audit_in_tx(
        &mut tx,
        &RecordTaxCalculationAuditInput {
            store_id: store_uuid,
            calculation_ref: quote.calculation_ref.clone(),
            event_kind: "quote_preview".to_string(),
            provider_id: quote.provider_id.clone(),
            rule_version: quote.rule_version,
            destination_country: dest_cc,
            destination_region: body.destination_region.clone(),
            currency_code: currency.as_str().to_string(),
            applicability_outcome: quote.applicability_outcome.as_str().to_string(),
            taxable_base_minor: quote.taxable_base_total.amount_minor(),
            tax_total_minor: quote.tax_total.amount_minor(),
            rounding_mode: "half_up".to_string(),
            order_id: None,
            checkout_session_id: None,
            failure_code: None,
            request_id: trace.request_id.to_string(),
        },
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit().await.map_err(|e| {
        HttpAppError::from_domain(DomainError::Database(e.to_string()), trace.request_id)
    })?;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "is_estimate": true,
            "jurisdiction_status": juris_cfg.status.as_str(),
            "tax_regime": juris_cfg.tax_regime.as_str(),
            "quote": quote,
        })),
    ))
}

/// `GET /api/v1/admin/payments/providers`
pub(crate) async fn handle_admin_list_payment_providers(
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

    let descriptors = all_payment_provider_descriptors();
    let configured =
        PgPaymentProviderGovernanceRepository::list_provider_configs(&state.pool, scope)
            .await
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let active_count = configured
        .iter()
        .filter(|c| c.lifecycle_state == PaymentProviderLifecycleState::Active)
        .count();

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "capability_version": PAYMENT_CAPABILITY_VERSION,
            "production_providers_active": active_count,
            "descriptors": descriptors,
            "configured_providers": configured,
        })),
    ))
}

/// `PUT /api/v1/admin/payments/providers/{provider_id}`
pub(crate) async fn handle_admin_upsert_payment_provider(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(provider_id): Path<String>,
    Json(body): Json<AdminUpsertPaymentProviderBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(
        &headers,
        trace.request_id,
        "Payment provider governance update",
    )?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::PaymentsManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let rt = state.stripe_runtime();
    let input = UpsertPaymentProviderConfigInput {
        provider_id,
        lifecycle_state: body.lifecycle_state,
        account_reference: body.account_reference,
        account_country_code: body.account_country_code,
        settlement_currency: body.settlement_currency,
        enabled_payment_methods: body.enabled_payment_methods,
        allowed_countries: body.allowed_countries,
        capture_method: body.capture_method,
        health_status: body.health_status,
        credentials_secret: body.credentials_secret,
        owner_authorization_ref: body.owner_authorization_ref,
        external_verification_ref: body.external_verification_ref,
        test_evidence_ref: body.test_evidence_ref,
    };

    let view = PgPaymentProviderGovernanceRepository::upsert_provider_config(
        &state.pool,
        scope,
        rt.master_key.expose_secret().as_bytes(),
        rt.master_key_version,
        staff_user_id(&principal),
        trace.request_id,
        &input,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(view)))
}

/// `GET /api/v1/storefront/payments/capabilities`
/// Customer-safe, strictly non-secret payment provider capability matrix for the store.
pub(crate) async fn handle_storefront_payment_capabilities(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<StorefrontPaymentCapabilitiesQuery>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = principal.store_scope();

    let filter_country = params
        .country
        .as_deref()
        .map(|c| c.trim().to_ascii_uppercase())
        .filter(|c| !c.is_empty());
    let filter_currency = params
        .currency
        .as_deref()
        .map(|c| CurrencyCode::from_str(c.trim()))
        .transpose()
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let configured =
        PgPaymentProviderGovernanceRepository::list_provider_configs(&state.pool, scope)
            .await
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let descriptors = all_payment_provider_descriptors();

    let mut providers = Vec::with_capacity(descriptors.len());
    for desc in descriptors {
        let provider = PaymentProvider::from_str(&desc.provider_id)
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
        let caps = provider.capabilities();
        let cfg = configured
            .iter()
            .find(|c| c.provider_id == desc.provider_id);

        let lifecycle_state = cfg
            .map(|c| c.lifecycle_state.as_str().to_string())
            .unwrap_or_else(|| desc.default_lifecycle_state.as_str().to_string());

        let mut eligible = true;
        let mut reason = None;

        if let Some(c) = cfg {
            if matches!(
                c.lifecycle_state,
                PaymentProviderLifecycleState::Suspended
                    | PaymentProviderLifecycleState::Unconfigured
                    | PaymentProviderLifecycleState::PendingReview
            ) {
                eligible = false;
                reason = Some(format!("provider_lifecycle_{}", c.lifecycle_state.as_str()));
            }
        }
        if eligible {
            if let Some(ref cc) = filter_country {
                if !caps.supports_country(cc) {
                    eligible = false;
                    reason = Some("PROVIDER_UNSUPPORTED_COUNTRY".to_string());
                } else if let Some(c) = cfg {
                    if !c.allowed_countries.is_empty()
                        && !c
                            .allowed_countries
                            .iter()
                            .any(|x| x.eq_ignore_ascii_case(cc))
                    {
                        eligible = false;
                        reason = Some("PROVIDER_COUNTRY_NOT_ENABLED_FOR_MERCHANT".to_string());
                    }
                }
            }
        }
        if eligible {
            if let Some(ccy) = filter_currency {
                if !caps.supports_currency(ccy) {
                    eligible = false;
                    reason = Some("PROVIDER_UNSUPPORTED_CURRENCY".to_string());
                }
            }
        }

        let methods = cfg
            .filter(|c| !c.enabled_payment_methods.is_empty())
            .map(|c| c.enabled_payment_methods.clone())
            .unwrap_or_else(|| {
                desc.supported_payment_methods
                    .iter()
                    .map(|m| m.as_str().to_string())
                    .collect()
            });

        providers.push(StorefrontPaymentCapabilityEntry {
            provider_id: desc.provider_id,
            display_name: desc.display_name,
            capability_version: desc.capability_version,
            lifecycle_state,
            eligible_for_filter: eligible,
            ineligibility_reason: reason,
            supported_payment_methods: methods,
            supported_capture_methods: desc
                .supported_capture_methods
                .iter()
                .map(|m| m.as_str().to_string())
                .collect(),
            supports_all_active_iso_currencies: desc.supports_all_active_iso_currencies,
            supported_presentment_currencies_count: desc.supported_presentment_currencies.len(),
            settlement_currency: cfg.and_then(|c| c.settlement_currency.clone()),
            wire_encoding_note: desc.wire_encoding_note,
            catalog_scope_note: desc.catalog_scope_note,
        });
    }

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "capability_version": PAYMENT_CAPABILITY_VERSION,
            "filter_country": filter_country,
            "filter_currency": filter_currency.map(|c| c.as_str().to_string()),
            "providers": providers,
        })),
    ))
}
