//! Merchant-Direct Stripe Admin Configuration, Capture, Cancel & Storefront Payment
//! Configuration / Reconciliation HTTP Handlers (`apps/api/src/stripe_handlers.rs`).

use std::str::FromStr;

use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use ferqora_foundation::{
    DomainError, IdempotencyOutcome, Money, OrderId, PaymentIntentId, PgIdempotencyStore,
};
use ferqora_identity::{PermissionScope, RbacPolicyEnforcer};
use ferqora_observability::RequestTraceContext;
use ferqora_payment::{
    cancel_stripe_payment_intent, capture_stripe_payment_intent, reconcile_payment_intent_status,
    PgStripeConfigRepository, RotateStripeSecretsInput, StripeMode, UpsertStoreStripeConfigInput,
};
use ferqora_store::PgMarketAccessRepository;
use serde::{Deserialize, Serialize};

use crate::{
    extract_idempotency_key, extract_staff_principal, extract_storefront_principal,
    require_step_up_header, staff_user_id, ApiAppState, HttpAppError,
};

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct CapturePaymentBody {
    pub payment_intent_id: String,
    pub amount: Option<Money>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct CancelPaymentBody {
    pub payment_intent_id: String,
    pub reason: String,
}

/// `GET /api/v1/storefront/payments/config`
/// Returns strictly non-secret Storefront payment availability & publishable key.
pub(crate) async fn handle_storefront_get_payment_config(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let cfg = PgStripeConfigRepository::get_storefront_public_config(
        &state.pool,
        principal.store_scope(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(cfg)))
}

/// `POST /api/v1/storefront/payments/{payment_intent_id}/reconcile`
/// Server-side PaymentIntent reconciliation after Stripe Elements redirect/3DS.
/// Never trusts browser query params or client state.
pub(crate) async fn handle_storefront_reconcile_payment_intent(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(payment_intent_id_str): Path<String>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let pi_id = PaymentIntentId::from_str(&payment_intent_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_PAYMENT_INTENT_ID",
                message: "payment_intent_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let status_view = reconcile_payment_intent_status(
        &state.pool,
        &state.stripe_runtime(),
        principal.store_scope(),
        pi_id,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(status_view)))
}

/// `GET /api/v1/admin/settings/payments/stripe`
/// Lists redacted per-mode Stripe configurations for the authenticated merchant store.
/// Never returns plaintext secret keys or webhook secrets.
pub(crate) async fn handle_admin_list_stripe_configs(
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
        PermissionScope::PaymentsManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgStripeConfigRepository::list_admin_config_views(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

/// `PUT /api/v1/admin/settings/payments/stripe`
/// Upserts encrypted (`FQMF2`) merchant Stripe Test/Live credentials. Requires Step-Up MFA.
pub(crate) async fn handle_admin_upsert_stripe_config(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<UpsertStoreStripeConfigInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(
        &headers,
        trace.request_id,
        "Stripe credential configuration",
    )?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::PaymentsManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let rt = state.stripe_runtime();
    let view = PgStripeConfigRepository::upsert_config(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &rt.app_env,
        rt.master_key.expose_secret().as_bytes(),
        rt.master_key_version,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(view)))
}

/// `POST /api/v1/admin/settings/payments/stripe/rotate-secrets`
/// Rotates encrypted merchant Stripe API key and/or webhook signing secret (with grace window).
pub(crate) async fn handle_admin_rotate_stripe_secrets(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<RotateStripeSecretsInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Stripe secret rotation")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::PaymentsManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let rt = state.stripe_runtime();
    let view = PgStripeConfigRepository::rotate_secrets(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &rt.app_env,
        rt.master_key.expose_secret().as_bytes(),
        rt.master_key_version,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(view)))
}

/// `DELETE /api/v1/admin/settings/payments/stripe/{mode}`
/// Revokes/removes merchant Stripe configuration for `mode` (`test` or `live`).
pub(crate) async fn handle_admin_revoke_stripe_config(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(mode_str): Path<String>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Stripe credential revocation")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::PaymentsManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let mode = StripeMode::from_str(&mode_str)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    PgStripeConfigRepository::revoke_config(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        mode,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/v1/admin/orders/{order_id}/payments/capture`
/// Captures an authorized manual-capture Stripe PaymentIntent idempotently.
pub(crate) async fn handle_admin_capture_stripe_payment(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(order_id_str): Path<String>,
    Json(body): Json<CapturePaymentBody>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Payment capture")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::PaymentsManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let order_id = OrderId::from_str(&order_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_ORDER_ID",
                message: "order_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;
    let pi_id = PaymentIntentId::from_str(&body.payment_intent_id).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_PAYMENT_INTENT_ID",
                message: "payment_intent_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = format!("POST /admin/orders/{order_id}/payments/capture");
    {
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
        match PgIdempotencyStore::acquire_or_replay(
            &mut tx,
            scope.store_id(),
            "staff_payment_capture",
            &route_key,
            &idem_key,
            &payload_bytes,
        )
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
        {
            IdempotencyOutcome::Replay {
                status_code,
                response_json,
            } => {
                tx.commit().await.map_err(|e| {
                    HttpAppError::from_domain(DomainError::from(e), trace.request_id)
                })?;
                let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
                return Ok((status, Json(response_json)).into_response());
            }
            IdempotencyOutcome::AcquiredFresh => {
                tx.commit().await.map_err(|e| {
                    HttpAppError::from_domain(DomainError::from(e), trace.request_id)
                })?;
            }
        }
    }

    PgMarketAccessRepository::verify_order_commercial_authorization(
        &state.pool,
        scope,
        order_id.as_uuid(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let result = capture_stripe_payment_intent(
        &state.pool,
        &state.stripe_runtime(),
        scope,
        staff_user_id(&principal),
        trace.request_id,
        order_id,
        pi_id,
        &idem_key,
        body.amount,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&result).unwrap_or_default();
    let mut done_tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    PgIdempotencyStore::complete(
        &mut done_tx,
        scope.store_id(),
        "staff_payment_capture",
        &route_key,
        &idem_key,
        200,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    done_tx
        .commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(result)).into_response())
}

/// `POST /api/v1/admin/orders/{order_id}/payments/cancel`
/// Cancels an uncaptured Stripe PaymentIntent idempotently.
pub(crate) async fn handle_admin_cancel_stripe_payment(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(order_id_str): Path<String>,
    Json(body): Json<CancelPaymentBody>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Payment cancellation")?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::PaymentsManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let order_id = OrderId::from_str(&order_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_ORDER_ID",
                message: "order_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;
    let pi_id = PaymentIntentId::from_str(&body.payment_intent_id).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_PAYMENT_INTENT_ID",
                message: "payment_intent_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = format!("POST /admin/orders/{order_id}/payments/cancel");
    {
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
        match PgIdempotencyStore::acquire_or_replay(
            &mut tx,
            scope.store_id(),
            "staff_payment_cancel",
            &route_key,
            &idem_key,
            &payload_bytes,
        )
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
        {
            IdempotencyOutcome::Replay {
                status_code,
                response_json,
            } => {
                tx.commit().await.map_err(|e| {
                    HttpAppError::from_domain(DomainError::from(e), trace.request_id)
                })?;
                let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
                return Ok((status, Json(response_json)).into_response());
            }
            IdempotencyOutcome::AcquiredFresh => {
                tx.commit().await.map_err(|e| {
                    HttpAppError::from_domain(DomainError::from(e), trace.request_id)
                })?;
            }
        }
    }

    let result = cancel_stripe_payment_intent(
        &state.pool,
        &state.stripe_runtime(),
        scope,
        staff_user_id(&principal),
        trace.request_id,
        order_id,
        pi_id,
        &idem_key,
        &body.reason,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&result).unwrap_or_default();
    let mut done_tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    PgIdempotencyStore::complete(
        &mut done_tx,
        scope.store_id(),
        "staff_payment_cancel",
        &route_key,
        &idem_key,
        200,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    done_tx
        .commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(result)).into_response())
}

use axum::Extension;
