//! Guided 6-Step Merchant Onboarding Wizard HTTP Handlers
//! (`apps/api/src/onboarding_handlers.rs`).

use std::collections::HashSet;

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Extension, Json,
};
use chrono::{DateTime, Utc};
use ferqora_foundation::{DomainError, RequestId, StoreId, UserId};
use ferqora_identity::{PermissionScope, RbacPolicyEnforcer};
use ferqora_observability::{
    AuditActorType, NewAuditEvent, PgAuditRepository, RequestTraceContext,
};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};

use crate::{extract_staff_principal, staff_user_id, ApiAppState, HttpAppError};

pub const ONBOARDING_STEP_KEYS: &[&str] = &[
    "store_profile",
    "catalog_first_product",
    "inventory_configured",
    "shipping_and_tax",
    "payments_configured",
    "notifications_and_launch",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnboardingStepView {
    pub key: String,
    pub title: String,
    pub description: String,
    pub completed: bool,
    pub auto_detected: bool,
    pub acknowledged: bool,
    pub action_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminOnboardingStatusView {
    pub store_id: StoreId,
    pub completed_steps: usize,
    pub total_steps: usize,
    pub percent_complete: u8,
    pub is_complete: bool,
    pub dismissed_at: Option<DateTime<Utc>>,
    pub completed_at: Option<DateTime<Utc>>,
    pub steps: Vec<OnboardingStepView>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateOnboardingStateBody {
    pub acknowledge_step: Option<String>,
    pub unacknowledge_step: Option<String>,
    pub dismissed: Option<bool>,
}

fn validate_step_key(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if ONBOARDING_STEP_KEYS.contains(&trimmed) {
        Ok(trimmed.to_string())
    } else {
        Err(DomainError::Validation {
            code: "INVALID_ONBOARDING_STEP",
            message: format!(
                "Unsupported onboarding step '{trimmed}'. Expected one of: {}",
                ONBOARDING_STEP_KEYS.join(", ")
            ),
        })
    }
}

async fn evaluate_onboarding_with_conn(
    conn: &mut sqlx::PgConnection,
    scope: StoreScopeGuard,
) -> Result<AdminOnboardingStatusView, DomainError> {
    let store_uuid = scope.store_id().as_uuid();

    type SignalTuple = (bool, bool, bool, bool, bool, bool);
    let signals: SignalTuple = sqlx::query_as(
        r#"
        SELECT
            EXISTS (
                SELECT 1 FROM stores
                 WHERE id = $1
                   AND (status = 'active' OR updated_at > created_at + interval '1 second')
            ) AS has_store_profile,
            EXISTS (
                SELECT 1 FROM products
                 WHERE store_id = $1 AND status = 'active'
            ) AS has_active_product,
            (
                EXISTS (SELECT 1 FROM inventory_locations WHERE store_id = $1 AND active = true)
                AND EXISTS (SELECT 1 FROM inventory_balances WHERE store_id = $1 AND on_hand > 0)
            ) AS has_inventory,
            (
                EXISTS (SELECT 1 FROM shipping_rates WHERE store_id = $1)
                AND EXISTS (SELECT 1 FROM tax_rules WHERE store_id = $1 AND active = true)
            ) AS has_shipping_and_tax,
            (
                EXISTS (
                    SELECT 1 FROM store_stripe_configs
                     WHERE store_id = $1 AND enabled = true AND status <> 'not_configured'
                )
                OR EXISTS (
                    SELECT 1 FROM payment_provider_configs
                     WHERE store_id = $1
                       AND lifecycle_state IN ('test_only', 'approved_for_activation', 'active')
                )
            ) AS has_payments,
            (
                EXISTS (
                    SELECT 1 FROM store_email_configs
                     WHERE store_id = $1 AND enabled = true AND provider_kind <> 'disabled'
                )
                AND EXISTS (
                    SELECT 1 FROM api_keys
                     WHERE store_id = $1 AND key_type = 'storefront_public' AND revoked_at IS NULL
                )
            ) AS has_notifications_and_launch
        "#,
    )
    .bind(store_uuid)
    .fetch_one(&mut *conn)
    .await?;

    type OnboardingStateRow = (
        serde_json::Value,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
    );
    let state_row: Option<OnboardingStateRow> = sqlx::query_as(
            "SELECT acknowledged_steps_json, dismissed_at, completed_at FROM store_onboarding_states WHERE store_id = $1",
        )
        .bind(store_uuid)
        .fetch_optional(&mut *conn)
        .await?;

    let mut acked = HashSet::<String>::new();
    let mut dismissed_at = None;
    let mut completed_at = None;
    if let Some((ack_val, d_at, c_at)) = state_row {
        dismissed_at = d_at;
        completed_at = c_at;
        if let Some(arr) = ack_val.as_array() {
            for item in arr {
                if let Some(s) = item.as_str() {
                    acked.insert(s.to_string());
                }
            }
        }
    }

    let step_defs = [
        (
            "store_profile",
            "Verify Store Profile & Currency",
            "Confirm store name, default currency, locale, timezone, and set status active.",
            signals.0,
            "/settings/store",
        ),
        (
            "catalog_first_product",
            "Publish Your First Product",
            "Create at least one active product with priced SKU variants.",
            signals.1,
            "/products/new",
        ),
        (
            "inventory_configured",
            "Configure Inventory & Stock",
            "Ensure at least one active warehouse location has positive on-hand stock.",
            signals.2,
            "/inventory",
        ),
        (
            "shipping_and_tax",
            "Set Shipping Rates & Tax Rules",
            "Configure shipping rates and active tax calculation rules for checkout quotes.",
            signals.3,
            "/settings/shipping",
        ),
        (
            "payments_configured",
            "Connect Payment Processing",
            "Configure Stripe or enable a payment provider, or acknowledge manual bank settlement.",
            signals.4,
            "/settings/tax-payments",
        ),
        (
            "notifications_and_launch",
            "Enable Transactional Email & Storefront Key",
            "Enable SMTP/Resend email notifications and ensure a storefront publishable key is active.",
            signals.5,
            "/settings/notifications",
        ),
    ];

    let steps: Vec<OnboardingStepView> = step_defs
        .into_iter()
        .map(|(key, title, description, auto_detected, action_path)| {
            let acknowledged = acked.contains(key);
            OnboardingStepView {
                key: key.to_string(),
                title: title.to_string(),
                description: description.to_string(),
                completed: auto_detected || acknowledged,
                auto_detected,
                acknowledged,
                action_path: action_path.to_string(),
            }
        })
        .collect();

    let total_steps = steps.len();
    let completed_steps = steps.iter().filter(|s| s.completed).count();
    let percent_complete = u8::try_from((completed_steps * 100) / total_steps).unwrap_or(0);
    let is_complete = completed_steps == total_steps;

    Ok(AdminOnboardingStatusView {
        store_id: scope.store_id(),
        completed_steps,
        total_steps,
        percent_complete,
        is_complete,
        dismissed_at,
        completed_at,
        steps,
    })
}

pub async fn get_onboarding_status(
    pool: &PgPool,
    scope: StoreScopeGuard,
) -> Result<AdminOnboardingStatusView, DomainError> {
    let mut conn = pool.acquire().await?;
    evaluate_onboarding_with_conn(&mut conn, scope).await
}

pub async fn update_onboarding_state_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    scope: StoreScopeGuard,
    actor_user_id: UserId,
    request_id: RequestId,
    body: &UpdateOnboardingStateBody,
) -> Result<AdminOnboardingStatusView, DomainError> {
    let store_uuid = scope.store_id().as_uuid();
    let existing: Option<(serde_json::Value, Option<DateTime<Utc>>)> = sqlx::query_as(
        "SELECT acknowledged_steps_json, dismissed_at FROM store_onboarding_states WHERE store_id = $1 FOR UPDATE",
    )
    .bind(store_uuid)
    .fetch_optional(&mut **tx)
    .await?;

    let mut acked = HashSet::<String>::new();
    let mut dismissed_at = existing.as_ref().and_then(|r| r.1);
    if let Some((ack_val, _)) = existing {
        if let Some(arr) = ack_val.as_array() {
            for item in arr {
                if let Some(s) = item.as_str() {
                    if ONBOARDING_STEP_KEYS.contains(&s) {
                        acked.insert(s.to_string());
                    }
                }
            }
        }
    }

    if let Some(ref step_raw) = body.acknowledge_step {
        acked.insert(validate_step_key(step_raw)?);
    }
    if let Some(ref step_raw) = body.unacknowledge_step {
        let key = validate_step_key(step_raw)?;
        acked.remove(&key);
    }
    if let Some(dismissed) = body.dismissed {
        dismissed_at = if dismissed { Some(Utc::now()) } else { None };
    }

    let mut sorted_acked: Vec<String> = acked.into_iter().collect();
    sorted_acked.sort();
    let ack_json = serde_json::Value::Array(
        sorted_acked
            .into_iter()
            .map(serde_json::Value::String)
            .collect(),
    );

    sqlx::query(
        r#"
        INSERT INTO store_onboarding_states (
            store_id, acknowledged_steps_json, dismissed_at, updated_by, updated_at
        ) VALUES ($1, $2, $3, $4, now())
        ON CONFLICT (store_id) DO UPDATE SET
            acknowledged_steps_json = EXCLUDED.acknowledged_steps_json,
            dismissed_at = EXCLUDED.dismissed_at,
            updated_by = EXCLUDED.updated_by,
            updated_at = now()
        "#,
    )
    .bind(store_uuid)
    .bind(&ack_json)
    .bind(dismissed_at)
    .bind(actor_user_id.as_uuid())
    .execute(&mut **tx)
    .await?;

    let evaluated = evaluate_onboarding_with_conn(tx, scope).await?;
    let next_completed_at = if evaluated.is_complete {
        let ts = evaluated.completed_at.unwrap_or_else(Utc::now);
        sqlx::query("UPDATE store_onboarding_states SET completed_at = COALESCE(completed_at, $1) WHERE store_id = $2")
            .bind(ts)
            .bind(store_uuid)
            .execute(&mut **tx)
            .await?;
        Some(ts)
    } else {
        sqlx::query("UPDATE store_onboarding_states SET completed_at = NULL WHERE store_id = $1")
            .bind(store_uuid)
            .execute(&mut **tx)
            .await?;
        None
    };

    PgAuditRepository::record_in_tx(
        tx,
        &NewAuditEvent {
            store_id: Some(scope.store_id()),
            actor_type: AuditActorType::Staff,
            actor_id: actor_user_id.to_string(),
            action: "store.onboarding.updated".to_string(),
            target_type: "store_onboarding_state".to_string(),
            target_id: store_uuid.to_string(),
            request_id,
            ip_hash: None,
            metadata: serde_json::json!({
                "completed_steps": evaluated.completed_steps,
                "total_steps": evaluated.total_steps,
                "is_complete": evaluated.is_complete,
                "dismissed": dismissed_at.is_some(),
            }),
        },
    )
    .await?;

    Ok(AdminOnboardingStatusView {
        completed_at: next_completed_at,
        ..evaluated
    })
}

/// `GET /api/v1/admin/onboarding`
pub(crate) async fn handle_admin_get_onboarding(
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

    let status = get_onboarding_status(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    Ok((StatusCode::OK, Json(status)))
}

/// `PUT /api/v1/admin/onboarding`
pub(crate) async fn handle_admin_update_onboarding(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<UpdateOnboardingStateBody>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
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
    let status = update_onboarding_state_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(status)))
}
