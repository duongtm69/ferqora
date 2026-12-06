//! Real Merchant-Direct Stripe Two-Stage Payment, Refund, Capture, Cancel, Reconciliation &
//! Native Webhook Orchestration (`crates/ferqora-payment/src/stripe_ops.rs`).
//!
//! Critical Design Invariants:
//! 1. NEVER hold a PostgreSQL transaction or row lock open across outbound HTTP calls to Stripe.
//! 2. NEVER generate `pi_sbx_*` or `re_sbx_*` in production. Fail closed (`STRIPE_NOT_CONFIGURED`)
//!    when a merchant store has no configured Stripe account in production.
//! 3. NEVER overwrite an unknown provider outcome (timeout / network error / 5xx / 429) as a false
//!    permanent failure or retry with a new idempotency key — record `needs_reconciliation` so
//!    operators/workers can safely reconcile with the identical stable idempotency key.
//! 4. Native Stripe webhook verification supports multi-`v1` headers, unknown header fields (`v0=`),
//!    per-store `FQMF2`-decrypted active + rotation-grace secrets, `livemode` enforcement,
//!    optional merchant-direct `account` omission, and refund/dispute/manual-capture events.

use std::str::FromStr;

use chrono::Utc;
use ferqora_foundation::{
    verify_stripe_webhook_header_with_secrets, CurrencyCode, DomainError, Money, OrderId,
    OutboxEventId, PaymentAttemptId, PaymentIntentId, RefundId, RequestId, StoreId, UserId,
};
use ferqora_inventory::PgInventoryRepository;
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository, RedactedSecret};
use ferqora_promotion::PgPromotionRepository;
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

use crate::stripe_client::{
    CreateStripePaymentIntentRequest, CreateStripeRefundRequest, StripeHttpClient,
    StripePaymentIntentResponse,
};
use crate::stripe_config::{PgStripeConfigRepository, ResolvedStripeCredentials, StripeMode};
use crate::{
    initialize_provider_session, PaymentProvider, PgPaymentRepository, ProviderInitOutcome,
    RefundView, WebhookProcessResponse,
};

/// Server-side runtime context required for real outbound Stripe REST operations & `FQMF2`
/// decryption of per-store merchant credentials.
#[derive(Debug, Clone)]
pub struct StripeRuntimeContext {
    pub app_env: String,
    pub master_key: RedactedSecret,
    pub master_key_version: u16,
    /// Optional loopback-only Stripe API base URL override for local automated tests.
    /// Strictly rejected by `StripeHttpClient::new_for_local_test` in `production`.
    pub test_api_base_url: Option<String>,
}

impl StripeRuntimeContext {
    pub fn build_client(&self, api_version: &str) -> Result<StripeHttpClient, DomainError> {
        if let Some(ref base_url) = self.test_api_base_url {
            StripeHttpClient::new_for_local_test(&self.app_env, base_url, api_version)
        } else {
            StripeHttpClient::new_production(api_version)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StripeInitResult {
    pub outcome: ProviderInitOutcome,
    pub publishable_key: Option<String>,
    pub provider_account_ref: String,
    pub provider_mode: String,
    pub stripe_request_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaymentIntentStatusView {
    pub payment_intent_id: PaymentIntentId,
    pub order_id: OrderId,
    pub order_number: String,
    pub provider: String,
    pub provider_mode: String,
    pub provider_intent_ref: Option<String>,
    pub intent_status: String,
    pub order_status: String,
    pub order_payment_status: String,
    pub amount: Money,
    pub reconciled_with_provider: bool,
    pub last_reconciled_at: Option<chrono::DateTime<Utc>>,
}

/// Maps Stripe's PaymentIntent `status` into FERQORA's existing domain `(intent_status, checkout_status)`.
#[must_use]
pub fn map_stripe_pi_status(stripe_status: &str) -> (&'static str, &'static str) {
    match stripe_status {
        "succeeded" => ("captured", "confirmed"),
        "requires_capture" => ("authorized", "payment_pending"),
        "requires_action" => ("requires_action", "requires_action"),
        "processing" => ("processing", "payment_pending"),
        "canceled" => ("cancelled", "cancelled"),
        // requires_payment_method / requires_confirmation => awaiting customer confirmation in Elements
        _ => ("created", "payment_pending"),
    }
}

/// Initializes a `stripe_v1` PaymentIntent outside DB locks:
/// - When the store has an enabled `store_stripe_configs` row, decrypts the merchant's `FQMF2`
///   key and executes a real `POST /v1/payment_intents` against Stripe (`https://api.stripe.com`
///   or explicit non-prod loopback test server).
/// - When no store Stripe config exists:
///   - In `production`: FAILS CLOSED with `STRIPE_NOT_CONFIGURED` (zero `pi_sbx_*` stubs).
///   - In non-production (`development`/`test`): preserves backward compatibility for legacy
///     non-Stripe integration tests via `initialize_provider_session`.
#[allow(clippy::too_many_arguments)]
pub async fn initialize_stripe_intent_for_order(
    pool: &PgPool,
    runtime: Option<&StripeRuntimeContext>,
    store_id: StoreId,
    order_id: OrderId,
    order_number: &str,
    payment_intent_id: PaymentIntentId,
    payment_attempt_id: PaymentAttemptId,
    amount: Money,
    customer_email: Option<&str>,
    require_3ds_action: bool,
) -> Result<StripeInitResult, DomainError> {
    crate::capabilities::validate_payment_intent_for_provider(
        PaymentProvider::StripeV1,
        amount,
        None,
    )?;

    if let Some(rt) = runtime {
        let maybe_creds = PgStripeConfigRepository::resolve_active_credentials(
            pool,
            store_id,
            &rt.app_env,
            rt.master_key.expose_secret().as_bytes(),
        )
        .await?;

        if let Some(creds) = maybe_creds {
            return call_real_stripe_create_intent(
                rt,
                &creds,
                order_id,
                order_number,
                payment_intent_id,
                amount,
                customer_email,
            )
            .await;
        }

        if rt.app_env.eq_ignore_ascii_case("production") {
            return Err(DomainError::Validation {
                code: "STRIPE_NOT_CONFIGURED",
                message: "Stripe is not configured for this store; configure merchant Stripe credentials or use manual_v1".to_string(),
            });
        }
    }

    // Legacy non-production fallback for pre-P5-05 integration tests that do not configure a store Stripe account
    let outcome = initialize_provider_session(
        PaymentProvider::StripeV1,
        payment_intent_id,
        payment_attempt_id,
        require_3ds_action,
    );
    Ok(StripeInitResult {
        outcome,
        publishable_key: None,
        provider_account_ref: "acct_stripe_sandbox".to_string(),
        provider_mode: "test".to_string(),
        stripe_request_id: None,
    })
}

async fn call_real_stripe_create_intent(
    rt: &StripeRuntimeContext,
    creds: &ResolvedStripeCredentials,
    order_id: OrderId,
    order_number: &str,
    payment_intent_id: PaymentIntentId,
    amount: Money,
    customer_email: Option<&str>,
) -> Result<StripeInitResult, DomainError> {
    let client = rt.build_client(&creds.stripe_api_version)?;
    let idem_key = format!("fq-pi-{payment_intent_id}");
    let req = CreateStripePaymentIntentRequest {
        amount_minor: amount.amount_minor(),
        currency: amount.currency().as_str().to_string(),
        capture_method: creds.capture_method.as_str().to_string(),
        store_id: creds.store_id.to_string(),
        order_id: order_id.to_string(),
        order_number: order_number.to_string(),
        payment_intent_id: payment_intent_id.to_string(),
        customer_email: customer_email.map(ToOwned::to_owned),
        description: Some(format!("FERQORA Order {order_number}")),
    };

    let resp = client
        .create_payment_intent(&creds.secret_key, &idem_key, &req)
        .await
        .map_err(|e| e.to_domain_error())?;

    validate_stripe_intent_integrity(&resp, creds.mode, amount, creds.store_id, order_id)?;

    let (intent_status, checkout_status) = map_stripe_pi_status(&resp.status);
    let redirect_url = resp
        .next_action
        .as_ref()
        .and_then(|na| na.redirect_to_url.as_ref())
        .and_then(|r| r.url.clone());

    Ok(StripeInitResult {
        outcome: ProviderInitOutcome {
            provider_intent_ref: Some(resp.id),
            client_secret: resp.client_secret,
            redirect_url,
            intent_status: intent_status.to_string(),
            checkout_status: checkout_status.to_string(),
        },
        publishable_key: Some(creds.publishable_key.clone()),
        provider_account_ref: creds.stripe_account_id.clone(),
        provider_mode: creds.mode.as_str().to_string(),
        stripe_request_id: resp.stripe_request_id,
    })
}

fn validate_stripe_intent_integrity(
    resp: &StripePaymentIntentResponse,
    expected_mode: StripeMode,
    expected_amount: Money,
    expected_store_id: StoreId,
    expected_order_id: OrderId,
) -> Result<(), DomainError> {
    if resp.livemode != expected_mode.is_live() {
        return Err(DomainError::Conflict {
            code: "STRIPE_MODE_MISMATCH",
            message: format!(
                "Stripe PaymentIntent livemode={} does not match configured store mode '{}'",
                resp.livemode,
                expected_mode.as_str()
            ),
        });
    }
    if resp.amount != expected_amount.amount_minor() {
        return Err(DomainError::Conflict {
            code: "STRIPE_AMOUNT_MISMATCH",
            message: "Stripe PaymentIntent amount does not match authoritative order total"
                .to_string(),
        });
    }
    if !resp
        .currency
        .eq_ignore_ascii_case(expected_amount.currency().as_str())
    {
        return Err(DomainError::Conflict {
            code: "STRIPE_CURRENCY_MISMATCH",
            message: "Stripe PaymentIntent currency does not match authoritative order currency"
                .to_string(),
        });
    }
    if let Some(meta_store) = resp.metadata.get("store_id") {
        if meta_store != &expected_store_id.to_string() {
            return Err(DomainError::Forbidden {
                code: "STRIPE_TENANT_MISMATCH",
                message: "Stripe PaymentIntent metadata.store_id does not match store scope"
                    .to_string(),
            });
        }
    }
    if let Some(meta_order) = resp.metadata.get("order_id") {
        if meta_order != &expected_order_id.to_string() {
            return Err(DomainError::Conflict {
                code: "STRIPE_ORDER_MISMATCH",
                message: "Stripe PaymentIntent metadata.order_id does not match target order"
                    .to_string(),
            });
        }
    }
    Ok(())
}

/// Reconciles a `payment_intent` against live Stripe (`GET /v1/payment_intents/{id}`) when real
/// Stripe credentials are active, returning the authoritative server-side payment & order status.
/// Never trusts browser query params or client claims.
pub async fn reconcile_payment_intent_status(
    pool: &PgPool,
    runtime: &StripeRuntimeContext,
    scope: StoreScopeGuard,
    payment_intent_id: PaymentIntentId,
) -> Result<PaymentIntentStatusView, DomainError> {
    let store_id = scope.store_id();
    let store_uuid = store_id.as_uuid();

    type Row = (
        Uuid,
        String,
        String,
        String,
        Option<String>,
        String,
        String,
        String,
        String,
        i64,
        Option<chrono::DateTime<Utc>>,
    );
    let row: Row = sqlx::query_as(
        r#"
        SELECT pi.order_id, o.order_number, pi.provider, pi.provider_mode,
               pi.provider_intent_ref, pi.status, o.order_status, o.payment_status,
               trim(pi.currency), pi.amount_minor, pi.last_reconciled_at
          FROM payment_intents pi
          JOIN orders o ON o.store_id = pi.store_id AND o.id = pi.order_id
         WHERE pi.id = $1 AND pi.store_id = $2
        "#,
    )
    .bind(payment_intent_id.as_uuid())
    .bind(store_uuid)
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| DomainError::NotFound {
        code: "PAYMENT_INTENT_NOT_FOUND",
        message: "PaymentIntent not found for store".to_string(),
    })?;

    let order_id = OrderId::from_uuid(row.0);
    let order_number = row.1;
    let provider = row.2;
    let provider_mode = row.3;
    let provider_ref = row.4;
    let mut intent_status = row.5;
    let mut order_status = row.6;
    let mut order_payment_status = row.7;
    let currency = CurrencyCode::from_str(&row.8)?;
    let amount = Money::new(row.9, currency)?;
    let mut last_reconciled_at = row.10;
    let mut reconciled = false;

    if provider == "stripe_v1" {
        if let Some(ref pi_ref) = provider_ref {
            if pi_ref.starts_with("pi_") && !pi_ref.starts_with("pi_sbx_") {
                let mode = StripeMode::from_str(&provider_mode).unwrap_or(StripeMode::Test);
                if let Some(creds) = PgStripeConfigRepository::resolve_credentials_for_mode(
                    pool,
                    store_id,
                    mode,
                    &runtime.app_env,
                    runtime.master_key.expose_secret().as_bytes(),
                )
                .await?
                {
                    let client = runtime.build_client(&creds.stripe_api_version)?;
                    let remote = client
                        .retrieve_payment_intent(&creds.secret_key, pi_ref)
                        .await
                        .map_err(|e| e.to_domain_error())?;

                    validate_stripe_intent_integrity(&remote, mode, amount, store_id, order_id)?;

                    let (mapped_intent, _) = map_stripe_pi_status(&remote.status);
                    let now = Utc::now();
                    // Never downgrade an already captured/cancelled intent via retrieval
                    let next_status = if intent_status == "captured" || intent_status == "cancelled"
                    {
                        intent_status.clone()
                    } else if mapped_intent == "captured" {
                        // Authoritative payment capture & inventory commit occur via signed webhook
                        // or explicit server capture; retrieval marks processing/reconciled metadata.
                        if intent_status == "created" {
                            "processing".to_string()
                        } else {
                            intent_status.clone()
                        }
                    } else {
                        mapped_intent.to_string()
                    };

                    sqlx::query(
                        r#"
                        UPDATE payment_intents
                           SET status = CASE
                                            WHEN status IN ('captured', 'cancelled') THEN status
                                            WHEN status = 'authorized' AND $1 IN ('created', 'processing') THEN status
                                            ELSE $1
                                        END,
                               stripe_charge_id = COALESCE($2, stripe_charge_id),
                               stripe_request_id = COALESCE($3, stripe_request_id),
                               last_reconciled_at = $4,
                               updated_at = $4
                         WHERE id = $5 AND store_id = $6
                        "#,
                    )
                    .bind(&next_status)
                    .bind(&remote.latest_charge)
                    .bind(&remote.stripe_request_id)
                    .bind(now)
                    .bind(payment_intent_id.as_uuid())
                    .bind(store_uuid)
                    .execute(pool)
                    .await?;

                    let refreshed: (String, String, String) = sqlx::query_as(
                        r#"
                        SELECT pi.status, o.order_status, o.payment_status
                          FROM payment_intents pi
                          JOIN orders o ON o.store_id = pi.store_id AND o.id = pi.order_id
                         WHERE pi.id = $1 AND pi.store_id = $2
                        "#,
                    )
                    .bind(payment_intent_id.as_uuid())
                    .bind(store_uuid)
                    .fetch_one(pool)
                    .await?;

                    intent_status = refreshed.0;
                    order_status = refreshed.1;
                    order_payment_status = refreshed.2;
                    last_reconciled_at = Some(now);
                    reconciled = true;
                }
            }
        }
    }

    Ok(PaymentIntentStatusView {
        payment_intent_id,
        order_id,
        order_number,
        provider,
        provider_mode,
        provider_intent_ref: provider_ref,
        intent_status,
        order_status,
        order_payment_status,
        amount,
        reconciled_with_provider: reconciled,
        last_reconciled_at,
    })
}

/// Captures an authorized manual-capture Stripe PaymentIntent (`POST /v1/payment_intents/{id}/capture`)
/// without holding a DB transaction open across the HTTP call. Prevents double-capture and forbids
/// capturing cancelled orders.
#[allow(clippy::too_many_arguments)]
pub async fn capture_stripe_payment_intent(
    pool: &PgPool,
    runtime: &StripeRuntimeContext,
    scope: StoreScopeGuard,
    actor_id: UserId,
    request_id: RequestId,
    order_id: OrderId,
    payment_intent_id: PaymentIntentId,
    idempotency_key: &str,
    amount_to_capture: Option<Money>,
) -> Result<PaymentIntentStatusView, DomainError> {
    let store_id = scope.store_id();
    let store_uuid = store_id.as_uuid();

    type LockRow = (String, String, Option<String>, String, String, i64, String);
    let row: LockRow = sqlx::query_as(
        r#"
        SELECT pi.provider, pi.provider_mode, pi.provider_intent_ref, pi.status,
               trim(pi.currency), pi.amount_minor, o.order_status
          FROM payment_intents pi
          JOIN orders o ON o.store_id = pi.store_id AND o.id = pi.order_id
         WHERE pi.id = $1 AND pi.store_id = $2 AND pi.order_id = $3
        "#,
    )
    .bind(payment_intent_id.as_uuid())
    .bind(store_uuid)
    .bind(order_id.as_uuid())
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| DomainError::NotFound {
        code: "PAYMENT_INTENT_NOT_FOUND",
        message: "PaymentIntent not found for order".to_string(),
    })?;

    let (provider, mode_str, pi_ref_opt, pi_status, curr_str, amount_minor, order_status) = row;
    if provider != "stripe_v1" {
        return Err(DomainError::Validation {
            code: "INVALID_PAYMENT_PROVIDER",
            message: "Capture endpoint only applies to stripe_v1 payment intents".to_string(),
        });
    }
    if order_status == "cancelled" || pi_status == "cancelled" {
        return Err(DomainError::Conflict {
            code: "ORDER_CANCELLED",
            message: "Cannot capture payment for a cancelled order".to_string(),
        });
    }
    if pi_status == "captured" {
        return Err(DomainError::Conflict {
            code: "PAYMENT_ALREADY_CAPTURED",
            message: "PaymentIntent has already been captured".to_string(),
        });
    }
    if pi_status != "authorized" {
        return Err(DomainError::Conflict {
            code: "PAYMENT_NOT_CAPTURABLE",
            message: format!("PaymentIntent in '{pi_status}' status cannot be captured"),
        });
    }

    let pi_ref = pi_ref_opt.ok_or_else(|| DomainError::Conflict {
        code: "MISSING_PROVIDER_INTENT_REF",
        message: "PaymentIntent lacks provider_intent_ref".to_string(),
    })?;
    let currency = CurrencyCode::from_str(&curr_str)?;
    let capture_minor = if let Some(amt) = amount_to_capture {
        if amt.currency() != currency {
            return Err(DomainError::CurrencyMismatch {
                expected: currency,
                actual: amt.currency(),
            });
        }
        if amt.amount_minor() <= 0 || amt.amount_minor() > amount_minor {
            return Err(DomainError::Validation {
                code: "INVALID_CAPTURE_AMOUNT",
                message: "Capture amount must be > 0 and <= authorized amount".to_string(),
            });
        }
        Some(amt.amount_minor())
    } else {
        None
    };

    let mode = StripeMode::from_str(&mode_str)?;
    let creds = PgStripeConfigRepository::resolve_credentials_for_mode(
        pool,
        store_id,
        mode,
        &runtime.app_env,
        runtime.master_key.expose_secret().as_bytes(),
    )
    .await?
    .ok_or_else(|| DomainError::Validation {
        code: "STRIPE_NOT_CONFIGURED",
        message: "Merchant Stripe credentials not configured for this mode".to_string(),
    })?;

    let client = runtime.build_client(&creds.stripe_api_version)?;
    let resp = client
        .capture_payment_intent(
            &creds.secret_key,
            &format!("fq-cap-{payment_intent_id}-{idempotency_key}"),
            &pi_ref,
            capture_minor,
        )
        .await
        .map_err(|e| match e {
            crate::stripe_client::StripeClientError::InvalidRequest {
                ref code,
                ref message,
                ..
            } if code == "payment_intent_unexpected_state"
                || message
                    .to_ascii_lowercase()
                    .contains("already been captured") =>
            {
                DomainError::Conflict {
                    code: "PAYMENT_ALREADY_CAPTURED",
                    message: message.clone(),
                }
            }
            other => other.to_domain_error(),
        })?;

    if resp.livemode != creds.mode.is_live() {
        return Err(DomainError::Conflict {
            code: "STRIPE_MODE_MISMATCH",
            message: format!(
                "Stripe capture response livemode={} does not match configured store mode '{}'",
                resp.livemode,
                creds.mode.as_str()
            ),
        });
    }
    if !resp.currency.eq_ignore_ascii_case(currency.as_str()) {
        return Err(DomainError::Conflict {
            code: "STRIPE_CURRENCY_MISMATCH",
            message: "Stripe capture response currency does not match authoritative order currency"
                .to_string(),
        });
    }

    let captured_minor = if resp.amount_received > 0 {
        resp.amount_received
    } else {
        capture_minor.unwrap_or(amount_minor)
    };
    if captured_minor <= 0 || captured_minor > amount_minor {
        return Err(DomainError::Conflict {
            code: "STRIPE_AMOUNT_MISMATCH",
            message: "Stripe capture response amount is outside authoritative order bounds"
                .to_string(),
        });
    }

    let mut tx = pool.begin().await?;
    let locked_status: Option<(String,)> = sqlx::query_as(
        "SELECT status FROM payment_intents WHERE id = $1 AND store_id = $2 FOR UPDATE",
    )
    .bind(payment_intent_id.as_uuid())
    .bind(store_uuid)
    .fetch_optional(&mut *tx)
    .await?;

    let (already_staff_captured,): (bool,) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM audit_events WHERE store_id = $1 AND target_id = $2 AND action = 'payment.stripe_captured')",
    )
    .bind(store_uuid)
    .bind(order_id.to_string())
    .fetch_one(&mut *tx)
    .await?;

    let can_commit_capture = match locked_status.as_ref().map(|r| r.0.as_str()) {
        Some("authorized") => !already_staff_captured,
        // If `stripe listen` delivered `payment_intent.succeeded` while this winning capture HTTP
        // response was in flight, allow the single winning staff capture to finalize metadata
        // without duplicating the `payment_transactions(kind='capture')` row.
        Some("captured") => !already_staff_captured,
        _ => false,
    };

    if !can_commit_capture {
        tx.rollback().await?;
        return Err(DomainError::Conflict {
            code: "PAYMENT_ALREADY_CAPTURED",
            message: "PaymentIntent was concurrently captured or transitioned before commit"
                .to_string(),
        });
    }

    sqlx::query(
        r#"
        UPDATE payment_intents
           SET status = 'captured',
               captured_amount_minor = $1,
               stripe_charge_id = COALESCE($2, stripe_charge_id),
               stripe_request_id = COALESCE($3, stripe_request_id),
               last_reconciled_at = now(),
               version = version + 1,
               updated_at = now()
         WHERE id = $4 AND store_id = $5
        "#,
    )
    .bind(captured_minor)
    .bind(&resp.latest_charge)
    .bind(&resp.stripe_request_id)
    .bind(payment_intent_id.as_uuid())
    .bind(store_uuid)
    .execute(&mut *tx)
    .await?;

    let (existing_cap_tx,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM payment_transactions WHERE store_id = $1 AND payment_intent_id = $2 AND kind = 'capture'",
    )
    .bind(store_uuid)
    .bind(payment_intent_id.as_uuid())
    .fetch_one(&mut *tx)
    .await?;

    if existing_cap_tx == 0 {
        sqlx::query(
            r#"
            INSERT INTO payment_transactions (
                store_id, payment_intent_id, provider, provider_account_ref,
                provider_transaction_ref, kind, currency, amount_minor, status, raw_metadata
            ) VALUES ($1, $2, 'stripe_v1', $3, $4, 'capture', $5, $6, 'succeeded', $7)
            ON CONFLICT (provider, provider_account_ref, provider_transaction_ref) DO NOTHING
            "#,
        )
        .bind(store_uuid)
        .bind(payment_intent_id.as_uuid())
        .bind(&creds.stripe_account_id)
        .bind(resp.latest_charge.as_deref().unwrap_or(resp.id.as_str()))
        .bind(currency.as_str())
        .bind(captured_minor)
        .bind(serde_json::json!({ "stripe_request_id": resp.stripe_request_id }))
        .execute(&mut *tx)
        .await?;
    }

    sqlx::query(
        "UPDATE orders SET order_status = 'confirmed', payment_status = 'paid', version = version + 1, updated_at = now() WHERE store_id = $1 AND id = $2",
    )
    .bind(store_uuid)
    .bind(order_id.as_uuid())
    .execute(&mut *tx)
    .await?;

    let _ = PgInventoryRepository::commit_reservations_for_order_in_tx(
        &mut tx,
        scope,
        order_id,
        Some(payment_intent_id),
    )
    .await?;

    PgAuditRepository::record_in_tx(
        &mut tx,
        &NewAuditEvent {
            store_id: Some(store_id),
            actor_type: AuditActorType::Staff,
            actor_id: actor_id.to_string(),
            action: "payment.stripe_captured".to_string(),
            target_type: "order".to_string(),
            target_id: order_id.to_string(),
            request_id,
            ip_hash: None,
            metadata: serde_json::json!({
                "payment_intent_id": payment_intent_id,
                "provider_intent_ref": pi_ref,
                "captured_amount_minor": captured_minor,
                "stripe_request_id": resp.stripe_request_id
            }),
        },
    )
    .await?;

    tx.commit().await?;
    reconcile_payment_intent_status(pool, runtime, scope, payment_intent_id).await
}

/// Cancels an uncaptured Stripe PaymentIntent (`POST /v1/payment_intents/{id}/cancel`) and
/// releases held inventory/coupon reservations cleanly.
#[allow(clippy::too_many_arguments)]
pub async fn cancel_stripe_payment_intent(
    pool: &PgPool,
    runtime: &StripeRuntimeContext,
    scope: StoreScopeGuard,
    actor_id: UserId,
    request_id: RequestId,
    order_id: OrderId,
    payment_intent_id: PaymentIntentId,
    idempotency_key: &str,
    reason: &str,
) -> Result<PaymentIntentStatusView, DomainError> {
    let store_id = scope.store_id();
    let store_uuid = store_id.as_uuid();

    type Row = (String, String, Option<String>, String);
    let row: Row = sqlx::query_as(
        r#"
        SELECT provider, provider_mode, provider_intent_ref, status
          FROM payment_intents
         WHERE id = $1 AND store_id = $2 AND order_id = $3
        "#,
    )
    .bind(payment_intent_id.as_uuid())
    .bind(store_uuid)
    .bind(order_id.as_uuid())
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| DomainError::NotFound {
        code: "PAYMENT_INTENT_NOT_FOUND",
        message: "PaymentIntent not found for order".to_string(),
    })?;

    let (provider, mode_str, pi_ref_opt, pi_status) = row;
    if provider != "stripe_v1" {
        return Err(DomainError::Validation {
            code: "INVALID_PAYMENT_PROVIDER",
            message: "Cancel endpoint only applies to stripe_v1 payment intents".to_string(),
        });
    }
    if pi_status == "captured" {
        return Err(DomainError::Conflict {
            code: "CANNOT_CANCEL_CAPTURED_PAYMENT",
            message: "Cannot cancel an already captured PaymentIntent; issue a refund instead"
                .to_string(),
        });
    }
    if pi_status == "cancelled" {
        return reconcile_payment_intent_status(pool, runtime, scope, payment_intent_id).await;
    }

    let pi_ref = pi_ref_opt.ok_or_else(|| DomainError::Conflict {
        code: "MISSING_PROVIDER_INTENT_REF",
        message: "PaymentIntent lacks provider_intent_ref".to_string(),
    })?;
    let mode = StripeMode::from_str(&mode_str)?;
    let creds = PgStripeConfigRepository::resolve_credentials_for_mode(
        pool,
        store_id,
        mode,
        &runtime.app_env,
        runtime.master_key.expose_secret().as_bytes(),
    )
    .await?
    .ok_or_else(|| DomainError::Validation {
        code: "STRIPE_NOT_CONFIGURED",
        message: "Merchant Stripe credentials not configured for this mode".to_string(),
    })?;

    let client = runtime.build_client(&creds.stripe_api_version)?;
    let resp = client
        .cancel_payment_intent(
            &creds.secret_key,
            &format!("fq-can-{payment_intent_id}-{idempotency_key}"),
            &pi_ref,
            Some(reason),
        )
        .await
        .map_err(|e| e.to_domain_error())?;

    if resp.livemode != creds.mode.is_live() {
        return Err(DomainError::Conflict {
            code: "STRIPE_MODE_MISMATCH",
            message: format!(
                "Stripe cancel response livemode={} does not match configured store mode '{}'",
                resp.livemode,
                creds.mode.as_str()
            ),
        });
    }

    let mut tx = pool.begin().await?;
    let updated_rows = sqlx::query(
        "UPDATE payment_intents SET status = 'cancelled', stripe_request_id = COALESCE($1, stripe_request_id), last_reconciled_at = now(), version = version + 1, updated_at = now() WHERE id = $2 AND store_id = $3 AND status NOT IN ('captured', 'cancelled')",
    )
    .bind(&resp.stripe_request_id)
    .bind(payment_intent_id.as_uuid())
    .bind(store_uuid)
    .execute(&mut *tx)
    .await?
    .rows_affected();

    if updated_rows == 0 {
        let current_status: Option<(String,)> =
            sqlx::query_as("SELECT status FROM payment_intents WHERE id = $1 AND store_id = $2")
                .bind(payment_intent_id.as_uuid())
                .bind(store_uuid)
                .fetch_optional(&mut *tx)
                .await?;
        tx.rollback().await?;
        if matches!(
            current_status.as_ref().map(|r| r.0.as_str()),
            Some("captured")
        ) {
            return Err(DomainError::Conflict {
                code: "CANNOT_CANCEL_CAPTURED_PAYMENT",
                message: "PaymentIntent was concurrently captured and cannot be cancelled"
                    .to_string(),
            });
        }
        return reconcile_payment_intent_status(pool, runtime, scope, payment_intent_id).await;
    }

    sqlx::query(
        "UPDATE orders SET order_status = 'cancelled', payment_status = 'voided', cancelled_at = now(), cancellation_reason = $1, version = version + 1, updated_at = now() WHERE store_id = $2 AND id = $3",
    )
    .bind(reason.trim())
    .bind(store_uuid)
    .bind(order_id.as_uuid())
    .execute(&mut *tx)
    .await?;

    PgInventoryRepository::release_reservations_for_order_in_tx(
        &mut tx,
        scope,
        order_id,
        "payment_canceled",
    )
    .await?;
    PgPromotionRepository::release_redemptions_for_order_in_tx(
        &mut tx,
        scope,
        order_id,
        "payment_canceled",
        false,
    )
    .await?;

    PgAuditRepository::record_in_tx(
        &mut tx,
        &NewAuditEvent {
            store_id: Some(store_id),
            actor_type: AuditActorType::Staff,
            actor_id: actor_id.to_string(),
            action: "payment.stripe_cancelled".to_string(),
            target_type: "order".to_string(),
            target_id: order_id.to_string(),
            request_id,
            ip_hash: None,
            metadata: serde_json::json!({
                "payment_intent_id": payment_intent_id,
                "provider_intent_ref": pi_ref,
                "reason": reason.trim(),
                "stripe_request_id": resp.stripe_request_id
            }),
        },
    )
    .await?;

    tx.commit().await?;
    reconcile_payment_intent_status(pool, runtime, scope, payment_intent_id).await
}

/// Executes a two-stage refund that NEVER holds a PostgreSQL transaction open across Stripe HTTP:
/// 1. Stage 1 Tx (`FOR UPDATE` on `payment_intents`): verifies refundable ceiling across BOTH
///    `succeeded` AND `pending` refunds (preventing concurrent over-refund!), persists immutable
///    `payment_refunds` row with stable `idempotency_key`, commits Tx.
/// 2. Outside Tx: if `stripe_v1` with merchant Stripe credentials & real `pi_*` ref, calls real
///    `POST /v1/refunds` with stable `Idempotency-Key: fq-re-{refund_id}`.
/// 3. Stage 2 Tx: reconciles `succeeded`, `pending` (`pending_provider`), unknown outcome
///    (`needs_reconciliation` — NEVER false permanent fail, NEVER new idempotency key!), or
///    definitive pre-execution `4xx` failure (`failed`, releasing ceiling).
#[allow(clippy::too_many_arguments)]
pub async fn execute_stripe_aware_refund(
    pool: &PgPool,
    runtime: &StripeRuntimeContext,
    scope: StoreScopeGuard,
    actor_id: UserId,
    request_id: RequestId,
    order_id: OrderId,
    payment_intent_id: PaymentIntentId,
    idempotency_key: &str,
    amount: Money,
    reason: &str,
) -> Result<RefundView, DomainError> {
    if amount.amount_minor() <= 0 {
        return Err(DomainError::Validation {
            code: "INVALID_REFUND_AMOUNT",
            message: "Refund amount_minor must be > 0".to_string(),
        });
    }
    let reason_trimmed = reason.trim();
    if reason_trimmed.len() < 3 || reason_trimmed.len() > 500 {
        return Err(DomainError::Validation {
            code: "INVALID_REFUND_REASON",
            message: "Refund reason must be between 3 and 500 characters".to_string(),
        });
    }

    let store_id = scope.store_id();
    let store_uuid = store_id.as_uuid();

    // Inspect whether this payment intent is a real Stripe PaymentIntent backed by store credentials
    type MetaRow = (String, String, Option<String>, String, String, i64, String);
    let meta: MetaRow = sqlx::query_as(
        r#"
        SELECT provider, provider_mode, provider_intent_ref, provider_account_ref,
               trim(currency), captured_amount_minor, status
          FROM payment_intents
         WHERE id = $1 AND store_id = $2 AND order_id = $3
        "#,
    )
    .bind(payment_intent_id.as_uuid())
    .bind(store_uuid)
    .bind(order_id.as_uuid())
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| DomainError::NotFound {
        code: "PAYMENT_INTENT_NOT_FOUND",
        message: "PaymentIntent not found for order in store scope".to_string(),
    })?;

    let (provider, mode_str, pi_ref_opt, account_ref, curr_str, captured_minor, intent_status) =
        meta;

    let use_real_stripe = if provider == "stripe_v1" {
        if let Some(ref pi_ref) = pi_ref_opt {
            if pi_ref.starts_with("pi_") && !pi_ref.starts_with("pi_sbx_") {
                true
            } else if runtime.app_env.eq_ignore_ascii_case("production") {
                return Err(DomainError::Validation {
                    code: "STRIPE_NOT_CONFIGURED",
                    message: "Cannot refund non-Stripe synthetic payment intent in production"
                        .to_string(),
                });
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    };

    if !use_real_stripe {
        // Offline manual_v1 or legacy non-production test intent
        let mut tx = pool.begin().await?;
        let view = PgPaymentRepository::execute_reconciled_refund_in_tx(
            &mut tx,
            scope,
            actor_id,
            request_id,
            order_id,
            payment_intent_id,
            idempotency_key,
            amount,
            reason_trimmed,
        )
        .await?;
        tx.commit().await?;
        return Ok(view);
    }

    let pi_ref = pi_ref_opt.ok_or_else(|| DomainError::Conflict {
        code: "MISSING_PROVIDER_INTENT_REF",
        message: "Stripe PaymentIntent missing provider_intent_ref".to_string(),
    })?;
    let mode = StripeMode::from_str(&mode_str)?;
    let creds = PgStripeConfigRepository::resolve_credentials_for_mode(
        pool,
        store_id,
        mode,
        &runtime.app_env,
        runtime.master_key.expose_secret().as_bytes(),
    )
    .await?
    .ok_or_else(|| DomainError::Validation {
        code: "STRIPE_NOT_CONFIGURED",
        message: "Merchant Stripe credentials not configured for refund mode".to_string(),
    })?;

    // STAGE 1: Atomically lock PaymentIntent, check ceiling across succeeded + pending refunds,
    // and reserve an immutable `payment_refunds` row with status='pending'.
    let refund_id = RefundId::new();
    let created_at = Utc::now();
    {
        let mut tx = pool.begin().await?;
        let locked: (String, i64, String) = sqlx::query_as(
            "SELECT trim(currency), captured_amount_minor, status FROM payment_intents WHERE id = $1 AND store_id = $2 FOR UPDATE",
        )
        .bind(payment_intent_id.as_uuid())
        .bind(store_uuid)
        .fetch_one(&mut *tx)
        .await?;

        if locked.2 != "captured" && locked.2 != "partially_captured" {
            return Err(DomainError::Conflict {
                code: "PAYMENT_INTENT_NOT_CAPTURED",
                message: format!("Cannot refund PaymentIntent in '{}' status", locked.2),
            });
        }
        let intent_curr = CurrencyCode::from_str(&locked.0)?;
        if amount.currency() != intent_curr {
            return Err(DomainError::CurrencyMismatch {
                expected: intent_curr,
                actual: amount.currency(),
            });
        }

        // Reserve ceiling across ALL non-failed refunds (succeeded + processing + approved!)
        let (committed_or_pending_minor,): (i64,) = sqlx::query_as(
            r#"
            SELECT COALESCE(SUM(amount_minor), 0)::BIGINT
              FROM payment_refunds
             WHERE store_id = $1
               AND payment_intent_id = $2
               AND status IN ('succeeded', 'processing', 'approved', 'requested')
            "#,
        )
        .bind(store_uuid)
        .bind(payment_intent_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;

        if committed_or_pending_minor
            .checked_add(amount.amount_minor())
            .is_none_or(|sum| sum > locked.1)
        {
            return Err(DomainError::Conflict {
                code: "REFUND_EXCEEDS_CAPTURED_AMOUNT",
                message:
                    "Cumulative succeeded and in-flight refunds exceed captured payment amount"
                        .to_string(),
            });
        }

        let order_tax_row: Option<(i64, i64, Option<Uuid>, Option<serde_json::Value>)> =
            sqlx::query_as(
                "SELECT total_minor, tax_minor, fx_quote_id, fx_snapshot_json FROM orders WHERE store_id = $1 AND id = $2",
            )
            .bind(store_uuid)
            .bind(order_id.as_uuid())
            .fetch_optional(&mut *tx)
            .await?;
        let (orig_gross, orig_tax, ord_fx_qid, ord_fx_snap) =
            order_tax_row.unwrap_or((locked.1, 0, None, None));
        let (prev_refunded_gross, prev_refunded_tax): (i64, i64) = sqlx::query_as(
            r#"
            SELECT COALESCE(SUM(amount_minor), 0)::bigint,
                   COALESCE(SUM(tax_refund_minor), 0)::bigint
              FROM payment_refunds
             WHERE store_id = $1 AND order_id = $2 AND status IN ('succeeded', 'processing')
            "#,
        )
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;
        let refund_den_gross = if ord_fx_snap.is_some() {
            locked.1
        } else {
            orig_gross
        };
        let tax_alloc = crate::compute_pro_rata_refund_tax(
            order_id.as_uuid(),
            amount.currency(),
            refund_den_gross,
            orig_tax,
            prev_refunded_gross,
            prev_refunded_tax,
            amount.amount_minor(),
        )?;
        let tax_alloc_json =
            serde_json::to_value(&tax_alloc).unwrap_or_else(|_| serde_json::json!({}));
        let fx_refund_snap = ord_fx_snap.map(|snap| {
            let orig_base_minor = snap["source_amount_minor"].as_i64().unwrap_or(orig_gross);
            let orig_conv_minor = snap["converted_amount_minor"].as_i64().unwrap_or(locked.1);
            let orig_fee_minor = snap["fee_total_minor"].as_i64().unwrap_or(0);
            let alloc_base_minor = if orig_conv_minor > 0 {
                let num = i128::from(orig_base_minor) * i128::from(amount.amount_minor());
                let den = i128::from(orig_conv_minor);
                i64::try_from((num + (den / 2)) / den).unwrap_or(orig_base_minor)
            } else {
                0
            };
            let alloc_fee_minor = if orig_conv_minor > 0 {
                let num = i128::from(orig_fee_minor) * i128::from(amount.amount_minor());
                let den = i128::from(orig_conv_minor);
                i64::try_from((num + (den / 2)) / den).unwrap_or(orig_fee_minor)
            } else {
                0
            };
            serde_json::json!({
                "historical_order_fx_snapshot": snap,
                "refund_amount_minor": amount.amount_minor(),
                "refund_currency": amount.currency().as_str(),
                "allocated_base_currency_minor": alloc_base_minor,
                "allocated_fx_fee_minor": alloc_fee_minor,
                "used_historical_snapshot": true,
            })
        });

        sqlx::query(
            r#"
            INSERT INTO payment_refunds (
                id, store_id, order_id, payment_intent_id, idempotency_key,
                provider_refund_ref, provider_status, currency, amount_minor,
                tax_refund_minor, tax_allocation_snapshot_json, credit_note_ref,
                fx_quote_id, fx_refund_snapshot_json,
                reason, status, reconciliation_status, requested_by, approved_by, created_at
            ) VALUES ($1, $2, $3, $4, $5, NULL, 'pending', $6, $7, $8, $9, $10, $14, $15, $11, 'processing', 'pending_provider', $12, $12, $13)
            "#,
        )
        .bind(refund_id.as_uuid())
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .bind(payment_intent_id.as_uuid())
        .bind(idempotency_key)
        .bind(amount.currency().as_str())
        .bind(amount.amount_minor())
        .bind(tax_alloc.refund_tax_minor)
        .bind(&tax_alloc_json)
        .bind(&tax_alloc.credit_note_ref)
        .bind(reason_trimmed)
        .bind(actor_id.as_uuid())
        .bind(created_at)
        .bind(ord_fx_qid)
        .bind(&fx_refund_snap)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
    }

    // STAGE 2 (OUTSIDE DB LOCKS): Call real `POST /v1/refunds` with stable idempotency key!
    let client = runtime.build_client(&creds.stripe_api_version)?;
    let stripe_idem = format!("fq-re-{refund_id}");
    let stripe_req = CreateStripeRefundRequest {
        provider_payment_intent_id: pi_ref,
        amount_minor: amount.amount_minor(),
        reason: Some(reason_trimmed.to_string()),
        store_id: store_id.to_string(),
        order_id: order_id.to_string(),
        ferqora_refund_id: refund_id.to_string(),
    };

    match client
        .create_refund(&creds.secret_key, &stripe_idem, &stripe_req)
        .await
    {
        Ok(stripe_ref) => {
            if stripe_ref.amount != amount.amount_minor()
                || !stripe_ref
                    .currency
                    .eq_ignore_ascii_case(amount.currency().as_str())
            {
                return Err(DomainError::Conflict {
                    code: "STRIPE_REFUND_AMOUNT_OR_CURRENCY_MISMATCH",
                    message:
                        "Stripe refund response amount or currency does not match requested refund"
                            .to_string(),
                });
            }
            let remote_status = stripe_ref
                .status
                .as_deref()
                .unwrap_or("pending")
                .to_ascii_lowercase();
            let is_succeeded = remote_status == "succeeded";
            let is_failed = remote_status == "failed" || remote_status == "canceled";

            let mut tx = pool.begin().await?;
            if is_succeeded {
                let _ = sqlx::query(
                    r#"
                    UPDATE payment_refunds
                       SET provider_refund_ref = $1,
                           provider_status = 'succeeded',
                           status = 'succeeded',
                           reconciliation_status = 'reconciled',
                           stripe_request_id = $2,
                           updated_at = now()
                     WHERE id = $3 AND store_id = $4
                    "#,
                )
                .bind(&stripe_ref.id)
                .bind(&stripe_ref.stripe_request_id)
                .bind(refund_id.as_uuid())
                .bind(store_uuid)
                .execute(&mut *tx)
                .await?;

                let inserted_tx = sqlx::query(
                    r#"
                    INSERT INTO payment_transactions (
                        store_id, payment_intent_id, provider, provider_account_ref,
                        provider_transaction_ref, kind, currency, amount_minor, status, raw_metadata
                    ) VALUES ($1, $2, 'stripe_v1', $3, $4, 'refund', $5, $6, 'succeeded', $7)
                    ON CONFLICT (provider, provider_account_ref, provider_transaction_ref) DO NOTHING
                    "#,
                )
                .bind(store_uuid)
                .bind(payment_intent_id.as_uuid())
                .bind(&account_ref)
                .bind(&stripe_ref.id)
                .bind(amount.currency().as_str())
                .bind(amount.amount_minor())
                .bind(serde_json::json!({
                    "refund_id": refund_id,
                    "stripe_request_id": stripe_ref.stripe_request_id,
                    "reason": reason_trimmed
                }))
                .execute(&mut *tx)
                .await?
                .rows_affected();

                if inserted_tx > 0 {
                    let (new_refunded_minor,): (i64,) = sqlx::query_as(
                        "SELECT refunded_amount_minor FROM payment_intents WHERE id = $1 AND store_id = $2",
                    )
                    .bind(payment_intent_id.as_uuid())
                    .bind(store_uuid)
                    .fetch_one(&mut *tx)
                    .await?;

                    let new_order_pay_status = if new_refunded_minor >= captured_minor {
                        "refunded"
                    } else {
                        "partially_refunded"
                    };
                    sqlx::query(
                        "UPDATE orders SET payment_status = $1, version = version + 1, updated_at = now() WHERE store_id = $2 AND id = $3",
                    )
                    .bind(new_order_pay_status)
                    .bind(store_uuid)
                    .bind(order_id.as_uuid())
                    .execute(&mut *tx)
                    .await?;

                    sqlx::query(
                        r#"
                        INSERT INTO outbox_events (
                            id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
                        ) VALUES ($1, $2, 'refund.created.v1', 'order', $3, $4, 10)
                        "#,
                    )
                    .bind(OutboxEventId::new().as_uuid())
                    .bind(store_uuid)
                    .bind(order_id.as_uuid())
                    .bind(serde_json::json!({
                        "order_id": order_id,
                        "refund_id": refund_id,
                        "provider_refund_ref": stripe_ref.id,
                        "amount_minor": amount.amount_minor(),
                        "currency": amount.currency().as_str(),
                        "stripe_request_id": stripe_ref.stripe_request_id
                    }))
                    .execute(&mut *tx)
                    .await?;
                }

                PgAuditRepository::record_in_tx(
                    &mut tx,
                    &NewAuditEvent {
                        store_id: Some(store_id),
                        actor_type: AuditActorType::Staff,
                        actor_id: actor_id.to_string(),
                        action: "payment.stripe_refund_succeeded".to_string(),
                        target_type: "order".to_string(),
                        target_id: order_id.to_string(),
                        request_id,
                        ip_hash: None,
                        metadata: serde_json::json!({
                            "refund_id": refund_id,
                            "provider_refund_ref": stripe_ref.id,
                            "amount_minor": amount.amount_minor(),
                            "currency": curr_str,
                            "stripe_request_id": stripe_ref.stripe_request_id
                        }),
                    },
                )
                .await?;
                tx.commit().await?;

                Ok(RefundView {
                    id: refund_id,
                    order_id,
                    payment_intent_id,
                    provider_refund_ref: stripe_ref.id,
                    amount,
                    status: "succeeded".to_string(),
                    reason: reason_trimmed.to_string(),
                    created_at,
                })
            } else if is_failed {
                sqlx::query(
                    r#"
                    UPDATE payment_refunds
                       SET provider_refund_ref = $1,
                           provider_status = $2,
                           status = 'failed',
                           reconciliation_status = 'failed',
                           provider_error_code = $3,
                           stripe_request_id = $4,
                           updated_at = now()
                     WHERE id = $5 AND store_id = $6
                    "#,
                )
                .bind(&stripe_ref.id)
                .bind(&remote_status)
                .bind(
                    stripe_ref
                        .failure_reason
                        .as_deref()
                        .unwrap_or("stripe_refund_failed"),
                )
                .bind(&stripe_ref.stripe_request_id)
                .bind(refund_id.as_uuid())
                .bind(store_uuid)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;

                Err(DomainError::Conflict {
                    code: "STRIPE_REFUND_FAILED",
                    message: format!(
                        "Stripe rejected refund ({})",
                        stripe_ref
                            .failure_reason
                            .as_deref()
                            .unwrap_or(&remote_status)
                    ),
                })
            } else {
                // Pending on Stripe (asynchronous bank/card rail) — keep processing & await webhook
                sqlx::query(
                    r#"
                    UPDATE payment_refunds
                       SET provider_refund_ref = $1,
                           provider_status = $2,
                           status = 'processing',
                           reconciliation_status = 'pending_provider',
                           stripe_request_id = $3,
                           updated_at = now()
                     WHERE id = $4 AND store_id = $5
                    "#,
                )
                .bind(&stripe_ref.id)
                .bind(&remote_status)
                .bind(&stripe_ref.stripe_request_id)
                .bind(refund_id.as_uuid())
                .bind(store_uuid)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;

                Ok(RefundView {
                    id: refund_id,
                    order_id,
                    payment_intent_id,
                    provider_refund_ref: stripe_ref.id,
                    amount,
                    status: "processing".to_string(),
                    reason: reason_trimmed.to_string(),
                    created_at,
                })
            }
        }
        Err(stripe_err) => {
            let mut tx = pool.begin().await?;
            if stripe_err.is_unknown_outcome() {
                // CRITICAL: Unknown outcome (timeout / network failure / 5xx / 429).
                // Keep `status = 'pending'` so refundable ceiling stays locked and queue for
                // reconciliation using the SAME `fq-re-{refund_id}` idempotency key!
                sqlx::query(
                    r#"
                    UPDATE payment_refunds
                       SET reconciliation_status = 'needs_reconciliation',
                           provider_error_code = $1,
                           updated_at = now()
                     WHERE id = $2 AND store_id = $3
                    "#,
                )
                .bind(stripe_err.stripe_error_code())
                .bind(refund_id.as_uuid())
                .bind(store_uuid)
                .execute(&mut *tx)
                .await?;

                sqlx::query(
                    r#"
                    INSERT INTO outbox_events (
                        id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
                    ) VALUES ($1, $2, 'payment.refund_reconciliation_required.v1', 'order', $3, $4, 10)
                    "#,
                )
                .bind(OutboxEventId::new().as_uuid())
                .bind(store_uuid)
                .bind(order_id.as_uuid())
                .bind(serde_json::json!({
                    "order_id": order_id,
                    "payment_intent_id": payment_intent_id,
                    "refund_id": refund_id,
                    "stripe_idempotency_key": stripe_idem,
                    "error_code": stripe_err.stripe_error_code(),
                    "intent_status": intent_status
                }))
                .execute(&mut *tx)
                .await?;

                PgAuditRepository::record_in_tx(
                    &mut tx,
                    &NewAuditEvent {
                        store_id: Some(store_id),
                        actor_type: AuditActorType::Staff,
                        actor_id: actor_id.to_string(),
                        action: "payment.stripe_refund_unknown_outcome".to_string(),
                        target_type: "order".to_string(),
                        target_id: order_id.to_string(),
                        request_id,
                        ip_hash: None,
                        metadata: serde_json::json!({
                            "refund_id": refund_id,
                            "stripe_idempotency_key": stripe_idem,
                            "error_code": stripe_err.stripe_error_code()
                        }),
                    },
                )
                .await?;
                tx.commit().await?;

                // Return honest `processing` refund view with reconciliation marker rather than lying
                Ok(RefundView {
                    id: refund_id,
                    order_id,
                    payment_intent_id,
                    provider_refund_ref: format!("pending_reconciliation:{refund_id}"),
                    amount,
                    status: "processing".to_string(),
                    reason: reason_trimmed.to_string(),
                    created_at,
                })
            } else {
                // Definitive pre-execution 4xx rejection: release ceiling by marking failed
                sqlx::query(
                    r#"
                    UPDATE payment_refunds
                       SET status = 'failed',
                           provider_status = 'failed',
                           reconciliation_status = 'failed',
                           provider_error_code = $1,
                           updated_at = now()
                     WHERE id = $2 AND store_id = $3
                    "#,
                )
                .bind(stripe_err.stripe_error_code())
                .bind(refund_id.as_uuid())
                .bind(store_uuid)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;

                Err(stripe_err.to_domain_error())
            }
        }
    }
}

/// Native Stripe webhook processor supporting:
/// - Multi-`v1` headers & unknown header fields (`v0=`)
/// - Per-store `FQMF2`-decrypted active + previous rotation-grace webhook secrets (with fallback
///   to global `fallback_webhook_secret` ONLY when the store has no per-store Stripe config)
/// - Optional `account` field (standard merchant-direct Stripe events omit `account`)
/// - Strict `livemode` vs `provider_mode` enforcement
/// - Additional Stripe events: `payment_intent.amount_capturable_updated`, `refund.updated`,
///   `refund.failed`, `charge.refunded`, `charge.dispute.created`
#[allow(clippy::too_many_lines)]
pub async fn process_stripe_webhook_native(
    pool: &PgPool,
    runtime: &StripeRuntimeContext,
    fallback_webhook_secret: &[u8],
    now_secs: i64,
    stripe_signature_header: &str,
    raw_body: &[u8],
) -> Result<WebhookProcessResponse, DomainError> {
    // Parse minimally ONLY to identify target store_id + livemode for secret lookup.
    // Nothing in this JSON is trusted until `verify_stripe_webhook_header_with_secrets` succeeds!
    let raw_json: serde_json::Value =
        serde_json::from_slice(raw_body).map_err(|e| DomainError::Validation {
            code: "INVALID_STRIPE_WEBHOOK_JSON",
            message: format!("Malformed Stripe webhook JSON: {e}"),
        })?;

    let event_type = raw_json
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let event_id = raw_json
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if event_id.is_empty() || event_type.is_empty() {
        return Err(DomainError::Validation {
            code: "INVALID_STRIPE_WEBHOOK_JSON",
            message: "Stripe webhook missing required 'id' or 'type'".to_string(),
        });
    }

    let livemode = raw_json
        .get("livemode")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let event_mode = if livemode {
        StripeMode::Live
    } else {
        StripeMode::Test
    };

    let obj = raw_json
        .get("data")
        .and_then(|d| d.get("object"))
        .ok_or_else(|| DomainError::Validation {
            code: "INVALID_STRIPE_WEBHOOK_JSON",
            message: "Stripe webhook missing data.object".to_string(),
        })?;

    let meta_store_str = obj
        .get("metadata")
        .and_then(|m| m.get("store_id"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            obj.get("refunds")
                .and_then(|r| r.get("data"))
                .and_then(|d| d.get(0))
                .and_then(|r0| r0.get("metadata"))
                .and_then(|m| m.get("store_id"))
                .and_then(|v| v.as_str())
        });

    let mut store_uuid_opt = meta_store_str.and_then(|s| Uuid::parse_str(s).ok());
    if store_uuid_opt.is_none() {
        let maybe_pi_ref = obj
            .get("payment_intent")
            .and_then(|v| v.as_str())
            .or_else(|| {
                obj.get("id")
                    .and_then(|v| v.as_str())
                    .filter(|id| id.starts_with("pi_"))
            });
        if let Some(pi_ref) = maybe_pi_ref {
            if let Some((found_store,)) = sqlx::query_as::<_, (Uuid,)>(
                "SELECT store_id FROM payment_intents WHERE provider_intent_ref = $1 LIMIT 1",
            )
            .bind(pi_ref)
            .fetch_optional(pool)
            .await?
            {
                store_uuid_opt = Some(found_store);
            }
        }
    }

    // Look up per-store encrypted webhook secrets if the store has a configured Stripe account
    let store_creds = if let Some(store_u) = store_uuid_opt {
        PgStripeConfigRepository::resolve_credentials_for_mode(
            pool,
            StoreId::from_uuid(store_u),
            event_mode,
            &runtime.app_env,
            runtime.master_key.expose_secret().as_bytes(),
        )
        .await?
    } else {
        None
    };

    // Cryptographically verify `Stripe-Signature` over exact raw bytes BEFORE trusting any payload!
    if let Some(ref creds) = store_creds {
        let mut secret_slices: Vec<&[u8]> = vec![creds.webhook_secret.expose_secret().as_bytes()];
        if let Some(ref prev) = creds.previous_webhook_secret {
            secret_slices.push(prev.expose_secret().as_bytes());
        }
        verify_stripe_webhook_header_with_secrets(
            &secret_slices,
            now_secs,
            300,
            raw_body,
            stripe_signature_header,
        )?;
    } else {
        // Fallback for stores without per-store config (legacy Phase 2/3/4 test compatibility)
        if livemode && !runtime.app_env.eq_ignore_ascii_case("production") {
            return Err(DomainError::Forbidden {
                code: "LIVE_STRIPE_FORBIDDEN_IN_NON_PROD",
                message: "Refusing to process Stripe Live webhook outside production".to_string(),
            });
        }
        verify_stripe_webhook_header_with_secrets(
            &[fallback_webhook_secret],
            now_secs,
            300,
            raw_body,
            stripe_signature_header,
        )?;
    }

    let account_ref = raw_json
        .get("account")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned)
        .or_else(|| store_creds.as_ref().map(|c| c.stripe_account_id.clone()))
        .unwrap_or_else(|| "acct_stripe_sandbox".to_string());

    // Handle extended native Stripe events (manual-capture authorized, refunds, disputes)
    match event_type.as_str() {
        "payment_intent.amount_capturable_updated" => {
            return handle_amount_capturable_updated(
                pool,
                &event_id,
                &account_ref,
                event_mode,
                obj,
                stripe_signature_header,
                raw_body,
                &raw_json,
            )
            .await;
        }
        "refund.created" | "refund.updated" | "refund.failed" | "charge.refunded" => {
            return handle_stripe_refund_webhook(
                pool,
                &event_id,
                &event_type,
                &account_ref,
                event_mode,
                obj,
                stripe_signature_header,
                raw_body,
                &raw_json,
            )
            .await;
        }
        "charge.dispute.created" => {
            return handle_stripe_dispute_webhook(
                pool,
                &event_id,
                &account_ref,
                event_mode,
                obj,
                stripe_signature_header,
                raw_body,
                &raw_json,
            )
            .await;
        }
        "payment_intent.created"
        | "charge.succeeded"
        | "charge.failed"
        | "charge.updated"
        | "charge.captured"
        | "charge.pending" => {
            if let Some(store_u) = store_uuid_opt {
                let payload_sha = hex::encode(Sha256::digest(raw_body));
                let ins = sqlx::query(
                    r#"
                    INSERT INTO provider_webhook_events (
                        store_id, provider, provider_account_ref, provider_event_id,
                        event_type, payload_sha256, signature_header, raw_payload, verified_at, processed_at, disposition
                    ) VALUES ($1, 'stripe_v1', $2, $3, $4, $5, $6, $7, now(), now(), 'processed')
                    ON CONFLICT (provider, provider_account_ref, provider_event_id) DO NOTHING
                    "#,
                )
                .bind(store_u)
                .bind(&account_ref)
                .bind(&event_id)
                .bind(&event_type)
                .bind(&payload_sha)
                .bind(stripe_signature_header)
                .bind(&raw_json)
                .execute(pool)
                .await?;
                if ins.rows_affected() == 0 {
                    return Ok(WebhookProcessResponse {
                        received: true,
                        deduplicated: true,
                        disposition: "deduplicated".to_string(),
                    });
                }
            }
            return Ok(WebhookProcessResponse {
                received: true,
                deduplicated: false,
                disposition: "ignored_companion_event".to_string(),
            });
        }
        _ => {}
    }

    // For core payment_intent.* events, validate mode match & delegate to the existing ACID
    // processor (enriching optional merchant-direct `account` + `latest_charge` if omitted).
    if let (Some(store_u), Some(pi_u)) = (
        store_uuid_opt,
        obj.get("metadata")
            .and_then(|m| m.get("payment_intent_id"))
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok()),
    ) {
        if let Some((db_mode,)) = sqlx::query_as::<_, (String,)>(
            "SELECT provider_mode FROM payment_intents WHERE id = $1 AND store_id = $2",
        )
        .bind(pi_u)
        .bind(store_u)
        .fetch_optional(pool)
        .await?
        {
            if db_mode != "offline" && db_mode != event_mode.as_str() {
                return Err(DomainError::Conflict {
                    code: "WEBHOOK_MODE_MISMATCH",
                    message: format!(
                        "Stripe webhook livemode={} does not match PaymentIntent mode '{db_mode}'",
                        livemode
                    ),
                });
            }
        }
    }

    // If standard merchant-direct Stripe webhook omitted top-level `"account"`, inject the verified
    // `account_ref` into a normalized copy AFTER cryptographic verification over `raw_body` passed.
    let active_secret: &[u8] = if let Some(ref creds) = store_creds {
        creds.webhook_secret.expose_secret().as_bytes()
    } else {
        fallback_webhook_secret
    };

    if raw_json.get("account").and_then(|v| v.as_str()).is_some() && store_creds.is_none() {
        // Exact original path (zero overhead, preserves exact legacy tests)
        return PgPaymentRepository::process_stripe_webhook(
            pool,
            active_secret,
            now_secs,
            stripe_signature_header,
            raw_body,
        )
        .await;
    }

    // Re-sign normalized payload internally with active_secret ONLY AFTER raw_body passed verification
    let mut normalized = raw_json.clone();
    if let Some(map) = normalized.as_object_mut() {
        if map
            .get("account")
            .and_then(|v| v.as_str())
            .is_none_or(str::is_empty)
        {
            map.insert(
                "account".to_string(),
                serde_json::Value::String(account_ref),
            );
        }
    }
    let normalized_bytes = serde_json::to_vec(&normalized).map_err(|e| {
        DomainError::Database(format!("Failed to serialize normalized webhook: {e}"))
    })?;
    let internal_sig = sign_internal_stripe_header(active_secret, now_secs, &normalized_bytes);

    let res = PgPaymentRepository::process_stripe_webhook(
        pool,
        active_secret,
        now_secs,
        &internal_sig,
        &normalized_bytes,
    )
    .await?;

    // Record `latest_charge` if Stripe supplied it on payment_intent.succeeded
    if event_type == "payment_intent.succeeded" {
        if let (Some(ch), Some(store_u), Some(pi_u)) = (
            obj.get("latest_charge").and_then(|v| v.as_str()),
            store_uuid_opt,
            obj.get("metadata")
                .and_then(|m| m.get("payment_intent_id"))
                .and_then(|v| v.as_str())
                .and_then(|s| Uuid::parse_str(s).ok()),
        ) {
            let _ = sqlx::query(
                "UPDATE payment_intents SET stripe_charge_id = $1, last_reconciled_at = now() WHERE id = $2 AND store_id = $3",
            )
            .bind(ch)
            .bind(pi_u)
            .bind(store_u)
            .execute(pool)
            .await;
        }
    }

    Ok(res)
}

fn sign_internal_stripe_header(secret: &[u8], ts: i64, body: &[u8]) -> String {
    use hmac::{Hmac, Mac};
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(ts.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    let sig_hex = hex::encode(mac.finalize().into_bytes());
    format!("t={ts},v1={sig_hex}")
}

#[allow(clippy::too_many_arguments)]
async fn handle_amount_capturable_updated(
    pool: &PgPool,
    event_id: &str,
    account_ref: &str,
    event_mode: StripeMode,
    obj: &serde_json::Value,
    sig_header: &str,
    raw_body: &[u8],
    raw_json: &serde_json::Value,
) -> Result<WebhookProcessResponse, DomainError> {
    let store_uuid = extract_meta_uuid(obj, "store_id")?;
    let order_uuid = extract_meta_uuid(obj, "order_id")?;
    let intent_uuid = extract_meta_uuid(obj, "payment_intent_id")?;
    let payload_sha = hex::encode(Sha256::digest(raw_body));

    let mut tx = pool.begin().await?;
    let inserted = sqlx::query(
        r#"
        INSERT INTO provider_webhook_events (
            store_id, provider, provider_account_ref, provider_event_id,
            event_type, payload_sha256, signature_header, raw_payload, verified_at
        ) VALUES ($1, 'stripe_v1', $2, $3, 'payment_intent.amount_capturable_updated', $4, $5, $6, now())
        ON CONFLICT (provider, provider_account_ref, provider_event_id) DO NOTHING
        "#,
    )
    .bind(store_uuid)
    .bind(account_ref)
    .bind(event_id)
    .bind(&payload_sha)
    .bind(sig_header)
    .bind(raw_json)
    .execute(&mut *tx)
    .await?;

    if inserted.rows_affected() == 0 {
        tx.commit().await?;
        return Ok(WebhookProcessResponse {
            received: true,
            deduplicated: true,
            disposition: "deduplicated".to_string(),
        });
    }

    let row: (String, String, i64) = sqlx::query_as(
        "SELECT status, provider_mode, amount_minor FROM payment_intents WHERE id = $1 AND store_id = $2 AND order_id = $3 FOR UPDATE",
    )
    .bind(intent_uuid)
    .bind(store_uuid)
    .bind(order_uuid)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| DomainError::NotFound {
        code: "PAYMENT_INTENT_NOT_FOUND",
        message: "PaymentIntent not found for amount_capturable_updated webhook".to_string(),
    })?;

    if row.1 != "offline" && row.1 != event_mode.as_str() {
        return Err(DomainError::Conflict {
            code: "WEBHOOK_MODE_MISMATCH",
            message: "Webhook mode does not match PaymentIntent mode".to_string(),
        });
    }

    let disposition = if matches!(row.0.as_str(), "captured" | "cancelled") {
        "ignored_out_of_order"
    } else {
        let capturable = obj
            .get("amount_capturable")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(row.2);
        sqlx::query(
            "UPDATE payment_intents SET status = 'authorized', authorized_amount_minor = $1, last_reconciled_at = now(), version = version + 1, updated_at = now() WHERE id = $2",
        )
        .bind(capturable)
        .bind(intent_uuid)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE orders SET payment_status = 'authorized', version = version + 1, updated_at = now() WHERE store_id = $1 AND id = $2",
        )
        .bind(store_uuid)
        .bind(order_uuid)
        .execute(&mut *tx)
        .await?;
        "processed"
    };

    sqlx::query(
        "UPDATE provider_webhook_events SET processed_at = now(), disposition = $1 WHERE provider = 'stripe_v1' AND provider_account_ref = $2 AND provider_event_id = $3",
    )
    .bind(disposition)
    .bind(account_ref)
    .bind(event_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(WebhookProcessResponse {
        received: true,
        deduplicated: false,
        disposition: disposition.to_string(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_stripe_refund_webhook(
    pool: &PgPool,
    event_id: &str,
    event_type: &str,
    account_ref: &str,
    event_mode: StripeMode,
    obj: &serde_json::Value,
    sig_header: &str,
    raw_body: &[u8],
    raw_json: &serde_json::Value,
) -> Result<WebhookProcessResponse, DomainError> {
    let nested_refund = obj
        .get("refunds")
        .and_then(|r| r.get("data"))
        .and_then(|d| d.get(0));
    let target_obj = nested_refund.unwrap_or(obj);

    let (store_uuid, order_uuid) = match (
        extract_meta_uuid(target_obj, "store_id").or_else(|_| extract_meta_uuid(obj, "store_id")),
        extract_meta_uuid(target_obj, "order_id").or_else(|_| extract_meta_uuid(obj, "order_id")),
    ) {
        (Ok(s), Ok(o)) => (s, o),
        _ => {
            let pi_ref = obj
                .get("payment_intent")
                .and_then(|v| v.as_str())
                .or_else(|| target_obj.get("payment_intent").and_then(|v| v.as_str()))
                .ok_or_else(|| DomainError::Validation {
                    code: "INVALID_WEBHOOK_METADATA",
                    message: "Stripe refund webhook missing store_id/order_id metadata and payment_intent".to_string(),
                })?;
            sqlx::query_as::<_, (Uuid, Uuid)>(
                "SELECT store_id, order_id FROM payment_intents WHERE provider_intent_ref = $1 LIMIT 1",
            )
            .bind(pi_ref)
            .fetch_optional(pool)
            .await?
            .ok_or_else(|| DomainError::NotFound {
                code: "PAYMENT_INTENT_NOT_FOUND",
                message: "PaymentIntent not found for Stripe refund webhook".to_string(),
            })?
        }
    };
    if let Some((db_mode,)) = sqlx::query_as::<_, (String,)>(
        "SELECT provider_mode FROM payment_intents WHERE store_id = $1 AND order_id = $2 LIMIT 1",
    )
    .bind(store_uuid)
    .bind(order_uuid)
    .fetch_optional(pool)
    .await?
    {
        if db_mode != "offline" && db_mode != event_mode.as_str() {
            return Err(DomainError::Conflict {
                code: "WEBHOOK_MODE_MISMATCH",
                message: "Stripe refund webhook mode does not match PaymentIntent mode".to_string(),
            });
        }
    }
    let payload_sha = hex::encode(Sha256::digest(raw_body));

    let mut tx = pool.begin().await?;
    let inserted = sqlx::query(
        r#"
        INSERT INTO provider_webhook_events (
            store_id, provider, provider_account_ref, provider_event_id,
            event_type, payload_sha256, signature_header, raw_payload, verified_at
        ) VALUES ($1, 'stripe_v1', $2, $3, $4, $5, $6, $7, now())
        ON CONFLICT (provider, provider_account_ref, provider_event_id) DO NOTHING
        "#,
    )
    .bind(store_uuid)
    .bind(account_ref)
    .bind(event_id)
    .bind(event_type)
    .bind(&payload_sha)
    .bind(sig_header)
    .bind(raw_json)
    .execute(&mut *tx)
    .await?;

    if inserted.rows_affected() == 0 {
        tx.commit().await?;
        return Ok(WebhookProcessResponse {
            received: true,
            deduplicated: true,
            disposition: "deduplicated".to_string(),
        });
    }

    let refund_ref = target_obj
        .get("id")
        .and_then(|v| v.as_str())
        .filter(|id| id.starts_with("re_"))
        .or_else(|| {
            obj.get("id")
                .and_then(|v| v.as_str())
                .filter(|id| id.starts_with("re_"))
        })
        .unwrap_or("");
    let ferqora_refund_uuid = target_obj
        .get("metadata")
        .and_then(|m| m.get("ferqora_refund_id"))
        .and_then(|v| v.as_str())
        .and_then(|s| Uuid::parse_str(s).ok())
        .or_else(|| {
            obj.get("metadata")
                .and_then(|m| m.get("ferqora_refund_id"))
                .and_then(|v| v.as_str())
                .and_then(|s| Uuid::parse_str(s).ok())
        });
    let remote_status = target_obj
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("succeeded");

    if let Some(ref_u) = ferqora_refund_uuid {
        if event_type == "refund.failed" || remote_status == "failed" || remote_status == "canceled"
        {
            sqlx::query(
                r#"
                UPDATE payment_refunds
                   SET provider_refund_ref = COALESCE(NULLIF($1, ''), provider_refund_ref),
                       provider_status = $2,
                       status = 'failed',
                       reconciliation_status = 'failed',
                       updated_at = now()
                 WHERE id = $3 AND store_id = $4 AND status <> 'succeeded'
                "#,
            )
            .bind(refund_ref)
            .bind(remote_status)
            .bind(ref_u)
            .bind(store_uuid)
            .execute(&mut *tx)
            .await?;
        } else if remote_status == "succeeded" || event_type == "charge.refunded" {
            let updated: Option<(Uuid, i64)> = sqlx::query_as(
                r#"
                UPDATE payment_refunds
                   SET provider_refund_ref = COALESCE(NULLIF($1, ''), provider_refund_ref),
                       provider_status = 'succeeded',
                       status = 'succeeded',
                       reconciliation_status = 'reconciled',
                       updated_at = now()
                 WHERE id = $2 AND store_id = $3 AND status <> 'succeeded'
                 RETURNING payment_intent_id, amount_minor
                "#,
            )
            .bind(refund_ref)
            .bind(ref_u)
            .bind(store_uuid)
            .fetch_optional(&mut *tx)
            .await?;

            if let Some((pi_u, amt_m)) = updated {
                let (captured_m, refunded_m, curr_s): (i64, i64, String) = sqlx::query_as(
                    "SELECT captured_amount_minor, refunded_amount_minor, trim(currency) FROM payment_intents WHERE id = $1 AND store_id = $2",
                )
                .bind(pi_u)
                .bind(store_uuid)
                .fetch_one(&mut *tx)
                .await?;
                if !refund_ref.is_empty() {
                    let inserted_tx = sqlx::query(
                        r#"
                        INSERT INTO payment_transactions (
                            store_id, payment_intent_id, provider, provider_account_ref,
                            provider_transaction_ref, kind, currency, amount_minor, status, raw_metadata
                        ) VALUES ($1, $2, 'stripe_v1', $3, $4, 'refund', $5, $6, 'succeeded', $7)
                        ON CONFLICT (provider, provider_account_ref, provider_transaction_ref) DO NOTHING
                        "#,
                    )
                    .bind(store_uuid)
                    .bind(pi_u)
                    .bind(account_ref)
                    .bind(refund_ref)
                    .bind(&curr_s)
                    .bind(amt_m)
                    .bind(serde_json::json!({
                        "refund_id": ref_u,
                        "provider_event_id": event_id
                    }))
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();

                    if inserted_tx > 0 {
                        sqlx::query(
                            r#"
                            INSERT INTO outbox_events (
                                id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
                            ) VALUES ($1, $2, 'refund.created.v1', 'order', $3, $4, 10)
                            "#,
                        )
                        .bind(OutboxEventId::new().as_uuid())
                        .bind(store_uuid)
                        .bind(order_uuid)
                        .bind(serde_json::json!({
                            "order_id": order_uuid,
                            "refund_id": ref_u,
                            "provider_refund_ref": refund_ref,
                            "amount_minor": amt_m,
                            "currency": curr_s,
                            "provider_event_id": event_id
                        }))
                        .execute(&mut *tx)
                        .await?;
                    }
                }
                let pay_st = if refunded_m >= captured_m {
                    "refunded"
                } else {
                    "partially_refunded"
                };
                sqlx::query(
                    "UPDATE orders SET payment_status = $1, version = version + 1, updated_at = now() WHERE store_id = $2 AND id = $3",
                )
                .bind(pay_st)
                .bind(store_uuid)
                .bind(order_uuid)
                .execute(&mut *tx)
                .await?;
            }
        }
    }

    PgAuditRepository::record_in_tx(
        &mut tx,
        &NewAuditEvent {
            store_id: Some(StoreId::from_uuid(store_uuid)),
            actor_type: AuditActorType::Webhook,
            actor_id: account_ref.to_string(),
            action: format!("payment.webhook_{event_type}"),
            target_type: "order".to_string(),
            target_id: order_uuid.to_string(),
            request_id: RequestId::new(),
            ip_hash: None,
            metadata: serde_json::json!({
                "provider_event_id": event_id,
                "provider_refund_ref": refund_ref,
                "remote_status": remote_status
            }),
        },
    )
    .await?;

    sqlx::query(
        "UPDATE provider_webhook_events SET processed_at = now(), disposition = 'processed' WHERE provider = 'stripe_v1' AND provider_account_ref = $1 AND provider_event_id = $2",
    )
    .bind(account_ref)
    .bind(event_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(WebhookProcessResponse {
        received: true,
        deduplicated: false,
        disposition: "processed".to_string(),
    })
}

#[allow(clippy::too_many_arguments)]
async fn handle_stripe_dispute_webhook(
    pool: &PgPool,
    event_id: &str,
    account_ref: &str,
    event_mode: StripeMode,
    obj: &serde_json::Value,
    sig_header: &str,
    raw_body: &[u8],
    raw_json: &serde_json::Value,
) -> Result<WebhookProcessResponse, DomainError> {
    let store_uuid = extract_meta_uuid(obj, "store_id")?;
    let order_uuid = extract_meta_uuid(obj, "order_id")?;
    if let Some((db_mode,)) = sqlx::query_as::<_, (String,)>(
        "SELECT provider_mode FROM payment_intents WHERE store_id = $1 AND order_id = $2 LIMIT 1",
    )
    .bind(store_uuid)
    .bind(order_uuid)
    .fetch_optional(pool)
    .await?
    {
        if db_mode != "offline" && db_mode != event_mode.as_str() {
            return Err(DomainError::Conflict {
                code: "WEBHOOK_MODE_MISMATCH",
                message: "Stripe dispute webhook mode does not match PaymentIntent mode"
                    .to_string(),
            });
        }
    }
    let payload_sha = hex::encode(Sha256::digest(raw_body));

    let mut tx = pool.begin().await?;
    let inserted = sqlx::query(
        r#"
        INSERT INTO provider_webhook_events (
            store_id, provider, provider_account_ref, provider_event_id,
            event_type, payload_sha256, signature_header, raw_payload, verified_at
        ) VALUES ($1, 'stripe_v1', $2, $3, 'charge.dispute.created', $4, $5, $6, now())
        ON CONFLICT (provider, provider_account_ref, provider_event_id) DO NOTHING
        "#,
    )
    .bind(store_uuid)
    .bind(account_ref)
    .bind(event_id)
    .bind(&payload_sha)
    .bind(sig_header)
    .bind(raw_json)
    .execute(&mut *tx)
    .await?;

    if inserted.rows_affected() == 0 {
        tx.commit().await?;
        return Ok(WebhookProcessResponse {
            received: true,
            deduplicated: true,
            disposition: "deduplicated".to_string(),
        });
    }

    sqlx::query(
        "UPDATE payment_intents SET reconciliation_status = 'needs_reconciliation', updated_at = now() WHERE store_id = $1 AND order_id = $2",
    )
    .bind(store_uuid)
    .bind(order_uuid)
    .execute(&mut *tx)
    .await?;

    PgAuditRepository::record_in_tx(
        &mut tx,
        &NewAuditEvent {
            store_id: Some(StoreId::from_uuid(store_uuid)),
            actor_type: AuditActorType::Webhook,
            actor_id: account_ref.to_string(),
            action: "payment.stripe_dispute_created".to_string(),
            target_type: "order".to_string(),
            target_id: order_uuid.to_string(),
            request_id: RequestId::new(),
            ip_hash: None,
            metadata: serde_json::json!({
                "provider_event_id": event_id,
                "dispute_id": obj.get("id").and_then(|v| v.as_str()).unwrap_or("")
            }),
        },
    )
    .await?;

    sqlx::query(
        "UPDATE provider_webhook_events SET processed_at = now(), disposition = 'processed' WHERE provider = 'stripe_v1' AND provider_account_ref = $1 AND provider_event_id = $2",
    )
    .bind(account_ref)
    .bind(event_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(WebhookProcessResponse {
        received: true,
        deduplicated: false,
        disposition: "processed".to_string(),
    })
}

fn extract_meta_uuid(obj: &serde_json::Value, key: &str) -> Result<Uuid, DomainError> {
    let raw = obj
        .get("metadata")
        .and_then(|m| m.get(key))
        .and_then(|v| v.as_str())
        .ok_or_else(|| DomainError::Validation {
            code: "INVALID_WEBHOOK_METADATA",
            message: format!("Stripe webhook metadata.{key} is required"),
        })?;
    Uuid::parse_str(raw).map_err(|_| DomainError::Validation {
        code: "INVALID_WEBHOOK_METADATA",
        message: format!("Stripe webhook metadata.{key} must be a valid UUID"),
    })
}
