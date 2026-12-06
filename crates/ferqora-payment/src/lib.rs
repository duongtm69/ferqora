//! `ferqora-payment` — Layer 3 (`L3`) payment provider abstraction, Stripe webhook signature &
//! out-of-order/idempotent event processing, manual payment verification, and reconciled refunds.
//!
//! Ownership (`docs/02-architecture.md`):
//! - Tables: `payment_intents`, `payment_attempts`, `payment_transactions`, `payment_refunds`, `provider_webhook_events`
//! - Allowed internal crate dependencies: `L0`, `L1`, `ferqora-inventory`, `ferqora-extension`

use std::str::FromStr;

pub mod capabilities;
pub mod extended_adapters;
pub mod fx_governance;
pub mod gift_cards;
pub mod provider_architecture;
pub mod stripe_client;
pub mod stripe_config;
pub mod stripe_ops;

pub use extended_adapters::*;
pub use gift_cards::*;

pub use capabilities::{
    validate_payment_intent_for_provider, CurrencyCapability, PaymentProviderCapabilities,
    ProviderAvailabilityStatus, ProviderPrecisionRule, MANUAL_V1_CAPABILITIES,
    STRIPE_V1_CAPABILITIES, STRIPE_V1_CURRENCY_CAPABILITIES, VNPAY_V1_CAPABILITIES,
    VNPAY_V1_CURRENCY_CAPABILITIES,
};
pub use fx_governance::{
    validate_fx_provider_activation, verify_historical_refund_fx_integrity,
    CreateTransactionFxQuoteInput, DisplayFxConversionView, FxAuditEventView, FxProviderConfigView,
    FxQuoteView, FxRateObservationRecord, FxSettlementRecordView, HistoricalRefundFxAllocation,
    PgFxGovernanceRepository, RecordFxRateObservationInput, RecordSettlementConversionInput,
    StoreFxPolicyView, UpsertFxProviderConfigInput, UpsertStoreFxPolicyInput,
    FX_POLICY_SCHEMA_VERSION, SYNTHETIC_TEST_FX_PROVIDER_CODE,
};
pub use provider_architecture::{
    all_payment_provider_descriptors, compute_pro_rata_refund_tax, encode_provider_wire_amount,
    payment_provider_adapter, validate_payment_provider_production_activation, CaptureMethod,
    EncodedWireAmount, ManualV1Adapter, PaymentMethodType, PaymentProviderAdapter,
    PaymentProviderConfigView, PaymentProviderDescriptor, PaymentProviderHealthStatus,
    PaymentProviderLifecycleState, PgPaymentProviderGovernanceRepository,
    PresentmentSettlementContext, ProviderWireEncoding, RefundTaxAllocation, StripeV1Adapter,
    UpsertPaymentProviderConfigInput, ValidatedCheckoutPaymentPlan, VnpayV1Adapter,
    PAYMENT_CAPABILITY_VERSION,
};

pub use stripe_client::{
    CreateStripePaymentIntentRequest, CreateStripeRefundRequest, StripeClientError,
    StripeHttpClient, StripePaymentIntentResponse, StripeRefundResponse,
    DEFAULT_STRIPE_API_VERSION, OFFICIAL_STRIPE_API_BASE_URL,
};
pub use stripe_config::{
    PgStripeConfigRepository, ResolvedStripeCredentials, RotateStripeSecretsInput,
    StoreStripeConfigView, StorefrontPaymentConfigView, StripeCaptureMethod, StripeConfigStatus,
    StripeMode, UpsertStoreStripeConfigInput,
};
pub use stripe_ops::{
    cancel_stripe_payment_intent, capture_stripe_payment_intent, execute_stripe_aware_refund,
    initialize_stripe_intent_for_order, process_stripe_webhook_native,
    reconcile_payment_intent_status, PaymentIntentStatusView, StripeInitResult,
    StripeRuntimeContext,
};

use chrono::{DateTime, Utc};
use ferqora_foundation::{
    verify_stripe_webhook_header, CurrencyCode, DomainError, Money, OrderId, OutboxEventId,
    PaymentAttemptId, PaymentIntentId, RefundId, RequestId, ReturnId, UserId,
};
use ferqora_inventory::{CommitReservationsOutcome, PgInventoryRepository};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_promotion::PgPromotionRepository;
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentProvider {
    StripeV1,
    ManualV1,
    VnpayV1,
}

impl PaymentProvider {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StripeV1 => "stripe_v1",
            Self::ManualV1 => "manual_v1",
            Self::VnpayV1 => "vnpay_v1",
        }
    }
}

impl FromStr for PaymentProvider {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "stripe_v1" => Ok(Self::StripeV1),
            "manual_v1" => Ok(Self::ManualV1),
            "vnpay_v1" => Ok(Self::VnpayV1),
            other => Err(DomainError::Validation {
                code: "UNSUPPORTED_PAYMENT_PROVIDER",
                message: format!("Unsupported payment provider '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProviderInitOutcome {
    pub provider_intent_ref: Option<String>,
    pub client_secret: Option<String>,
    pub redirect_url: Option<String>,
    pub intent_status: String,
    pub checkout_status: String,
}

/// Initializes a payment intent with the configured provider adapter outside long DB locks.
#[must_use]
pub fn initialize_provider_session(
    provider: PaymentProvider,
    intent_id: PaymentIntentId,
    attempt_id: PaymentAttemptId,
    require_3ds_action: bool,
) -> ProviderInitOutcome {
    match provider {
        PaymentProvider::StripeV1 => {
            let pi_ref = format!("pi_sbx_{}", intent_id.as_uuid().simple());
            let secret = format!("{pi_ref}_secret_{}", attempt_id.as_uuid().simple());
            if require_3ds_action {
                ProviderInitOutcome {
                    provider_intent_ref: Some(pi_ref.clone()),
                    client_secret: Some(secret),
                    redirect_url: Some(format!(
                        "https://hooks.stripe.com/3d_secure_2/hosted/{pi_ref}"
                    )),
                    intent_status: "requires_action".to_string(),
                    checkout_status: "requires_action".to_string(),
                }
            } else {
                ProviderInitOutcome {
                    provider_intent_ref: Some(pi_ref),
                    client_secret: Some(secret),
                    redirect_url: None,
                    intent_status: "processing".to_string(),
                    checkout_status: "payment_pending".to_string(),
                }
            }
        }
        PaymentProvider::ManualV1 => ProviderInitOutcome {
            provider_intent_ref: None,
            client_secret: None,
            redirect_url: None,
            intent_status: "created".to_string(),
            checkout_status: "payment_pending".to_string(),
        },
        PaymentProvider::VnpayV1 => {
            let vnp_ref = format!("vnp_sbx_{}", intent_id.as_uuid().simple());
            ProviderInitOutcome {
                provider_intent_ref: Some(vnp_ref.clone()),
                client_secret: None,
                redirect_url: Some(format!("https://sandbox.vnpayment.vn/paymentv2/{vnp_ref}")),
                intent_status: "requires_action".to_string(),
                checkout_status: "requires_action".to_string(),
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StripeWebhookEventPayload {
    pub id: String,
    pub account: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub data: StripeWebhookEventData,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StripeWebhookEventData {
    pub object: StripePaymentIntentObject,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StripePaymentIntentObject {
    pub id: String,
    pub amount: i64,
    pub currency: String,
    pub status: String,
    pub metadata: StripeIntentMetadata,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StripeIntentMetadata {
    pub store_id: String,
    pub order_id: String,
    pub payment_intent_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebhookProcessResponse {
    pub received: bool,
    pub deduplicated: bool,
    pub disposition: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManualPaymentConfirmInput {
    pub payment_intent_id: PaymentIntentId,
    pub amount: Money,
    pub evidence_reference: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RefundView {
    pub id: RefundId,
    pub order_id: OrderId,
    pub payment_intent_id: PaymentIntentId,
    pub provider_refund_ref: String,
    pub amount: Money,
    pub status: String,
    pub reason: String,
    pub created_at: DateTime<Utc>,
}

pub struct PgPaymentRepository;

impl PgPaymentRepository {
    pub async fn create_intent_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        order_id: OrderId,
        provider: PaymentProvider,
        provider_account_ref: &str,
        amount: Money,
    ) -> Result<PaymentIntentId, DomainError> {
        let intent_id = PaymentIntentId::new();
        sqlx::query(
            r#"
            INSERT INTO payment_intents (
                id, store_id, order_id, provider, provider_account_ref,
                currency, amount_minor, status
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'created')
            "#,
        )
        .bind(intent_id.as_uuid())
        .bind(scope.store_id().as_uuid())
        .bind(order_id.as_uuid())
        .bind(provider.as_str())
        .bind(provider_account_ref)
        .bind(amount.currency().as_str())
        .bind(amount.amount_minor())
        .execute(&mut **tx)
        .await?;

        Ok(intent_id)
    }

    /// Processes a raw Stripe webhook payload:
    /// 1. Verifies `Stripe-Signature` (`t=...,v1=...`) against raw bytes with 300s replay window.
    /// 2. Deduplicates `(provider, provider_account_ref, provider_event_id)` in `provider_webhook_events`.
    /// 3. Validates `store_id`, `order_id`, `provider_account_ref`, `currency`, and `amount_minor` against the locked DB row.
    /// 4. Safely ignores out-of-order events (`ignored_out_of_order`) so a late `processing`/`requires_action`/`failed`
    ///    event can NEVER reverse an already `captured` / `confirmed` order!
    /// 5. On `payment_intent.succeeded`: records immutable `payment_transactions(capture)`, commits inventory reservations,
    ///    transitions order to `confirmed` / `paid`, and emits `payment.captured.v1` + `order.confirmed.v1`.
    pub async fn process_stripe_webhook(
        pool: &PgPool,
        webhook_secret: &[u8],
        now_secs: i64,
        stripe_signature_header: &str,
        raw_body: &[u8],
    ) -> Result<WebhookProcessResponse, DomainError> {
        verify_stripe_webhook_header(
            webhook_secret,
            now_secs,
            300,
            raw_body,
            stripe_signature_header,
        )?;

        let event: StripeWebhookEventPayload =
            serde_json::from_slice(raw_body).map_err(|e| DomainError::Validation {
                code: "INVALID_STRIPE_WEBHOOK_JSON",
                message: format!("Malformed Stripe webhook JSON: {e}"),
            })?;

        let store_uuid = Uuid::parse_str(&event.data.object.metadata.store_id).map_err(|_| {
            DomainError::Validation {
                code: "INVALID_WEBHOOK_STORE_ID",
                message: "Webhook metadata.store_id must be a valid UUID".to_string(),
            }
        })?;
        let order_uuid = Uuid::parse_str(&event.data.object.metadata.order_id).map_err(|_| {
            DomainError::Validation {
                code: "INVALID_WEBHOOK_ORDER_ID",
                message: "Webhook metadata.order_id must be a valid UUID".to_string(),
            }
        })?;
        let intent_uuid =
            Uuid::parse_str(&event.data.object.metadata.payment_intent_id).map_err(|_| {
                DomainError::Validation {
                    code: "INVALID_WEBHOOK_PAYMENT_INTENT_ID",
                    message: "Webhook metadata.payment_intent_id must be a valid UUID".to_string(),
                }
            })?;

        let payload_sha256 = hex::encode(Sha256::digest(raw_body));
        let raw_json: serde_json::Value =
            serde_json::from_slice(raw_body).unwrap_or_else(|_| serde_json::json!({}));

        let mut tx = pool.begin().await?;

        // 1. Atomic deduplication check in provider_webhook_events
        let ins = sqlx::query(
            r#"
            INSERT INTO provider_webhook_events (
                store_id, provider, provider_account_ref, provider_event_id,
                event_type, payload_sha256, signature_header, raw_payload, verified_at
            ) VALUES ($1, 'stripe_v1', $2, $3, $4, $5, $6, $7, now())
            ON CONFLICT (provider, provider_account_ref, provider_event_id) DO NOTHING
            "#,
        )
        .bind(store_uuid)
        .bind(&event.account)
        .bind(&event.id)
        .bind(&event.event_type)
        .bind(&payload_sha256)
        .bind(stripe_signature_header)
        .bind(&raw_json)
        .execute(&mut *tx)
        .await?;

        if ins.rows_affected() == 0 {
            tx.commit().await?;
            return Ok(WebhookProcessResponse {
                received: true,
                deduplicated: true,
                disposition: "ignored_duplicate".to_string(),
            });
        }

        // 2. Lock payment_intents and orders rows FOR UPDATE
        type IntentLockTuple = (String, String, Option<String>, String, i64, String);
        let intent_row: Option<IntentLockTuple> = sqlx::query_as(
            r#"
            SELECT provider, provider_account_ref, provider_intent_ref, trim(currency), amount_minor, status
              FROM payment_intents
             WHERE id = $1 AND store_id = $2 AND order_id = $3
             FOR UPDATE
            "#,
        )
        .bind(intent_uuid)
        .bind(store_uuid)
        .bind(order_uuid)
        .fetch_optional(&mut *tx)
        .await?;

        let (provider, account_ref, provider_intent_ref, db_currency, db_amount_minor, cur_status) =
            intent_row.ok_or_else(|| DomainError::NotFound {
                code: "PAYMENT_INTENT_NOT_FOUND",
                message: "PaymentIntent referenced by webhook does not exist for store/order"
                    .to_string(),
            })?;

        if provider != "stripe_v1" {
            return Err(DomainError::Forbidden {
                code: "PROVIDER_MISMATCH",
                message: format!("Cannot process Stripe webhook for provider '{provider}'"),
            });
        }

        if account_ref != event.account {
            return Err(DomainError::Validation {
                code: "WEBHOOK_PROVIDER_ACCOUNT_MISMATCH",
                message: format!(
                    "Webhook account '{}' does not match intent account '{account_ref}'",
                    event.account
                ),
            });
        }

        if let Some(ref expected_pi_ref) = provider_intent_ref {
            if expected_pi_ref != &event.data.object.id {
                return Err(DomainError::Validation {
                    code: "WEBHOOK_PROVIDER_INTENT_MISMATCH",
                    message: format!(
                        "Webhook object.id '{}' does not match expected '{expected_pi_ref}'",
                        event.data.object.id
                    ),
                });
            }
        }

        if !db_currency.eq_ignore_ascii_case(&event.data.object.currency)
            || db_amount_minor != event.data.object.amount
        {
            return Err(DomainError::Validation {
                code: "WEBHOOK_AMOUNT_OR_CURRENCY_MISMATCH",
                message: format!(
                    "Webhook amount/currency ({} {}) does not match order PaymentIntent ({db_amount_minor} {db_currency})",
                    event.data.object.amount, event.data.object.currency
                ),
            });
        }

        let scope = StoreScopeGuard::new(ferqora_foundation::StoreId::from_uuid(store_uuid));
        let order_id = OrderId::from_uuid(order_uuid);

        // Lock order row
        let (order_status, order_payment_status): (String, String) = sqlx::query_as(
            "SELECT order_status, payment_status FROM orders WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(order_uuid)
        .fetch_one(&mut *tx)
        .await?;

        let mut disposition = "processed";

        match event.event_type.as_str() {
            "payment_intent.succeeded" => {
                if cur_status == "captured" {
                    disposition = "ignored_duplicate";
                } else if cur_status == "cancelled" {
                    // Late payment arrived after order was cancelled -> mark for compensation/refund
                    sqlx::query(
                        "UPDATE payment_intents SET reconciliation_status = 'needs_reconciliation', updated_at = now() WHERE id = $1",
                    )
                    .bind(intent_uuid)
                    .execute(&mut *tx)
                    .await?;
                    disposition = "ignored_out_of_order";
                } else {
                    // Valid transition to captured!
                    let tx_ref = format!("ch_{}", event.id);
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
                    .bind(intent_uuid)
                    .bind(&event.account)
                    .bind(&tx_ref)
                    .bind(&db_currency)
                    .bind(db_amount_minor)
                    .bind(serde_json::json!({"event_id": event.id}))
                    .execute(&mut *tx)
                    .await?;

                    sqlx::query(
                        r#"
                        UPDATE payment_intents
                           SET provider_intent_ref = COALESCE(provider_intent_ref, $1),
                               authorized_amount_minor = $2,
                               captured_amount_minor = $2,
                               status = 'captured',
                               version = version + 1,
                               updated_at = now()
                         WHERE id = $3
                        "#,
                    )
                    .bind(&event.data.object.id)
                    .bind(db_amount_minor)
                    .bind(intent_uuid)
                    .execute(&mut *tx)
                    .await?;

                    // Commit inventory reservations (or record reconciliation exception on late-payment shortage)
                    let commit_outcome =
                        PgInventoryRepository::commit_reservations_for_order_in_tx(
                            &mut tx,
                            scope,
                            order_id,
                            Some(PaymentIntentId::from_uuid(intent_uuid)),
                        )
                        .await?;

                    match commit_outcome {
                        CommitReservationsOutcome::Committed { .. } => {
                            // Commit coupon redemptions for order
                            PgPromotionRepository::commit_redemptions_for_order_in_tx(
                                &mut tx, scope, order_id,
                            )
                            .await?;

                            sqlx::query(
                                r#"
                                UPDATE orders
                                   SET order_status = 'confirmed',
                                       payment_status = 'paid',
                                       confirmed_at = now(),
                                       version = version + 1,
                                       updated_at = now()
                                 WHERE store_id = $1 AND id = $2
                                "#,
                            )
                            .bind(store_uuid)
                            .bind(order_uuid)
                            .execute(&mut *tx)
                            .await?;

                            sqlx::query(
                                r#"
                                UPDATE checkout_sessions
                                   SET status = 'completed',
                                       completed_at = now(),
                                       version = version + 1,
                                       updated_at = now()
                                 WHERE store_id = $1
                                   AND id = (SELECT checkout_session_id FROM orders WHERE id = $2)
                                "#,
                            )
                            .bind(store_uuid)
                            .bind(order_uuid)
                            .execute(&mut *tx)
                            .await?;

                            sqlx::query(
                                r#"
                                INSERT INTO order_status_events (
                                    store_id, order_id, dimension, from_status, to_status, actor_type, note
                                ) VALUES
                                  ($1, $2, 'payment', $3, 'paid', 'webhook', $5),
                                  ($1, $2, 'order', $4, 'confirmed', 'webhook', $5)
                                "#,
                            )
                            .bind(store_uuid)
                            .bind(order_uuid)
                            .bind(&order_payment_status)
                            .bind(&order_status)
                            .bind(format!("Stripe webhook {}", event.id))
                            .execute(&mut *tx)
                            .await?;

                            for ev_type in ["payment.captured.v1", "order.confirmed.v1"] {
                                sqlx::query(
                                    r#"
                                    INSERT INTO outbox_events (
                                        id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
                                    ) VALUES ($1, $2, $3, 'order', $4, $5, 10)
                                    "#,
                                )
                                .bind(OutboxEventId::new().as_uuid())
                                .bind(store_uuid)
                                .bind(ev_type)
                                .bind(order_uuid)
                                .bind(serde_json::json!({
                                    "order_id": order_uuid,
                                    "payment_intent_id": intent_uuid,
                                    "amount_minor": db_amount_minor,
                                    "currency": db_currency,
                                    "provider_event_id": event.id
                                }))
                                .execute(&mut *tx)
                                .await?;
                            }
                        }
                        CommitReservationsOutcome::ShortageReconciliationRequired {
                            shortages,
                            ..
                        } => {
                            // Preserve captured payment evidence, flag reconciliation_status = 'needs_reconciliation',
                            // and DO NOT pretend the order was confirmed/allocated!
                            sqlx::query(
                                "UPDATE payment_intents SET reconciliation_status = 'needs_reconciliation', updated_at = now() WHERE id = $1",
                            )
                            .bind(intent_uuid)
                            .execute(&mut *tx)
                            .await?;

                            sqlx::query(
                                r#"
                                UPDATE orders
                                   SET payment_status = 'paid',
                                       version = version + 1,
                                       updated_at = now()
                                 WHERE store_id = $1 AND id = $2
                                "#,
                            )
                            .bind(store_uuid)
                            .bind(order_uuid)
                            .execute(&mut *tx)
                            .await?;

                            sqlx::query(
                                r#"
                                INSERT INTO order_status_events (
                                    store_id, order_id, dimension, from_status, to_status, actor_type, note
                                ) VALUES ($1, $2, 'payment', $3, 'paid', 'webhook', $4)
                                "#,
                            )
                            .bind(store_uuid)
                            .bind(order_uuid)
                            .bind(&order_payment_status)
                            .bind(format!(
                                "Late payment captured ({}) after reservation expiry; {} stock shortage(s) require reconciliation/refund",
                                event.id,
                                shortages.len()
                            ))
                            .execute(&mut *tx)
                            .await?;

                            PgAuditRepository::record_in_tx(
                                &mut tx,
                                &NewAuditEvent {
                                    store_id: Some(scope.store_id()),
                                    actor_type: AuditActorType::Webhook,
                                    actor_id: event.account.clone(),
                                    action: "payment.late_capture_stock_shortage".to_string(),
                                    target_type: "order".to_string(),
                                    target_id: order_uuid.to_string(),
                                    request_id: RequestId::new(),
                                    ip_hash: None,
                                    metadata: serde_json::json!({
                                        "payment_intent_id": intent_uuid,
                                        "provider_event_id": event.id,
                                        "shortages": shortages
                                    }),
                                },
                            )
                            .await?;

                            disposition = "processed";
                        }
                    }
                }
            }
            "payment_intent.requires_action" | "payment_intent.processing" => {
                // Out-of-order guard: never downgrade an already captured/cancelled/failed intent
                if matches!(cur_status.as_str(), "captured" | "cancelled" | "failed") {
                    disposition = "ignored_out_of_order";
                } else {
                    let target_status = if event.event_type == "payment_intent.requires_action" {
                        "requires_action"
                    } else {
                        "processing"
                    };
                    sqlx::query(
                        "UPDATE payment_intents SET status = $1, version = version + 1, updated_at = now() WHERE id = $2",
                    )
                    .bind(target_status)
                    .bind(intent_uuid)
                    .execute(&mut *tx)
                    .await?;
                }
            }
            "payment_intent.payment_failed" => {
                // Out-of-order guard: never reverse an already captured payment!
                if matches!(cur_status.as_str(), "captured" | "cancelled") {
                    disposition = "ignored_out_of_order";
                } else {
                    sqlx::query(
                        "UPDATE payment_intents SET status = 'failed', version = version + 1, updated_at = now() WHERE id = $1",
                    )
                    .bind(intent_uuid)
                    .execute(&mut *tx)
                    .await?;

                    sqlx::query(
                        "UPDATE orders SET payment_status = 'failed', version = version + 1, updated_at = now() WHERE store_id = $1 AND id = $2",
                    )
                    .bind(store_uuid)
                    .bind(order_uuid)
                    .execute(&mut *tx)
                    .await?;

                    PgInventoryRepository::release_reservations_for_order_in_tx(
                        &mut tx,
                        scope,
                        order_id,
                        "payment_failed",
                    )
                    .await?;

                    PgPromotionRepository::release_redemptions_for_order_in_tx(
                        &mut tx,
                        scope,
                        order_id,
                        "payment_failed",
                        false,
                    )
                    .await?;

                    sqlx::query(
                        r#"
                        INSERT INTO outbox_events (
                            id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
                        ) VALUES ($1, $2, 'payment.failed.v1', 'order', $3, $4, 10)
                        "#,
                    )
                    .bind(OutboxEventId::new().as_uuid())
                    .bind(store_uuid)
                    .bind(order_uuid)
                    .bind(serde_json::json!({
                        "order_id": order_uuid,
                        "payment_intent_id": intent_uuid,
                        "provider_event_id": event.id
                    }))
                    .execute(&mut *tx)
                    .await?;
                }
            }
            "payment_intent.canceled" => {
                if cur_status == "captured" {
                    disposition = "ignored_out_of_order";
                } else {
                    sqlx::query(
                        "UPDATE payment_intents SET status = 'cancelled', version = version + 1, updated_at = now() WHERE id = $1",
                    )
                    .bind(intent_uuid)
                    .execute(&mut *tx)
                    .await?;

                    sqlx::query(
                        r#"
                        UPDATE orders
                           SET order_status = 'cancelled',
                               payment_status = 'voided',
                               cancelled_at = now(),
                               cancellation_reason = 'payment_intent_canceled',
                               version = version + 1,
                               updated_at = now()
                         WHERE store_id = $1 AND id = $2
                        "#,
                    )
                    .bind(store_uuid)
                    .bind(order_uuid)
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
                }
            }
            other => {
                return Err(DomainError::Validation {
                    code: "UNSUPPORTED_WEBHOOK_EVENT_TYPE",
                    message: format!("Unsupported Stripe webhook event type '{other}'"),
                });
            }
        }

        sqlx::query(
            r#"
            UPDATE provider_webhook_events
               SET processed_at = now(),
                   disposition = $1
             WHERE provider = 'stripe_v1'
               AND provider_account_ref = $2
               AND provider_event_id = $3
            "#,
        )
        .bind(disposition)
        .bind(&event.account)
        .bind(&event.id)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        Ok(WebhookProcessResponse {
            received: true,
            deduplicated: false,
            disposition: disposition.to_string(),
        })
    }

    /// Confirms receipt of a Manual/Offline payment (`manual_v1`) via an authenticated staff action
    /// (`PermissionScope::PaymentsManage` + Step-Up MFA), recording verification evidence, committing
    /// inventory reservations, transitioning the order to `confirmed` / `paid`, and writing audit + outbox records.
    pub async fn confirm_manual_payment_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        order_id: OrderId,
        input: &ManualPaymentConfirmInput,
    ) -> Result<(), DomainError> {
        let evidence = input.evidence_reference.trim();
        if evidence.len() < 4 || evidence.len() > 255 {
            return Err(DomainError::Validation {
                code: "INVALID_MANUAL_PAYMENT_EVIDENCE",
                message: "Manual payment confirmation requires an evidence_reference (4-255 chars)"
                    .to_string(),
            });
        }

        let store_uuid = scope.store_id().as_uuid();
        type ManualIntentTuple = (String, String, i64, String);
        let row: Option<ManualIntentTuple> = sqlx::query_as(
            r#"
            SELECT provider, trim(currency), amount_minor, status
              FROM payment_intents
             WHERE id = $1 AND store_id = $2 AND order_id = $3
             FOR UPDATE
            "#,
        )
        .bind(input.payment_intent_id.as_uuid())
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (provider, curr_str, expected_minor, cur_status) =
            row.ok_or_else(|| DomainError::NotFound {
                code: "PAYMENT_INTENT_NOT_FOUND",
                message: "PaymentIntent not found for order in store scope".to_string(),
            })?;

        if provider != "manual_v1" {
            return Err(DomainError::Validation {
                code: "NOT_A_MANUAL_PAYMENT_INTENT",
                message: format!("PaymentIntent uses provider '{provider}', not 'manual_v1'"),
            });
        }

        let expected_currency = CurrencyCode::from_str(&curr_str)?;
        if input.amount.currency() != expected_currency
            || input.amount.amount_minor() != expected_minor
        {
            return Err(DomainError::Validation {
                code: "MANUAL_PAYMENT_AMOUNT_MISMATCH",
                message: format!(
                    "Manual confirmation amount ({}) does not match order total ({expected_minor})",
                    input.amount.amount_minor()
                ),
            });
        }

        if cur_status == "captured" {
            return Ok(());
        }

        sqlx::query(
            r#"
            UPDATE payment_intents
               SET authorized_amount_minor = $1,
                   captured_amount_minor = $1,
                   status = 'captured',
                   manual_evidence_ref = $2,
                   manual_verified_by = $3,
                   manual_verified_at = now(),
                   version = version + 1,
                   updated_at = now()
             WHERE id = $4
            "#,
        )
        .bind(expected_minor)
        .bind(evidence)
        .bind(actor_id.as_uuid())
        .bind(input.payment_intent_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        let tx_ref = format!("manual_{}", input.payment_intent_id.as_uuid().simple());
        sqlx::query(
            r#"
            INSERT INTO payment_transactions (
                store_id, payment_intent_id, provider, provider_account_ref,
                provider_transaction_ref, kind, currency, amount_minor, status, raw_metadata
            ) VALUES ($1, $2, 'manual_v1', 'offline', $3, 'capture', $4, $5, 'succeeded', $6)
            ON CONFLICT (provider, provider_account_ref, provider_transaction_ref) DO NOTHING
            "#,
        )
        .bind(store_uuid)
        .bind(input.payment_intent_id.as_uuid())
        .bind(&tx_ref)
        .bind(expected_currency.as_str())
        .bind(expected_minor)
        .bind(serde_json::json!({
            "evidence_reference": evidence,
            "verified_by": actor_id,
            "note": input.note
        }))
        .execute(&mut **tx)
        .await?;

        let commit_outcome = PgInventoryRepository::commit_reservations_for_order_in_tx(
            tx,
            scope,
            order_id,
            Some(input.payment_intent_id),
        )
        .await?;

        if let CommitReservationsOutcome::ShortageReconciliationRequired { shortages, .. } =
            commit_outcome
        {
            sqlx::query(
                "UPDATE payment_intents SET reconciliation_status = 'needs_reconciliation', updated_at = now() WHERE id = $1",
            )
            .bind(input.payment_intent_id.as_uuid())
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                "UPDATE orders SET payment_status = 'paid', version = version + 1, updated_at = now() WHERE store_id = $1 AND id = $2",
            )
            .bind(store_uuid)
            .bind(order_id.as_uuid())
            .execute(&mut **tx)
            .await?;

            PgAuditRepository::record_in_tx(
                tx,
                &NewAuditEvent {
                    store_id: Some(scope.store_id()),
                    actor_type: AuditActorType::Staff,
                    actor_id: actor_id.to_string(),
                    action: "payment.manual_late_capture_stock_shortage".to_string(),
                    target_type: "order".to_string(),
                    target_id: order_id.to_string(),
                    request_id,
                    ip_hash: None,
                    metadata: serde_json::json!({
                        "payment_intent_id": input.payment_intent_id,
                        "shortages": shortages
                    }),
                },
            )
            .await?;

            return Ok(());
        }

        PgPromotionRepository::commit_redemptions_for_order_in_tx(tx, scope, order_id).await?;

        sqlx::query(
            r#"
            UPDATE orders
               SET order_status = 'confirmed',
                   payment_status = 'paid',
                   confirmed_at = now(),
                   version = version + 1,
                   updated_at = now()
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO order_status_events (
                store_id, order_id, dimension, from_status, to_status, actor_type, actor_id, note
            ) VALUES
              ($1, $2, 'payment', 'pending', 'paid', 'staff', $3, $4),
              ($1, $2, 'order', 'placed', 'confirmed', 'staff', $3, $4)
            "#,
        )
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .bind(actor_id.as_uuid())
        .bind(format!("Manual payment verified: {evidence}"))
        .execute(&mut **tx)
        .await?;

        for ev_type in ["payment.captured.v1", "order.confirmed.v1"] {
            sqlx::query(
                r#"
                INSERT INTO outbox_events (
                    id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
                ) VALUES ($1, $2, $3, 'order', $4, $5, 10)
                "#,
            )
            .bind(OutboxEventId::new().as_uuid())
            .bind(store_uuid)
            .bind(ev_type)
            .bind(order_id.as_uuid())
            .bind(serde_json::json!({
                "order_id": order_id,
                "payment_intent_id": input.payment_intent_id,
                "provider": "manual_v1",
                "evidence_reference": evidence,
                "amount_minor": expected_minor,
                "currency": expected_currency.as_str()
            }))
            .execute(&mut **tx)
            .await?;
        }

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "payment.manual_confirmed".to_string(),
                target_type: "order".to_string(),
                target_id: order_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "payment_intent_id": input.payment_intent_id,
                    "amount_minor": expected_minor,
                    "currency": expected_currency.as_str(),
                    "evidence_reference": evidence
                }),
            },
        )
        .await?;

        Ok(())
    }

    /// Executes a provider-reconciled bounded refund inside `tx` (`P2-00` Item 7 remediation):
    /// 1. Locks `payment_intents` and `orders` rows `FOR UPDATE` and validates ownership & captured state.
    /// 2. Inserts `payment_refunds` with `status = 'succeeded'` and `provider_refund_ref` (backed by `trg_payment_refunds_ceiling`).
    /// 3. Inserts immutable `payment_transactions(kind = 'refund')`.
    /// 4. Updates `orders.payment_status` to `'partially_refunded'` or `'refunded'` and records `order_status_events`.
    /// 5. Emits `refund.succeeded.v1` outbox event and records `audit_events`.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_reconciled_refund_in_tx(
        tx: &mut Transaction<'_, Postgres>,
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

        let store_uuid = scope.store_id().as_uuid();
        type RefundLockTuple = (String, String, String, i64, String);
        let intent_row: Option<RefundLockTuple> = sqlx::query_as(
            r#"
            SELECT provider, provider_account_ref, trim(currency), captured_amount_minor, status
              FROM payment_intents
             WHERE id = $1 AND store_id = $2 AND order_id = $3
             FOR UPDATE
            "#,
        )
        .bind(payment_intent_id.as_uuid())
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (provider, account_ref, curr_str, captured_minor, intent_status) = intent_row
            .ok_or_else(|| DomainError::NotFound {
                code: "PAYMENT_INTENT_NOT_FOUND",
                message: "PaymentIntent not found for order in store scope".to_string(),
            })?;

        if intent_status != "captured" && intent_status != "partially_captured" {
            return Err(DomainError::Conflict {
                code: "PAYMENT_INTENT_NOT_CAPTURED",
                message: format!(
                    "Cannot refund PaymentIntent in '{intent_status}' status (no captured funds)"
                ),
            });
        }

        let intent_curr = CurrencyCode::from_str(&curr_str)?;
        if amount.currency() != intent_curr {
            return Err(DomainError::CurrencyMismatch {
                expected: intent_curr,
                actual: amount.currency(),
            });
        }

        let refund_id = RefundId::new();
        let provider_refund_ref = format!("re_sbx_{}", refund_id.as_uuid().simple());
        let created_at = Utc::now();

        // Compute deterministic pro-rata tax allocation from persisted immutable order snapshot
        let order_tax_row: Option<(i64, i64, Option<Uuid>, Option<serde_json::Value>)> =
            sqlx::query_as(
                "SELECT total_minor, tax_minor, fx_quote_id, fx_snapshot_json FROM orders WHERE store_id = $1 AND id = $2",
            )
            .bind(store_uuid)
            .bind(order_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;
        let (orig_gross, orig_tax, ord_fx_qid, ord_fx_snap) =
            order_tax_row.unwrap_or((captured_minor, 0, None, None));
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
        .fetch_one(&mut **tx)
        .await?;
        let refund_den_gross = if ord_fx_snap.is_some() {
            captured_minor
        } else {
            orig_gross
        };
        let tax_alloc = compute_pro_rata_refund_tax(
            order_id.as_uuid(),
            intent_curr,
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
            let orig_conv_minor = snap["converted_amount_minor"]
                .as_i64()
                .unwrap_or(captured_minor);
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

        let ins = sqlx::query(
            r#"
            INSERT INTO payment_refunds (
                id, store_id, order_id, payment_intent_id, idempotency_key,
                provider_refund_ref, provider_status, currency, amount_minor,
                tax_refund_minor, tax_allocation_snapshot_json, credit_note_ref,
                fx_quote_id, fx_refund_snapshot_json,
                reason, status, requested_by, approved_by, created_at
            ) VALUES ($1, $2, $3, $4, $5, $6, 'succeeded', $7, $8, $9, $10, $11, $15, $16, $12, 'succeeded', $13, $13, $14)
            "#,
        )
        .bind(refund_id.as_uuid())
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .bind(payment_intent_id.as_uuid())
        .bind(idempotency_key)
        .bind(&provider_refund_ref)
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
        .execute(&mut **tx)
        .await;

        if let Err(e) = ins {
            let msg = e.to_string();
            if msg.contains("REFUND_EXCEEDS_CAPTURED_AMOUNT") {
                return Err(DomainError::Conflict {
                    code: "REFUND_EXCEEDS_CAPTURED_AMOUNT",
                    message: "Cumulative refund amount exceeds captured payment amount".to_string(),
                });
            }
            return Err(DomainError::Database(msg));
        }

        // Read updated refunded_amount_minor synchronized by trg_payment_refunds_ceiling
        let (new_refunded_minor,): (i64,) =
            sqlx::query_as("SELECT refunded_amount_minor FROM payment_intents WHERE id = $1")
                .bind(payment_intent_id.as_uuid())
                .fetch_one(&mut **tx)
                .await?;

        sqlx::query(
            r#"
            INSERT INTO payment_transactions (
                store_id, payment_intent_id, provider, provider_account_ref,
                provider_transaction_ref, kind, currency, amount_minor, status, raw_metadata
            ) VALUES ($1, $2, $3, $4, $5, 'refund', $6, $7, 'succeeded', $8)
            "#,
        )
        .bind(store_uuid)
        .bind(payment_intent_id.as_uuid())
        .bind(&provider)
        .bind(&account_ref)
        .bind(&provider_refund_ref)
        .bind(amount.currency().as_str())
        .bind(amount.amount_minor())
        .bind(serde_json::json!({
            "refund_id": refund_id,
            "reason": reason_trimmed
        }))
        .execute(&mut **tx)
        .await?;

        let new_order_pay_status = if new_refunded_minor >= captured_minor {
            "refunded"
        } else {
            "partially_refunded"
        };

        let (prev_pay_status,): (String,) = sqlx::query_as(
            "SELECT payment_status FROM orders WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .fetch_one(&mut **tx)
        .await?;

        sqlx::query(
            r#"
            UPDATE orders
               SET payment_status = $1,
                   version = version + 1,
                   updated_at = now()
             WHERE store_id = $2 AND id = $3
            "#,
        )
        .bind(new_order_pay_status)
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO order_status_events (
                store_id, order_id, dimension, from_status, to_status, actor_type, actor_id, note
            ) VALUES ($1, $2, 'payment', $3, $4, 'staff', $5, $6)
            "#,
        )
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .bind(&prev_pay_status)
        .bind(new_order_pay_status)
        .bind(actor_id.as_uuid())
        .bind(format!("Refund {provider_refund_ref}: {reason_trimmed}"))
        .execute(&mut **tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO outbox_events (
                id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
            ) VALUES ($1, $2, 'refund.succeeded.v1', 'refund', $3, $4, 10)
            "#,
        )
        .bind(OutboxEventId::new().as_uuid())
        .bind(store_uuid)
        .bind(refund_id.as_uuid())
        .bind(serde_json::json!({
            "refund_id": refund_id,
            "order_id": order_id,
            "payment_intent_id": payment_intent_id,
            "provider_refund_ref": provider_refund_ref,
            "amount_minor": amount.amount_minor(),
            "currency": amount.currency().as_str(),
            "order_payment_status": new_order_pay_status
        }))
        .execute(&mut **tx)
        .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "order.refund_succeeded".to_string(),
                target_type: "order".to_string(),
                target_id: order_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "refund_id": refund_id,
                    "provider_refund_ref": provider_refund_ref,
                    "amount_minor": amount.amount_minor(),
                    "currency": amount.currency().as_str(),
                    "cumulative_refunded_minor": new_refunded_minor
                }),
            },
        )
        .await?;

        Ok(RefundView {
            id: refund_id,
            order_id,
            payment_intent_id,
            provider_refund_ref,
            amount,
            status: "succeeded".to_string(),
            reason: reason_trimmed.to_string(),
            created_at,
        })
    }

    // =========================================================================
    // DURABLE MULTI-STAGE REFUND LIFECYCLE (P3-06-05 Critical Refund Safety)
    // =========================================================================

    /// Creates a durable refund request (`status = 'requested'`) WITHOUT calling any external
    /// payment provider inside the DB transaction!
    /// - Enforces idempotency on `(store_id, payment_intent_id, idempotency_key)`.
    /// - Enforces `trg_payment_refunds_ceiling` so cumulative `requested + approved + processing + succeeded`
    ///   NEVER exceeds `captured_amount_minor`.
    /// - Emits `refund.requested.v1` outbox event for asynchronous/external provider execution.
    #[allow(clippy::too_many_arguments)]
    pub async fn request_refund_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        order_id: OrderId,
        payment_intent_id: PaymentIntentId,
        return_id: Option<ReturnId>,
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

        let store_uuid = scope.store_id().as_uuid();

        // Idempotent replay check on `(store_id, payment_intent_id, idempotency_key)`
        type ExistingRefTuple = (
            Uuid,
            Option<String>,
            String,
            i64,
            String,
            String,
            DateTime<Utc>,
        );
        let existing: Option<ExistingRefTuple> = sqlx::query_as(
            r#"
            SELECT id, provider_refund_ref, trim(currency), amount_minor, status, reason, created_at
              FROM payment_refunds
             WHERE store_id = $1 AND payment_intent_id = $2 AND idempotency_key = $3
            "#,
        )
        .bind(store_uuid)
        .bind(payment_intent_id.as_uuid())
        .bind(idempotency_key)
        .fetch_optional(&mut **tx)
        .await?;

        if let Some((rid, pref, curr_s, amt_m, status, rsn, created_at)) = existing {
            return Ok(RefundView {
                id: RefundId::from_uuid(rid),
                order_id,
                payment_intent_id,
                provider_refund_ref: pref.unwrap_or_default(),
                amount: Money::new(amt_m, CurrencyCode::from_str(&curr_s)?)?,
                status,
                reason: rsn,
                created_at,
            });
        }

        // Lock parent payment_intent FOR UPDATE and verify captured state
        let intent_row: Option<(String, String)> = sqlx::query_as(
            r#"
            SELECT trim(currency), status
              FROM payment_intents
             WHERE id = $1 AND store_id = $2 AND order_id = $3
             FOR UPDATE
            "#,
        )
        .bind(payment_intent_id.as_uuid())
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (curr_str, intent_status) = intent_row.ok_or_else(|| DomainError::NotFound {
            code: "PAYMENT_INTENT_NOT_FOUND",
            message: "PaymentIntent not found for order in store scope".to_string(),
        })?;
        if intent_status != "captured" && intent_status != "partially_captured" {
            return Err(DomainError::Conflict {
                code: "PAYMENT_INTENT_NOT_CAPTURED",
                message: format!("Cannot refund PaymentIntent in '{intent_status}' status"),
            });
        }
        let intent_curr = CurrencyCode::from_str(&curr_str)?;
        if amount.currency() != intent_curr {
            return Err(DomainError::CurrencyMismatch {
                expected: intent_curr,
                actual: amount.currency(),
            });
        }

        let refund_id = RefundId::new();
        let created_at = Utc::now();
        let ins = sqlx::query(
            r#"
            INSERT INTO payment_refunds (
                id, store_id, order_id, payment_intent_id, return_id, idempotency_key,
                provider_refund_ref, provider_status, currency, amount_minor,
                reason, status, requested_by, approved_by, attempt_count, version, created_at, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, NULL, 'pending', $7, $8, $9, 'requested', $10, $10, 0, 1, $11, $11)
            "#,
        )
        .bind(refund_id.as_uuid())
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .bind(payment_intent_id.as_uuid())
        .bind(return_id.map(ReturnId::as_uuid))
        .bind(idempotency_key)
        .bind(amount.currency().as_str())
        .bind(amount.amount_minor())
        .bind(reason_trimmed)
        .bind(actor_id.as_uuid())
        .bind(created_at)
        .execute(&mut **tx)
        .await;

        if let Err(e) = ins {
            let msg = e.to_string();
            if msg.contains("REFUND_EXCEEDS_CAPTURED_AMOUNT") {
                return Err(DomainError::Conflict {
                    code: "REFUND_EXCEEDS_CAPTURED_AMOUNT",
                    message: "Cumulative refund amount exceeds captured payment amount".to_string(),
                });
            }
            return Err(DomainError::Database(msg));
        }

        sqlx::query(
            r#"
            INSERT INTO outbox_events (
                id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
            ) VALUES ($1, $2, 'refund.requested.v1', 'refund', $3, $4, 10)
            "#,
        )
        .bind(OutboxEventId::new().as_uuid())
        .bind(store_uuid)
        .bind(refund_id.as_uuid())
        .bind(serde_json::json!({
            "refund_id": refund_id,
            "order_id": order_id,
            "payment_intent_id": payment_intent_id,
            "return_id": return_id,
            "amount_minor": amount.amount_minor(),
            "currency": amount.currency().as_str()
        }))
        .execute(&mut **tx)
        .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "order.refund_requested".to_string(),
                target_type: "refund".to_string(),
                target_id: refund_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "order_id": order_id,
                    "return_id": return_id,
                    "amount_minor": amount.amount_minor(),
                    "currency": amount.currency().as_str()
                }),
            },
        )
        .await?;

        Ok(RefundView {
            id: refund_id,
            order_id,
            payment_intent_id,
            provider_refund_ref: String::new(),
            amount,
            status: "requested".to_string(),
            reason: reason_trimmed.to_string(),
            created_at,
        })
    }

    /// Marks a durable refund as `processing` when submitted to the external provider (outside DB lock).
    pub async fn mark_refund_processing_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        refund_id: RefundId,
        provider_refund_ref: Option<&str>,
    ) -> Result<RefundView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type RefRow = (
            Uuid,
            Uuid,
            Option<String>,
            String,
            i64,
            String,
            String,
            DateTime<Utc>,
        );
        let row: Option<RefRow> = sqlx::query_as(
            r#"
            SELECT order_id, payment_intent_id, provider_refund_ref, trim(currency), amount_minor, status, reason, created_at
              FROM payment_refunds
             WHERE store_id = $1 AND id = $2
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(refund_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (order_uuid, pi_uuid, cur_pref, curr_s, amt_m, cur_status, reason, created_at) = row
            .ok_or_else(|| DomainError::NotFound {
                code: "REFUND_NOT_FOUND",
                message: format!("Refund {refund_id} not found in store scope"),
            })?;

        if cur_status == "succeeded" {
            return Ok(RefundView {
                id: refund_id,
                order_id: OrderId::from_uuid(order_uuid),
                payment_intent_id: PaymentIntentId::from_uuid(pi_uuid),
                provider_refund_ref: cur_pref.unwrap_or_default(),
                amount: Money::new(amt_m, CurrencyCode::from_str(&curr_s)?)?,
                status: cur_status,
                reason,
                created_at,
            });
        }
        if !matches!(
            cur_status.as_str(),
            "requested" | "approved" | "failed" | "processing"
        ) {
            return Err(DomainError::Conflict {
                code: "INVALID_REFUND_TRANSITION",
                message: format!("Cannot transition refund from '{cur_status}' to 'processing'"),
            });
        }

        let final_pref = provider_refund_ref.map(str::to_string).or(cur_pref);

        sqlx::query(
            r#"
            UPDATE payment_refunds
               SET status = 'processing',
                   provider_status = 'processing',
                   provider_refund_ref = COALESCE($1, provider_refund_ref),
                   attempt_count = attempt_count + 1,
                   failure_reason = NULL,
                   version = version + 1,
                   updated_at = now()
             WHERE store_id = $2 AND id = $3
            "#,
        )
        .bind(&final_pref)
        .bind(store_uuid)
        .bind(refund_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        Ok(RefundView {
            id: refund_id,
            order_id: OrderId::from_uuid(order_uuid),
            payment_intent_id: PaymentIntentId::from_uuid(pi_uuid),
            provider_refund_ref: final_pref.unwrap_or_default(),
            amount: Money::new(amt_m, CurrencyCode::from_str(&curr_s)?)?,
            status: "processing".to_string(),
            reason,
            created_at,
        })
    }

    /// Reconciles an authoritative provider refund outcome (`succeeded` or `failed`).
    /// - Never marks `succeeded` without an explicit `provider_refund_ref`.
    /// - Idempotent on repeated reconciliation calls (will NOT double-insert `payment_transactions` or
    ///   re-trigger restocking!).
    /// - On `failed`: records `failure_reason`, releases ceiling capacity via `trg_payment_refunds_ceiling`,
    ///   and emits `refund.failed.v1` so safe retries can proceed.
    #[allow(clippy::too_many_arguments)]
    pub async fn reconcile_refund_outcome_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: Option<UserId>,
        request_id: RequestId,
        refund_id: RefundId,
        succeeded: bool,
        provider_refund_ref: Option<&str>,
        failure_reason: Option<&str>,
    ) -> Result<RefundView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type RefLock = (
            Uuid,
            Uuid,
            Option<Uuid>,
            Option<String>,
            String,
            i64,
            String,
            String,
            DateTime<Utc>,
        );
        let row: Option<RefLock> = sqlx::query_as(
            r#"
            SELECT order_id, payment_intent_id, return_id, provider_refund_ref,
                   trim(currency), amount_minor, status, reason, created_at
              FROM payment_refunds
             WHERE store_id = $1 AND id = $2
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(refund_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (
            order_uuid,
            pi_uuid,
            return_uuid_opt,
            cur_pref,
            curr_s,
            amt_m,
            cur_status,
            reason,
            created_at,
        ) = row.ok_or_else(|| DomainError::NotFound {
            code: "REFUND_NOT_FOUND",
            message: format!("Refund {refund_id} not found in store scope"),
        })?;

        let currency = CurrencyCode::from_str(&curr_s)?;
        let money = Money::new(amt_m, currency)?;

        // Idempotency guard: already succeeded cannot be reverted or re-applied
        if cur_status == "succeeded" {
            return Ok(RefundView {
                id: refund_id,
                order_id: OrderId::from_uuid(order_uuid),
                payment_intent_id: PaymentIntentId::from_uuid(pi_uuid),
                provider_refund_ref: cur_pref.unwrap_or_default(),
                amount: money,
                status: "succeeded".to_string(),
                reason,
                created_at,
            });
        }

        if succeeded {
            let pref = provider_refund_ref
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or(cur_pref)
                .ok_or_else(|| DomainError::Validation {
                    code: "MISSING_PROVIDER_REFUND_REF",
                    message:
                        "Authoritative provider_refund_ref is required to mark refund succeeded"
                            .to_string(),
                })?;

            let (provider, account_ref, captured_minor): (String, String, i64) = sqlx::query_as(
                "SELECT provider, provider_account_ref, captured_amount_minor FROM payment_intents WHERE id = $1 AND store_id = $2 FOR UPDATE",
            )
            .bind(pi_uuid)
            .bind(store_uuid)
            .fetch_one(&mut **tx)
            .await?;

            sqlx::query(
                r#"
                UPDATE payment_refunds
                   SET status = 'succeeded',
                       provider_status = 'succeeded',
                       provider_refund_ref = $1,
                       reconciled_at = now(),
                       version = version + 1,
                       updated_at = now()
                 WHERE store_id = $2 AND id = $3
                "#,
            )
            .bind(&pref)
            .bind(store_uuid)
            .bind(refund_id.as_uuid())
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                r#"
                INSERT INTO payment_transactions (
                    store_id, payment_intent_id, provider, provider_account_ref,
                    provider_transaction_ref, kind, currency, amount_minor, status, raw_metadata
                ) VALUES ($1, $2, $3, $4, $5, 'refund', $6, $7, 'succeeded', $8)
                ON CONFLICT (provider, provider_account_ref, provider_transaction_ref) DO NOTHING
                "#,
            )
            .bind(store_uuid)
            .bind(pi_uuid)
            .bind(&provider)
            .bind(&account_ref)
            .bind(&pref)
            .bind(currency.as_str())
            .bind(amt_m)
            .bind(serde_json::json!({
                "refund_id": refund_id,
                "return_id": return_uuid_opt,
                "reason": reason
            }))
            .execute(&mut **tx)
            .await?;

            let (new_refunded_minor,): (i64,) =
                sqlx::query_as("SELECT refunded_amount_minor FROM payment_intents WHERE id = $1")
                    .bind(pi_uuid)
                    .fetch_one(&mut **tx)
                    .await?;

            let new_order_pay_status = if new_refunded_minor >= captured_minor {
                "refunded"
            } else {
                "partially_refunded"
            };

            let (prev_pay_status,): (String,) = sqlx::query_as(
                "SELECT payment_status FROM orders WHERE store_id = $1 AND id = $2 FOR UPDATE",
            )
            .bind(store_uuid)
            .bind(order_uuid)
            .fetch_one(&mut **tx)
            .await?;

            sqlx::query(
                "UPDATE orders SET payment_status = $1, version = version + 1, updated_at = now() WHERE store_id = $2 AND id = $3",
            )
            .bind(new_order_pay_status)
            .bind(store_uuid)
            .bind(order_uuid)
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                r#"
                INSERT INTO order_status_events (
                    store_id, order_id, dimension, from_status, to_status, actor_type, actor_id, note
                ) VALUES ($1, $2, 'payment', $3, $4, 'system', $5, $6)
                "#,
            )
            .bind(store_uuid)
            .bind(order_uuid)
            .bind(&prev_pay_status)
            .bind(new_order_pay_status)
            .bind(actor_id.map(UserId::as_uuid))
            .bind(format!("Reconciled refund {pref}: {reason}"))
            .execute(&mut **tx)
            .await?;

            if let Some(ret_uuid) = return_uuid_opt {
                sqlx::query(
                    r#"
                    UPDATE returns
                       SET status = CASE WHEN status = 'inspected' THEN 'resolved' ELSE status END,
                           resolved_at = CASE WHEN status = 'inspected' THEN COALESCE(resolved_at, now()) ELSE resolved_at END,
                           version = version + 1,
                           updated_at = now()
                     WHERE store_id = $1 AND id = $2
                    "#,
                )
                .bind(store_uuid)
                .bind(ret_uuid)
                .execute(&mut **tx)
                .await?;
            }

            sqlx::query(
                r#"
                INSERT INTO outbox_events (
                    id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
                ) VALUES ($1, $2, 'refund.succeeded.v1', 'refund', $3, $4, 10)
                "#,
            )
            .bind(OutboxEventId::new().as_uuid())
            .bind(store_uuid)
            .bind(refund_id.as_uuid())
            .bind(serde_json::json!({
                "refund_id": refund_id,
                "order_id": order_uuid,
                "return_id": return_uuid_opt,
                "provider_refund_ref": pref,
                "amount_minor": amt_m,
                "currency": currency.as_str()
            }))
            .execute(&mut **tx)
            .await?;

            PgAuditRepository::record_in_tx(
                tx,
                &NewAuditEvent {
                    store_id: Some(scope.store_id()),
                    actor_type: if actor_id.is_some() {
                        AuditActorType::Staff
                    } else {
                        AuditActorType::System
                    },
                    actor_id: actor_id
                        .map(|u| u.to_string())
                        .unwrap_or_else(|| "refund-reconciler".to_string()),
                    action: "order.refund_reconciled_succeeded".to_string(),
                    target_type: "refund".to_string(),
                    target_id: refund_id.to_string(),
                    request_id,
                    ip_hash: None,
                    metadata: serde_json::json!({
                        "provider_refund_ref": pref,
                        "amount_minor": amt_m,
                        "cumulative_refunded_minor": new_refunded_minor
                    }),
                },
            )
            .await?;

            Ok(RefundView {
                id: refund_id,
                order_id: OrderId::from_uuid(order_uuid),
                payment_intent_id: PaymentIntentId::from_uuid(pi_uuid),
                provider_refund_ref: pref,
                amount: money,
                status: "succeeded".to_string(),
                reason,
                created_at,
            })
        } else {
            let err_msg = failure_reason.unwrap_or("provider_refund_failed");
            sqlx::query(
                r#"
                UPDATE payment_refunds
                   SET status = 'failed',
                       provider_status = 'failed',
                       failure_reason = $1,
                       reconciled_at = now(),
                       version = version + 1,
                       updated_at = now()
                 WHERE store_id = $2 AND id = $3
                "#,
            )
            .bind(err_msg)
            .bind(store_uuid)
            .bind(refund_id.as_uuid())
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                r#"
                INSERT INTO outbox_events (
                    id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
                ) VALUES ($1, $2, 'refund.failed.v1', 'refund', $3, $4, 10)
                "#,
            )
            .bind(OutboxEventId::new().as_uuid())
            .bind(store_uuid)
            .bind(refund_id.as_uuid())
            .bind(serde_json::json!({
                "refund_id": refund_id,
                "order_id": order_uuid,
                "return_id": return_uuid_opt,
                "failure_reason": err_msg
            }))
            .execute(&mut **tx)
            .await?;

            Ok(RefundView {
                id: refund_id,
                order_id: OrderId::from_uuid(order_uuid),
                payment_intent_id: PaymentIntentId::from_uuid(pi_uuid),
                provider_refund_ref: cur_pref.unwrap_or_default(),
                amount: money,
                status: "failed".to_string(),
                reason,
                created_at,
            })
        }
    }
}
