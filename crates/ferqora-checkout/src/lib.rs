//! `ferqora-checkout` — Layer 4 (`L4`) top-level checkout workflow orchestrator.
//!
//! Ownership (`docs/02-architecture.md`):
//! - Tables: `checkout_sessions`
//! - Allowed internal crate dependencies: `L0`, `L1`, `ferqora-cart`, `ferqora-inventory`, `ferqora-pricing`, `ferqora-shipping`, `ferqora-tax`, `ferqora-promotion`, `ferqora-payment`, `ferqora-orders`, `ferqora-extension`

use std::{collections::BTreeSet, str::FromStr};

use chrono::{DateTime, Duration, Utc};
use ferqora_cart::PgCartRepository;
use ferqora_foundation::{
    AdministrativeAreaEntry, CanonicalCheckoutQuote, CartId, CheckoutId, CurrencyCode, DomainError,
    IdempotencyOutcome, InternationalAddress, LocationId, MarketAccessDecision, Money, OrderId,
    OrderLineId, OutboxEventId, PaymentAttemptId, PaymentIntentId, PgIdempotencyStore, ProductKind,
    ValidatedInternationalAddress, VariantId,
};
use ferqora_inventory::{AllocationPolicy, PgInventoryRepository};
use ferqora_payment::{
    initialize_provider_session, initialize_stripe_intent_for_order, PaymentMethodType,
    PaymentProvider, PgPaymentProviderGovernanceRepository, StripeRuntimeContext,
};
use ferqora_pricing::{PricingContext, PricingEngine};
use ferqora_promotion::{
    AppliedDiscount, EvaluationLine, PgPromotionRepository, PromotionEngine,
    PromotionEvaluationContext,
};
use ferqora_shipping::{
    PgShippingRepository, ShippingAddress as DomainShippingAddress, ShippingEngine,
    ShippingPackage, ShippingPackageLine, ShippingQuote, ShippingRateContext,
};
use ferqora_store::{
    MarketAuditTargetContext, MarketCheckTargetItem, PgMarketAccessRepository, StoreScopeGuard,
};
use ferqora_tax::{
    PgTaxGovernanceRepository, PgTaxRepository, RecordTaxCalculationAuditInput,
    TaxCalculationContext, TaxClass, TaxComponentSnapshot, TaxEngine, TaxProviderHealthStatus,
    TaxableLineInput, TaxableShippingInput,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckoutAddress {
    pub recipient_name: String,
    #[serde(default, alias = "organization")]
    pub company: Option<String>,
    pub line1: String,
    #[serde(default)]
    pub line2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependent_locality: Option<String>,
    #[serde(alias = "locality")]
    pub city: String,
    #[serde(default)]
    pub region_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subdivision_code: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub administrative_areas: Vec<AdministrativeAreaEntry>,
    #[serde(default, deserialize_with = "deserialize_optional_string_as_empty")]
    pub postal_code: String,
    pub country_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_instructions: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_input: Option<serde_json::Value>,
}

fn deserialize_optional_string_as_empty<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

impl CheckoutAddress {
    #[must_use]
    pub fn to_international_address(&self) -> InternationalAddress {
        let postal = if self.postal_code.trim().is_empty() {
            None
        } else {
            Some(self.postal_code.clone())
        };
        InternationalAddress {
            recipient_name: self.recipient_name.clone(),
            organization: self.company.clone(),
            line1: self.line1.clone(),
            line2: self.line2.clone(),
            dependent_locality: self.dependent_locality.clone(),
            locality: self.city.clone(),
            region_code: self.region_code.clone(),
            subdivision_code: self.subdivision_code.clone(),
            administrative_areas: self.administrative_areas.clone(),
            postal_code: postal,
            country_code: self.country_code.clone(),
            delivery_instructions: self.delivery_instructions.clone(),
            phone: self.phone.clone(),
            raw_input: self.raw_input.clone(),
        }
    }

    pub fn validate_international(&self) -> Result<ValidatedInternationalAddress, DomainError> {
        self.to_international_address().validate_and_normalize()
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        let _ = self.validate_international()?;
        Ok(())
    }

    #[must_use]
    pub fn effective_subdivision_hint(&self) -> Option<&str> {
        self.subdivision_code
            .as_deref()
            .or(self.region_code.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckoutQuoteInput {
    pub cart_id: CartId,
    pub customer_email: String,
    pub shipping_address: Option<CheckoutAddress>,
    pub billing_address: Option<CheckoutAddress>,
    pub shipping_method_id: Option<Uuid>,
    #[serde(default)]
    pub fx_quote_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorefrontShippingQuoteInput {
    pub cart_id: CartId,
    pub shipping_address: Option<CheckoutAddress>,
    pub selected_method_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorefrontShippingQuotesView {
    pub cart_id: CartId,
    pub currency: CurrencyCode,
    pub requires_shipping: bool,
    pub package: ShippingPackage,
    pub pre_discount_subtotal: Money,
    pub post_discount_subtotal: Money,
    pub eligible_quotes: Vec<ShippingQuote>,
    pub selected_quote: Option<ShippingQuote>,
    pub shipping_discount: Money,
    pub net_shipping: Money,
    pub config_fingerprint: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckoutSessionView {
    pub id: CheckoutId,
    pub cart_id: CartId,
    pub status: String,
    pub currency: CurrencyCode,
    pub subtotal: Money,
    pub discount_total: Money,
    pub shipping_total: Money,
    pub tax_total: Money,
    pub grand_total: Money,
    #[serde(default)]
    pub tax_inclusive: bool,
    pub quote_fingerprint: String,
    pub expires_at: DateTime<Utc>,
    pub version: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub market_policy_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub market_decision_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tax_provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tax_rule_version: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tax_calculation_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fx_quote_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fx_snapshot: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckoutConfirmInput {
    pub quote_fingerprint: String,
    pub payment_provider: String,
    #[serde(default)]
    pub payment_method_type: Option<String>,
    pub return_url: Option<String>,
    #[serde(default)]
    pub require_3ds_action: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckoutConfirmResponse {
    pub checkout_id: CheckoutId,
    pub order_id: OrderId,
    pub order_number: String,
    pub status: String,
    pub payment_intent_id: PaymentIntentId,
    pub provider_client_secret: Option<String>,
    pub redirect_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guest_lookup_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stripe_publishable_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub presentment_currency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement_currency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment_provider_capability_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tax_calculation_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fx_quote_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fx_snapshot: Option<serde_json::Value>,
}

#[derive(Debug, Clone)]
struct ComputedLineQuote {
    variant_id: VariantId,
    #[allow(dead_code)]
    location_id: LocationId,
    sku: String,
    title: String,
    requires_shipping: bool,
    track_inventory: bool,
    quantity: u32,
    unit_minor: i64,
    subtotal_minor: i64,
    discount_minor: i64,
    tax_rate_bps: u32,
    tax_minor: i64,
    total_minor: i64,
    tax_jurisdiction: String,
    tax_title: String,
    /// Full multi-jurisdiction tax component snapshots for `order_tax_lines`
    tax_components: Vec<TaxComponentSnapshot>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)] // shipping_tax_minor & tax_config_fingerprint are stored for audit/debug; shipping_tax_minor is summed into tax_minor
struct ComputedQuoteBundle {
    channel_id: Uuid,
    customer_id: Option<Uuid>,
    currency: CurrencyCode,
    tax_inclusive: bool,
    lines: Vec<ComputedLineQuote>,
    applied_discounts: Vec<AppliedDiscount>,
    shipping_method_id: Option<Uuid>,
    shipping_code: String,
    shipping_name: String,
    shipping_config_version: i64,
    shipping_discount_minor: i64,
    shipping_breakdown_json: serde_json::Value,
    subtotal_minor: i64,
    discount_minor: i64,
    shipping_minor: i64,
    tax_minor: i64,
    total_minor: i64,
    quote_fingerprint: String,
    /// Shipping-level tax component snapshots for `order_tax_lines`
    shipping_tax_components: Vec<TaxComponentSnapshot>,
    shipping_tax_minor: i64,
    /// Tax catalog fingerprint — included in `quote_fingerprint` so rule/zone/exemption changes stale the quote
    tax_config_fingerprint: String,
    /// Authoritative server-side market-access decision bound to this quote
    market_decision: MarketAccessDecision,
    /// Items evaluated for market access (carried into Stage 2 payment-intent boundary revalidation)
    market_items: Vec<MarketCheckTargetItem>,
    /// Global Tax Architecture (P5-12C) immutable snapshot fields bound to quote_fingerprint
    dest_country: String,
    dest_region: Option<String>,
    tax_provider_id: String,
    tax_rule_version: i64,
    tax_calculation_ref: String,
    tax_applicability_outcome: String,
    tax_snapshot_json: serde_json::Value,
    fx_quote_id: Option<Uuid>,
    fx_snapshot_json: Option<serde_json::Value>,
}

fn runtime_is_production() -> bool {
    std::env::var("FERQORA_ENV")
        .map(|v| v.trim().eq_ignore_ascii_case("production"))
        .unwrap_or(false)
}

pub struct PgCheckoutOrchestrator;

impl PgCheckoutOrchestrator {
    /// Creates or updates a `checkout_sessions` record from `cart_id`, computing authoritative server totals
    /// for line items, discounts, shipping, and tax, and generating a cryptographic `quote_fingerprint`.
    pub async fn create_or_quote_checkout(
        pool: &PgPool,
        scope: StoreScopeGuard,
        provided_cart_token: Option<&str>,
        input: &CheckoutQuoteInput,
    ) -> Result<CheckoutSessionView, DomainError> {
        let email = input.customer_email.trim().to_ascii_lowercase();
        if !email.contains('@') || email.len() < 3 {
            return Err(DomainError::Validation {
                code: "INVALID_CUSTOMER_EMAIL",
                message: "Valid customer_email is required for checkout".to_string(),
            });
        }
        if let Some(ref addr) = input.shipping_address {
            addr.validate()?;
        }
        if let Some(ref addr) = input.billing_address {
            addr.validate()?;
        }

        let mut tx = pool.begin().await?;
        let bundle = Self::compute_authoritative_quote_in_tx(
            &mut tx,
            scope,
            input.cart_id,
            provided_cart_token,
            input.shipping_address.as_ref(),
            input.billing_address.as_ref(),
            input.shipping_method_id,
            Some(email.as_str()),
            input.fx_quote_id,
        )
        .await?;

        let store_uuid = scope.store_id().as_uuid();
        let expires_at = Utc::now() + Duration::minutes(15);
        let ship_json = input
            .shipping_address
            .as_ref()
            .and_then(|a| serde_json::to_value(a).ok());
        // Preserve billing vs shipping separation: only fall back to shipping_address if billing_address was omitted
        let bill_json = input
            .billing_address
            .as_ref()
            .or(input.shipping_address.as_ref())
            .and_then(|a| serde_json::to_value(a).ok());
        let market_snapshot_json = bundle.market_decision.to_minimized_evidence_json();

        let existing: Option<(Uuid, i64, String)> = sqlx::query_as(
            "SELECT id, version, status FROM checkout_sessions WHERE store_id = $1 AND cart_id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(input.cart_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;

        let (checkout_id, version) = if let Some((existing_uuid, cur_ver, cur_status)) = existing {
            if !matches!(cur_status.as_str(), "open" | "quoted") {
                return Err(DomainError::Conflict {
                    code: "CHECKOUT_ALREADY_LOCKED",
                    message: format!(
                        "Checkout session is already in '{cur_status}' status and cannot be re-quoted"
                    ),
                });
            }
            let next_ver = cur_ver + 1;
            sqlx::query(
                r#"
                UPDATE checkout_sessions
                   SET customer_email = $1,
                       shipping_method_id = $2,
                       shipping_address_json = $3,
                       billing_address_json = $4,
                       tax_inclusive = $5,
                       subtotal_minor = $6,
                       discount_minor = $7,
                       shipping_minor = $8,
                       tax_minor = $9,
                       total_minor = $10,
                       quote_fingerprint = $11,
                       market_policy_version = $12,
                       market_decision_code = $13,
                       market_policy_snapshot = $14,
                       tax_provider_id = $15,
                       tax_rule_version = $16,
                       tax_calculation_ref = $17,
                       tax_snapshot_json = $18,
                       base_currency = $23,
                       fx_quote_id = $24,
                       fx_snapshot_json = $25,
                       status = 'quoted',
                       version = $19,
                       expires_at = $20,
                       updated_at = now()
                 WHERE store_id = $21 AND id = $22
                "#,
            )
            .bind(&email)
            .bind(bundle.shipping_method_id)
            .bind(&ship_json)
            .bind(&bill_json)
            .bind(bundle.tax_inclusive)
            .bind(bundle.subtotal_minor)
            .bind(bundle.discount_minor)
            .bind(bundle.shipping_minor)
            .bind(bundle.tax_minor)
            .bind(bundle.total_minor)
            .bind(&bundle.quote_fingerprint)
            .bind(&bundle.market_decision.policy_version)
            .bind(&bundle.market_decision.decision_code)
            .bind(&market_snapshot_json)
            .bind(&bundle.tax_provider_id)
            .bind(bundle.tax_rule_version.to_string())
            .bind(&bundle.tax_calculation_ref)
            .bind(&bundle.tax_snapshot_json)
            .bind(next_ver)
            .bind(expires_at)
            .bind(store_uuid)
            .bind(existing_uuid)
            .bind(bundle.currency.as_str())
            .bind(bundle.fx_quote_id)
            .bind(&bundle.fx_snapshot_json)
            .execute(&mut *tx)
            .await?;
            (CheckoutId::from_uuid(existing_uuid), next_ver)
        } else {
            let new_id = CheckoutId::new();
            sqlx::query(
                r#"
                INSERT INTO checkout_sessions (
                    id, store_id, channel_id, cart_id, customer_email, currency,
                    shipping_method_id, shipping_address_json, billing_address_json,
                    tax_inclusive, subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor,
                    quote_fingerprint, market_policy_version, market_decision_code, market_policy_snapshot,
                    tax_provider_id, tax_rule_version, tax_calculation_ref, tax_snapshot_json,
                    base_currency, fx_quote_id, fx_snapshot_json,
                    status, version, expires_at
                ) VALUES (
                    $1, $2, $3, $4, $5, $6,
                    $7, $8, $9,
                    $10, $11, $12, $13, $14, $15,
                    $16, $17, $18, $19,
                    $20, $21, $22, $23,
                    $25, $26, $27,
                    'quoted', 1, $24
                )
                "#,
            )
            .bind(new_id.as_uuid())
            .bind(store_uuid)
            .bind(bundle.channel_id)
            .bind(input.cart_id.as_uuid())
            .bind(&email)
            .bind(bundle.currency.as_str())
            .bind(bundle.shipping_method_id)
            .bind(&ship_json)
            .bind(&bill_json)
            .bind(bundle.tax_inclusive)
            .bind(bundle.subtotal_minor)
            .bind(bundle.discount_minor)
            .bind(bundle.shipping_minor)
            .bind(bundle.tax_minor)
            .bind(bundle.total_minor)
            .bind(&bundle.quote_fingerprint)
            .bind(&bundle.market_decision.policy_version)
            .bind(&bundle.market_decision.decision_code)
            .bind(&market_snapshot_json)
            .bind(&bundle.tax_provider_id)
            .bind(bundle.tax_rule_version.to_string())
            .bind(&bundle.tax_calculation_ref)
            .bind(&bundle.tax_snapshot_json)
            .bind(expires_at)
            .bind(bundle.currency.as_str())
            .bind(bundle.fx_quote_id)
            .bind(&bundle.fx_snapshot_json)
            .execute(&mut *tx)
            .await?;
            (new_id, 1)
        };

        PgMarketAccessRepository::insert_decision_audit_in_tx(
            &mut tx,
            &bundle.market_decision,
            &MarketAuditTargetContext {
                event_kind: "checkout_quote_check",
                cart_id: Some(input.cart_id.as_uuid()),
                checkout_session_id: Some(checkout_id.as_uuid()),
                order_id: None,
                actor_type: "customer",
                actor_id: bundle.customer_id,
            },
        )
        .await?;

        PgTaxGovernanceRepository::record_calculation_audit_in_tx(
            &mut tx,
            &RecordTaxCalculationAuditInput {
                store_id: store_uuid,
                calculation_ref: bundle.tax_calculation_ref.clone(),
                event_kind: "checkout_quote".to_string(),
                provider_id: bundle.tax_provider_id.clone(),
                rule_version: bundle.tax_rule_version,
                destination_country: bundle.dest_country.clone(),
                destination_region: bundle.dest_region.clone(),
                currency_code: bundle.currency.as_str().to_string(),
                applicability_outcome: bundle.tax_applicability_outcome.clone(),
                taxable_base_minor: bundle
                    .subtotal_minor
                    .saturating_sub(bundle.discount_minor)
                    .saturating_add(bundle.shipping_minor),
                tax_total_minor: bundle.tax_minor,
                rounding_mode: "half_up".to_string(),
                order_id: None,
                checkout_session_id: Some(checkout_id.as_uuid()),
                failure_code: None,
                request_id: format!("checkout-quote-{}", checkout_id.as_uuid()),
            },
        )
        .await?;

        tx.commit().await?;

        Ok(CheckoutSessionView {
            id: checkout_id,
            cart_id: input.cart_id,
            status: "quoted".to_string(),
            currency: bundle.currency,
            subtotal: Money::new(bundle.subtotal_minor, bundle.currency)?,
            discount_total: Money::new(bundle.discount_minor, bundle.currency)?,
            shipping_total: Money::new(bundle.shipping_minor, bundle.currency)?,
            tax_total: Money::new(bundle.tax_minor, bundle.currency)?,
            grand_total: Money::new(bundle.total_minor, bundle.currency)?,
            tax_inclusive: bundle.tax_inclusive,
            quote_fingerprint: bundle.quote_fingerprint,
            expires_at,
            version,
            market_policy_version: Some(bundle.market_decision.policy_version),
            market_decision_code: Some(bundle.market_decision.decision_code),
            tax_provider_id: Some(bundle.tax_provider_id),
            tax_rule_version: Some(bundle.tax_rule_version),
            tax_calculation_ref: Some(bundle.tax_calculation_ref),
            fx_quote_id: bundle.fx_quote_id,
            fx_snapshot: bundle.fx_snapshot_json,
        })
    }

    pub async fn get_checkout(
        pool: &PgPool,
        scope: StoreScopeGuard,
        checkout_id: CheckoutId,
        provided_cart_token: Option<&str>,
    ) -> Result<CheckoutSessionView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let row = sqlx::query(
            r#"
            SELECT
                cs.cart_id,
                cs.status,
                trim(cs.currency) AS currency,
                cs.tax_inclusive,
                cs.subtotal_minor,
                cs.discount_minor,
                cs.shipping_minor,
                cs.tax_minor,
                cs.total_minor,
                cs.quote_fingerprint,
                cs.expires_at,
                cs.version,
                c.access_token_sha256,
                cs.market_policy_version,
                cs.market_decision_code,
                cs.tax_provider_id,
                cs.tax_rule_version,
                cs.tax_calculation_ref,
                cs.fx_quote_id,
                cs.fx_snapshot_json
              FROM checkout_sessions cs
              JOIN carts c ON c.store_id = cs.store_id AND c.id = cs.cart_id
             WHERE cs.store_id = $1 AND cs.id = $2
            "#,
        )
        .bind(store_uuid)
        .bind(checkout_id.as_uuid())
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| DomainError::NotFound {
            code: "CHECKOUT_NOT_FOUND",
            message: format!("Checkout {checkout_id} not found"),
        })?;

        let cart_uuid: Uuid = row.try_get("cart_id")?;
        let status: String = row.try_get("status")?;
        let curr_str: String = row.try_get("currency")?;
        let tax_inclusive: bool = row.try_get("tax_inclusive")?;
        let sub_m: i64 = row.try_get("subtotal_minor")?;
        let disc_m: i64 = row.try_get("discount_minor")?;
        let ship_m: i64 = row.try_get("shipping_minor")?;
        let tax_m: i64 = row.try_get("tax_minor")?;
        let tot_m: i64 = row.try_get("total_minor")?;
        let fp_opt: Option<String> = row.try_get("quote_fingerprint")?;
        let expires_at: DateTime<Utc> = row.try_get("expires_at")?;
        let version: i64 = row.try_get("version")?;
        let token_hash: Option<String> = row.try_get("access_token_sha256")?;
        let market_policy_version: Option<String> = row.try_get("market_policy_version")?;
        let market_decision_code: Option<String> = row.try_get("market_decision_code")?;
        let tax_provider_id: Option<String> = row.try_get("tax_provider_id")?;
        let tax_rule_version: Option<i64> = row
            .try_get::<Option<String>, _>("tax_rule_version")?
            .and_then(|s| s.parse::<i64>().ok());
        let tax_calculation_ref: Option<String> = row.try_get("tax_calculation_ref")?;
        let fx_quote_id: Option<Uuid> = row.try_get("fx_quote_id")?;
        let fx_snapshot: Option<serde_json::Value> = row.try_get("fx_snapshot_json")?;

        PgCartRepository::verify_guest_cart_token(token_hash.as_deref(), provided_cart_token)?;
        let currency = CurrencyCode::from_str(&curr_str)?;

        Ok(CheckoutSessionView {
            id: checkout_id,
            cart_id: CartId::from_uuid(cart_uuid),
            status,
            currency,
            subtotal: Money::new(sub_m, currency)?,
            discount_total: Money::new(disc_m, currency)?,
            shipping_total: Money::new(ship_m, currency)?,
            tax_total: Money::new(tax_m, currency)?,
            grand_total: Money::new(tot_m, currency)?,
            tax_inclusive,
            quote_fingerprint: fp_opt.unwrap_or_default(),
            expires_at,
            version,
            market_policy_version,
            market_decision_code,
            tax_provider_id,
            tax_rule_version,
            tax_calculation_ref,
            fx_quote_id,
            fx_snapshot,
        })
    }

    /// Confirms a server-quoted checkout in two stages:
    /// - Stage 1 (ACID DB Transaction): idempotency lock, quote fingerprint verification, deterministic
    ///   inventory reservation (`FOR UPDATE`), immutable order & order_lines creation, payment_intent creation.
    /// - Stage 2 (Provider Session Initialization outside DB row locks): initializes provider attempt and
    ///   finalizes idempotency record.
    pub async fn confirm_checkout(
        pool: &PgPool,
        scope: StoreScopeGuard,
        checkout_id: CheckoutId,
        idempotency_key: &str,
        provided_cart_token: Option<&str>,
        input: &CheckoutConfirmInput,
    ) -> Result<(u16, CheckoutConfirmResponse, bool), DomainError> {
        Self::confirm_checkout_with_stripe_runtime(
            pool,
            scope,
            checkout_id,
            idempotency_key,
            provided_cart_token,
            input,
            None,
        )
        .await
    }

    /// Two-stage checkout confirmation wired to real merchant-direct Stripe `POST /v1/payment_intents`
    /// when `stripe_runtime` is provided and the store has an active Stripe configuration.
    pub async fn confirm_checkout_with_stripe_runtime(
        pool: &PgPool,
        scope: StoreScopeGuard,
        checkout_id: CheckoutId,
        idempotency_key: &str,
        provided_cart_token: Option<&str>,
        input: &CheckoutConfirmInput,
        stripe_runtime: Option<&StripeRuntimeContext>,
    ) -> Result<(u16, CheckoutConfirmResponse, bool), DomainError> {
        let provider = PaymentProvider::from_str(&input.payment_provider)?;
        let payload_bytes = serde_json::to_vec(input).unwrap_or_default();
        let route_key = format!("POST /storefront/checkouts/{checkout_id}/confirm");
        let store_uuid = scope.store_id().as_uuid();

        // Stage 1: ACID Transaction
        let mut tx = pool.begin().await?;

        match PgIdempotencyStore::acquire_or_replay(
            &mut tx,
            scope.store_id(),
            "storefront_checkout_confirm",
            &route_key,
            idempotency_key,
            &payload_bytes,
        )
        .await?
        {
            IdempotencyOutcome::Replay {
                status_code,
                response_json,
            } => {
                tx.commit().await?;
                let parsed: CheckoutConfirmResponse = serde_json::from_value(response_json)
                    .map_err(|e| {
                        DomainError::Database(format!("Failed to deserialize replay JSON: {e}"))
                    })?;
                return Ok((status_code, parsed, true));
            }
            IdempotencyOutcome::AcquiredFresh => {}
        }

        type ConfirmLockTuple = (
            Uuid,
            Option<String>,
            String,
            Option<String>,
            Option<Uuid>,
            Option<serde_json::Value>,
            Option<serde_json::Value>,
            DateTime<Utc>,
            Option<Uuid>,
        );
        let co_row: Option<ConfirmLockTuple> = sqlx::query_as(
            r#"
            SELECT
                cart_id,
                customer_email,
                status,
                quote_fingerprint,
                shipping_method_id,
                shipping_address_json,
                billing_address_json,
                expires_at,
                fx_quote_id
              FROM checkout_sessions
             WHERE store_id = $1 AND id = $2
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(checkout_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;

        let (
            cart_uuid,
            email_opt,
            co_status,
            stored_fp_opt,
            ship_method_id,
            ship_addr_json,
            bill_addr_json,
            expires_at,
            stored_fx_quote_id,
        ) = co_row.ok_or_else(|| DomainError::NotFound {
            code: "CHECKOUT_NOT_FOUND",
            message: format!("Checkout {checkout_id} not found"),
        })?;

        if expires_at <= Utc::now() {
            return Err(DomainError::Conflict {
                code: "CHECKOUT_QUOTE_EXPIRED",
                message: "Checkout quote has expired; please re-quote".to_string(),
            });
        }

        if co_status != "quoted" {
            return Err(DomainError::Conflict {
                code: "INVALID_CHECKOUT_STATE",
                message: format!(
                    "Checkout {checkout_id} must be in 'quoted' status to confirm (current: '{co_status}')"
                ),
            });
        }

        let stored_fp = stored_fp_opt.ok_or_else(|| DomainError::Conflict {
            code: "QUOTE_STALE",
            message: "Checkout quote fingerprint was invalidated by a cart update".to_string(),
        })?;

        if stored_fp != input.quote_fingerprint {
            return Err(DomainError::Conflict {
                code: "QUOTE_STALE",
                message: "Provided quote_fingerprint does not match current checkout quote"
                    .to_string(),
            });
        }

        let ship_addr: Option<CheckoutAddress> =
            ship_addr_json.and_then(|v| serde_json::from_value(v).ok());
        let bill_addr: Option<CheckoutAddress> = bill_addr_json
            .clone()
            .and_then(|v| serde_json::from_value(v).ok());

        // Recompute authoritative server quote inside transaction to detect any catalog price/tax/stock/FX drift!
        let live_bundle = Self::compute_authoritative_quote_in_tx(
            &mut tx,
            scope,
            CartId::from_uuid(cart_uuid),
            provided_cart_token,
            ship_addr.as_ref(),
            bill_addr.as_ref(),
            ship_method_id,
            email_opt.as_deref(),
            stored_fx_quote_id,
        )
        .await?;

        if live_bundle.quote_fingerprint != input.quote_fingerprint {
            return Err(DomainError::Conflict {
                code: "QUOTE_STALE",
                message:
                    "Catalog prices, taxes, or shipping rates changed since quote was generated"
                        .to_string(),
            });
        }

        // Step 9 (P5-12C & P5-12F): Compute exact presentment payable_money (honoring any bound
        // accepted Transaction FX quote) and validate payment provider capability, merchant
        // governance, country, currency, payment method, wire encoding, and presentment/settlement
        // separation BEFORE creating any order or PaymentIntent!
        let requested_method = input
            .payment_method_type
            .as_deref()
            .map(PaymentMethodType::from_str)
            .transpose()?;
        let payable_money = if let Some(ref fx_snap) = live_bundle.fx_snapshot_json {
            let conv_minor = fx_snap["converted_amount_minor"]
                .as_i64()
                .ok_or(DomainError::ArithmeticOverflow)?;
            let q_ccy_str = fx_snap["quote_currency"]
                .as_str()
                .unwrap_or(live_bundle.currency.as_str());
            Money::new(conv_minor, CurrencyCode::from_str(q_ccy_str)?)?
        } else {
            Money::new(live_bundle.total_minor, live_bundle.currency)?
        };
        let payment_plan = PgPaymentProviderGovernanceRepository::validate_checkout_provider_in_tx(
            &mut tx,
            store_uuid,
            provider,
            Some(&live_bundle.dest_country),
            payable_money,
            requested_method,
            runtime_is_production(),
        )
        .await?;

        let order_id = OrderId::new();
        let order_number = format!(
            "FQ-{}",
            order_id.as_uuid().simple().to_string()[..8].to_uppercase()
        );
        let customer_email = email_opt.unwrap_or_else(|| "guest@example.com".to_string());

        // Allocate & reserve inventory deterministically FIRST across active locations
        // using canonical row-level `FOR UPDATE` locks (never `SKIP LOCKED`), so losing buyers
        // fail fast with 409 INSUFFICIENT_STOCK before any order rows are inserted.
        // Untracked digital items (`track_inventory = false`) do not create warehouse reservations.
        let res_reqs: Vec<(VariantId, u32)> = live_bundle
            .lines
            .iter()
            .filter(|l| l.track_inventory)
            .map(|l| (l.variant_id, l.quantity))
            .collect();
        if !res_reqs.is_empty() {
            let alloc_policy = AllocationPolicy {
                allow_split_fulfillment: true,
                allow_backorder: false,
                shipping_zone_id: None,
                required_capability: None,
            };
            let res_idem_key = format!("checkout:{checkout_id}:{idempotency_key}");
            PgInventoryRepository::allocate_and_reserve_in_tx(
                &mut tx,
                scope,
                checkout_id,
                None,
                &res_reqs,
                &alloc_policy,
                15,
                Some(&res_idem_key),
            )
            .await?;
        }

        // Generate 256-bit cryptographically random single-order guest lookup token
        let guest_lookup_token =
            format!("glt_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let guest_lookup_token_sha256 = hex::encode(Sha256::digest(guest_lookup_token.as_bytes()));

        // If an FX quote was bound to this checkout, require it to be accepted and atomically consume it
        // BEFORE creating any order or PaymentIntent!
        if let Some(fx_qid) = live_bundle.fx_quote_id {
            let consumed = sqlx::query(
                r#"
                UPDATE fx_quotes
                   SET status = 'consumed',
                       consumed_at = now()
                 WHERE store_id = $1
                   AND id = $2
                   AND status = 'accepted'
                   AND expires_at > now()
                "#,
            )
            .bind(store_uuid)
            .bind(fx_qid)
            .execute(&mut *tx)
            .await?;
            if consumed.rows_affected() == 0 {
                return Err(DomainError::Conflict {
                    code: "FX_QUOTE_NOT_ACCEPTED_OR_EXPIRED",
                    message: format!(
                        "FX quote {fx_qid} must be explicitly accepted and unexpired before order confirmation"
                    ),
                });
            }
        }

        // Insert immutable order header with persisted market-access, tax, FX & presentment/settlement snapshots
        let order_market_snapshot = live_bundle.market_decision.to_minimized_evidence_json();
        let presentment_ccy = payment_plan
            .presentment_settlement
            .presentment_currency
            .as_str();
        let settlement_ccy = payment_plan
            .presentment_settlement
            .settlement_currency
            .as_str();
        sqlx::query(
            r#"
            INSERT INTO orders (
                id, store_id, channel_id, cart_id, checkout_session_id,
                customer_id, customer_email, guest_lookup_token_sha256, order_number, currency, tax_inclusive,
                subtotal_minor, discount_minor, shipping_minor, tax_minor, total_minor,
                market_policy_version, market_decision_code, market_policy_snapshot,
                tax_provider_id, tax_rule_version, tax_calculation_ref, tax_snapshot_json,
                presentment_currency, settlement_currency, payment_provider_capability_version,
                base_currency, fx_quote_id, fx_snapshot_json,
                order_status, payment_status, fulfillment_status, return_status
            ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, $9, $10, $11,
                $12, $13, $14, $15, $16,
                $17, $18, $19,
                $20, $21, $22, $23,
                $24, $25, $26,
                $27, $28, $29,
                'placed', 'pending', 'unfulfilled', 'none'
            )
            "#,
        )
        .bind(order_id.as_uuid())
        .bind(store_uuid)
        .bind(live_bundle.channel_id)
        .bind(cart_uuid)
        .bind(checkout_id.as_uuid())
        .bind(live_bundle.customer_id)
        .bind(&customer_email)
        .bind(&guest_lookup_token_sha256)
        .bind(&order_number)
        .bind(live_bundle.currency.as_str())
        .bind(live_bundle.tax_inclusive)
        .bind(live_bundle.subtotal_minor)
        .bind(live_bundle.discount_minor)
        .bind(live_bundle.shipping_minor)
        .bind(live_bundle.tax_minor)
        .bind(live_bundle.total_minor)
        .bind(&live_bundle.market_decision.policy_version)
        .bind(&live_bundle.market_decision.decision_code)
        .bind(&order_market_snapshot)
        .bind(&live_bundle.tax_provider_id)
        .bind(live_bundle.tax_rule_version.to_string())
        .bind(&live_bundle.tax_calculation_ref)
        .bind(&live_bundle.tax_snapshot_json)
        .bind(presentment_ccy)
        .bind(settlement_ccy)
        .bind(&payment_plan.capability_version)
        .bind(live_bundle.currency.as_str())
        .bind(live_bundle.fx_quote_id)
        .bind(&live_bundle.fx_snapshot_json)
        .execute(&mut *tx)
        .await?;

        PgTaxGovernanceRepository::record_calculation_audit_in_tx(
            &mut tx,
            &RecordTaxCalculationAuditInput {
                store_id: store_uuid,
                calculation_ref: live_bundle.tax_calculation_ref.clone(),
                event_kind: "checkout_confirm".to_string(),
                provider_id: live_bundle.tax_provider_id.clone(),
                rule_version: live_bundle.tax_rule_version,
                destination_country: live_bundle.dest_country.clone(),
                destination_region: live_bundle.dest_region.clone(),
                currency_code: live_bundle.currency.as_str().to_string(),
                applicability_outcome: live_bundle.tax_applicability_outcome.clone(),
                taxable_base_minor: live_bundle
                    .subtotal_minor
                    .saturating_sub(live_bundle.discount_minor)
                    .saturating_add(live_bundle.shipping_minor),
                tax_total_minor: live_bundle.tax_minor,
                rounding_mode: "half_up".to_string(),
                order_id: Some(order_id.as_uuid()),
                checkout_session_id: Some(checkout_id.as_uuid()),
                failure_code: None,
                request_id: format!("checkout-confirm-{}", order_id.as_uuid()),
            },
        )
        .await?;

        PgMarketAccessRepository::insert_decision_audit_in_tx(
            &mut tx,
            &live_bundle.market_decision,
            &MarketAuditTargetContext {
                event_kind: "order_confirm_check",
                cart_id: Some(cart_uuid),
                checkout_session_id: Some(checkout_id.as_uuid()),
                order_id: Some(order_id.as_uuid()),
                actor_type: "customer",
                actor_id: live_bundle.customer_id,
            },
        )
        .await?;

        sqlx::query(
            "UPDATE inventory_reservations SET order_id = $1 WHERE store_id = $2 AND checkout_session_id = $3 AND status = 'held'",
        )
        .bind(order_id.as_uuid())
        .bind(store_uuid)
        .bind(checkout_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        // Reserve any applied coupon redemptions atomically under `FOR UPDATE` lock on `coupon_codes`
        // and record immutable `order_discounts` snapshots
        for disc in &live_bundle.applied_discounts {
            if let Some(coupon_id) = disc.coupon_code_id {
                let res_idem = format!("{idempotency_key}:coupon:{coupon_id}");
                PgPromotionRepository::reserve_coupon_in_tx(
                    &mut tx,
                    scope,
                    coupon_id,
                    Some(checkout_id.as_uuid()),
                    Some(order_id),
                    live_bundle.customer_id,
                    Some(&customer_email),
                    disc.amount,
                    &res_idem,
                    15,
                )
                .await?;
            }

            sqlx::query(
                r#"
                INSERT INTO order_discounts (
                    store_id, order_id, promotion_id, coupon_code_id,
                    code_snapshot, title_snapshot, amount_minor, metadata
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                "#,
            )
            .bind(store_uuid)
            .bind(order_id.as_uuid())
            .bind(disc.promotion_id)
            .bind(disc.coupon_code_id)
            .bind(disc.coupon_code.as_deref().or(Some(&disc.promotion_code)))
            .bind(&disc.promotion_name)
            .bind(disc.amount.amount_minor())
            .bind(serde_json::json!({
                "stacking_policy": disc.stacking_policy,
                "is_shipping_discount": disc.is_shipping_discount,
                "line_allocations": disc.line_allocations
            }))
            .execute(&mut *tx)
            .await?;
        }

        // Insert immutable order_lines and order_tax_lines
        for line in &live_bundle.lines {
            let line_id = OrderLineId::new();
            sqlx::query(
                r#"
                INSERT INTO order_lines (
                    id, store_id, order_id, variant_id, sku_snapshot, name_snapshot,
                    requires_shipping, quantity, unit_amount_minor, subtotal_amount_minor,
                    discount_amount_minor, tax_rate_bps, tax_amount_minor, total_amount_minor
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
                "#,
            )
            .bind(line_id.as_uuid())
            .bind(store_uuid)
            .bind(order_id.as_uuid())
            .bind(line.variant_id.as_uuid())
            .bind(&line.sku)
            .bind(&line.title)
            .bind(line.requires_shipping)
            .bind(i32::try_from(line.quantity).unwrap_or(1))
            .bind(line.unit_minor)
            .bind(line.subtotal_minor)
            .bind(line.discount_minor)
            .bind(i32::try_from(line.tax_rate_bps).unwrap_or(0))
            .bind(line.tax_minor)
            .bind(line.total_minor)
            .execute(&mut *tx)
            .await?;

            // Insert one order_tax_lines row per TaxComponentSnapshot (multi-jurisdiction support)
            for comp in &line.tax_components {
                sqlx::query(
                    r#"
                    INSERT INTO order_tax_lines (
                        store_id, order_id, order_line_id, title, jurisdiction_code,
                        rate_bps, taxable_amount_minor, tax_amount_minor,
                        tax_zone_id, tax_rule_id, tax_regime, authority_level, tax_class,
                        compound, tax_inclusive, rule_version_snapshot, exemption_id, currency
                    ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
                    "#,
                )
                .bind(store_uuid)
                .bind(order_id.as_uuid())
                .bind(line_id.as_uuid())
                .bind(&comp.title)
                .bind(&comp.jurisdiction_code)
                .bind(i32::try_from(comp.rate_bps).unwrap_or(0))
                .bind(comp.taxable_amount.amount_minor())
                .bind(comp.tax_amount.amount_minor())
                .bind(comp.tax_zone_id)
                .bind(comp.tax_rule_id)
                .bind(comp.tax_regime.as_str())
                .bind(comp.authority_level.as_str())
                .bind(comp.tax_class.as_str())
                .bind(comp.compound)
                .bind(comp.tax_inclusive)
                .bind(comp.rule_version)
                .bind(comp.exemption_id)
                .bind(live_bundle.currency.as_str())
                .execute(&mut *tx)
                .await?;
            }
            // Fallback: zero-rated / non_taxable lines get a zero row
            if line.tax_components.is_empty() {
                sqlx::query(
                    r#"
                    INSERT INTO order_tax_lines (
                        store_id, order_id, order_line_id, title, jurisdiction_code,
                        rate_bps, taxable_amount_minor, tax_amount_minor
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                    "#,
                )
                .bind(store_uuid)
                .bind(order_id.as_uuid())
                .bind(line_id.as_uuid())
                .bind(&line.tax_title)
                .bind(&line.tax_jurisdiction)
                .bind(0i32)
                .bind(line.subtotal_minor.saturating_sub(line.discount_minor))
                .bind(0i64)
                .execute(&mut *tx)
                .await?;
            }
        }

        if live_bundle.shipping_minor > 0 || live_bundle.shipping_method_id.is_some() {
            let dest_snap = ship_addr
                .as_ref()
                .and_then(|a| serde_json::to_value(a).ok())
                .unwrap_or_else(|| serde_json::json!({}));
            let (order_shipping_line_id,): (Uuid,) = sqlx::query_as(
                r#"
                INSERT INTO order_shipping_lines (
                    store_id, order_id, shipping_method_id, code_snapshot, name_snapshot,
                    amount_minor, discount_amount_minor, currency, rate_version_snapshot,
                    destination_snapshot, rate_breakdown_json
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                RETURNING id
                "#,
            )
            .bind(store_uuid)
            .bind(order_id.as_uuid())
            .bind(live_bundle.shipping_method_id)
            .bind(&live_bundle.shipping_code)
            .bind(&live_bundle.shipping_name)
            .bind(live_bundle.shipping_minor)
            .bind(live_bundle.shipping_discount_minor)
            .bind(live_bundle.currency.as_str())
            .bind(live_bundle.shipping_config_version)
            .bind(dest_snap)
            .bind(&live_bundle.shipping_breakdown_json)
            .fetch_one(&mut *tx)
            .await?;

            // Insert shipping tax component rows into order_tax_lines linked to order_shipping_line_id
            for comp in &live_bundle.shipping_tax_components {
                sqlx::query(
                    r#"
                    INSERT INTO order_tax_lines (
                        store_id, order_id, order_shipping_line_id, title, jurisdiction_code,
                        rate_bps, taxable_amount_minor, tax_amount_minor,
                        tax_zone_id, tax_rule_id, tax_regime, authority_level, tax_class,
                        compound, tax_inclusive, rule_version_snapshot, exemption_id, currency
                    ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
                    "#,
                )
                .bind(store_uuid)
                .bind(order_id.as_uuid())
                .bind(order_shipping_line_id)
                .bind(&comp.title)
                .bind(&comp.jurisdiction_code)
                .bind(i32::try_from(comp.rate_bps).unwrap_or(0))
                .bind(comp.taxable_amount.amount_minor())
                .bind(comp.tax_amount.amount_minor())
                .bind(comp.tax_zone_id)
                .bind(comp.tax_rule_id)
                .bind(comp.tax_regime.as_str())
                .bind(comp.authority_level.as_str())
                .bind(comp.tax_class.as_str())
                .bind(comp.compound)
                .bind(comp.tax_inclusive)
                .bind(comp.rule_version)
                .bind(comp.exemption_id)
                .bind(live_bundle.currency.as_str())
                .execute(&mut *tx)
                .await?;
            }
        }

        if let Some(ref s_addr) = ship_addr {
            let s_val = s_addr.validate_international()?;
            let s_areas_json = serde_json::to_value(&s_addr.administrative_areas)
                .unwrap_or_else(|_| serde_json::json!([]));
            let s_postal: Option<&str> = s_val.normalized_postal_code.as_deref();
            let s_phone_norm = s_val
                .normalized_phone
                .as_ref()
                .map(|p| p.normalized.as_str());
            sqlx::query(
                r#"
                INSERT INTO order_addresses (
                    store_id, order_id, address_type, recipient_name, company,
                    line1, line2, dependent_locality, city, region_code, subdivision_code,
                    administrative_areas_json, postal_code, country_code,
                    delivery_instructions, phone, phone_normalized, raw_address_json
                ) VALUES ($1, $2, 'shipping', $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
                "#,
            )
            .bind(store_uuid)
            .bind(order_id.as_uuid())
            .bind(&s_addr.recipient_name)
            .bind(&s_addr.company)
            .bind(&s_addr.line1)
            .bind(&s_addr.line2)
            .bind(&s_addr.dependent_locality)
            .bind(&s_addr.city)
            .bind(&s_addr.region_code)
            .bind(&s_val.normalized_subdivision_code)
            .bind(&s_areas_json)
            .bind(s_postal)
            .bind(s_val.canonical_country.as_str())
            .bind(&s_addr.delivery_instructions)
            .bind(&s_addr.phone)
            .bind(s_phone_norm)
            .bind(&s_val.preserved_address.raw_input)
            .execute(&mut *tx)
            .await?;
        }

        if let Some(b_addr) =
            bill_addr_json.and_then(|v| serde_json::from_value::<CheckoutAddress>(v).ok())
        {
            let b_val = b_addr.validate_international()?;
            let b_areas_json = serde_json::to_value(&b_addr.administrative_areas)
                .unwrap_or_else(|_| serde_json::json!([]));
            let b_postal: Option<&str> = b_val.normalized_postal_code.as_deref();
            let b_phone_norm = b_val
                .normalized_phone
                .as_ref()
                .map(|p| p.normalized.as_str());
            sqlx::query(
                r#"
                INSERT INTO order_addresses (
                    store_id, order_id, address_type, recipient_name, company,
                    line1, line2, dependent_locality, city, region_code, subdivision_code,
                    administrative_areas_json, postal_code, country_code,
                    delivery_instructions, phone, phone_normalized, raw_address_json
                ) VALUES ($1, $2, 'billing', $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
                ON CONFLICT (order_id, address_type) DO NOTHING
                "#,
            )
            .bind(store_uuid)
            .bind(order_id.as_uuid())
            .bind(&b_addr.recipient_name)
            .bind(&b_addr.company)
            .bind(&b_addr.line1)
            .bind(&b_addr.line2)
            .bind(&b_addr.dependent_locality)
            .bind(&b_addr.city)
            .bind(&b_addr.region_code)
            .bind(&b_val.normalized_subdivision_code)
            .bind(&b_areas_json)
            .bind(b_postal)
            .bind(b_val.canonical_country.as_str())
            .bind(&b_addr.delivery_instructions)
            .bind(&b_addr.phone)
            .bind(b_phone_norm)
            .bind(&b_val.preserved_address.raw_input)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            r#"
            INSERT INTO order_status_events (
                store_id, order_id, dimension, from_status, to_status, actor_type, note
            ) VALUES ($1, $2, 'order', 'draft', 'placed', 'customer', 'Checkout confirmed')
            "#,
        )
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        // Create durable PaymentIntent and PaymentAttempt
        let payment_intent_id = PaymentIntentId::new();
        let payment_attempt_id = PaymentAttemptId::new();
        let account_ref = match provider {
            PaymentProvider::StripeV1 => "acct_stripe_sandbox",
            PaymentProvider::ManualV1 => "offline",
            PaymentProvider::VnpayV1 => "vnpay_sandbox",
        };

        let settlement_amount_minor = payment_plan
            .presentment_settlement
            .settlement_amount
            .map(Money::amount_minor);
        sqlx::query(
            r#"
            INSERT INTO payment_intents (
                id, store_id, order_id, provider, provider_account_ref,
                currency, amount_minor, presentment_currency, presentment_amount_minor,
                settlement_currency, settlement_amount_minor, payment_method_type,
                capture_method, provider_capability_version, status
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, 'created')
            "#,
        )
        .bind(payment_intent_id.as_uuid())
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .bind(provider.as_str())
        .bind(account_ref)
        .bind(payable_money.currency().as_str())
        .bind(payable_money.amount_minor())
        .bind(presentment_ccy)
        .bind(payable_money.amount_minor())
        .bind(settlement_ccy)
        .bind(settlement_amount_minor)
        .bind(payment_plan.payment_method.as_str())
        .bind(payment_plan.capture_method.as_str())
        .bind(&payment_plan.capability_version)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO payment_attempts (
                id, store_id, payment_intent_id, idempotency_key, status
            ) VALUES ($1, $2, $3, $4, 'created')
            "#,
        )
        .bind(payment_attempt_id.as_uuid())
        .bind(store_uuid)
        .bind(payment_intent_id.as_uuid())
        .bind(idempotency_key)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE carts SET status = 'converted', version = version + 1, updated_at = now() WHERE store_id = $1 AND id = $2",
        )
        .bind(store_uuid)
        .bind(cart_uuid)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE checkout_sessions SET status = 'payment_pending', version = version + 1, updated_at = now() WHERE store_id = $1 AND id = $2",
        )
        .bind(store_uuid)
        .bind(checkout_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO outbox_events (
                id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
            ) VALUES ($1, $2, 'order.placed.v1', 'order', $3, $4, 10)
            "#,
        )
        .bind(OutboxEventId::new().as_uuid())
        .bind(store_uuid)
        .bind(order_id.as_uuid())
        .bind(serde_json::json!({
            "order_id": order_id,
            "order_number": order_number,
            "checkout_id": checkout_id,
            "payment_intent_id": payment_intent_id,
            "total_minor": live_bundle.total_minor,
            "currency": live_bundle.currency.as_str(),
            "destination_country": live_bundle.market_decision.country_code,
            "market_access_outcome": live_bundle.market_decision.outcome.as_str(),
            "market_policy_version": live_bundle.market_decision.policy_version
        }))
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        // Payment-Intent Authorization Boundary: re-evaluate central market-access policy
        // immediately before initializing any external/local payment provider session.
        let pi_trace_id = format!("pi-boundary-{}", payment_intent_id.as_uuid());
        let pi_decision = PgMarketAccessRepository::evaluate_items(
            pool,
            scope,
            &live_bundle.market_decision.country_code,
            live_bundle.market_decision.subdivision_code.as_deref(),
            &live_bundle.market_items,
            &BTreeSet::new(),
            false,
            &pi_trace_id,
            Some(&MarketAuditTargetContext {
                event_kind: "payment_intent_check",
                cart_id: Some(cart_uuid),
                checkout_session_id: Some(checkout_id.as_uuid()),
                order_id: Some(order_id.as_uuid()),
                actor_type: "system",
                actor_id: live_bundle.customer_id,
            }),
        )
        .await?;
        if !pi_decision.outcome.is_permitted() {
            return Err(pi_decision.into_enforcement_error());
        }

        // Stage 2: Initialize payment provider outside inventory/order locks
        let (init_outcome, stripe_pk, resolved_account_ref, resolved_mode, stripe_req_id) =
            if provider == PaymentProvider::StripeV1 {
                let stripe_res = initialize_stripe_intent_for_order(
                    pool,
                    stripe_runtime,
                    scope.store_id(),
                    order_id,
                    &order_number,
                    payment_intent_id,
                    payment_attempt_id,
                    payable_money,
                    Some(&customer_email),
                    input.require_3ds_action,
                )
                .await?;
                (
                    stripe_res.outcome,
                    stripe_res.publishable_key,
                    stripe_res.provider_account_ref,
                    stripe_res.provider_mode,
                    stripe_res.stripe_request_id,
                )
            } else {
                let outcome = initialize_provider_session(
                    provider,
                    payment_intent_id,
                    payment_attempt_id,
                    input.require_3ds_action,
                );
                let mode = if provider == PaymentProvider::ManualV1 {
                    "offline"
                } else {
                    "test"
                };
                (
                    outcome,
                    None,
                    account_ref.to_string(),
                    mode.to_string(),
                    None,
                )
            };

        let response = CheckoutConfirmResponse {
            checkout_id,
            order_id,
            order_number,
            status: init_outcome.checkout_status.clone(),
            payment_intent_id,
            provider_client_secret: init_outcome.client_secret.clone(),
            redirect_url: init_outcome.redirect_url.clone(),
            guest_lookup_token: Some(guest_lookup_token),
            stripe_publishable_key: stripe_pk,
            presentment_currency: Some(presentment_ccy.to_string()),
            settlement_currency: Some(settlement_ccy.to_string()),
            payment_provider_capability_version: Some(payment_plan.capability_version.clone()),
            tax_calculation_ref: Some(live_bundle.tax_calculation_ref.clone()),
            fx_quote_id: live_bundle.fx_quote_id,
            fx_snapshot: live_bundle.fx_snapshot_json.clone(),
        };
        let response_json = serde_json::to_value(&response).unwrap_or_default();

        let mut stage2_tx = pool.begin().await?;
        sqlx::query(
            r#"
            UPDATE payment_intents
               SET provider_intent_ref = $1,
                   provider_account_ref = $2,
                   provider_mode = $3,
                   stripe_request_id = $4,
                   status = $5,
                   version = version + 1,
                   updated_at = now()
             WHERE id = $6 AND store_id = $7
            "#,
        )
        .bind(&init_outcome.provider_intent_ref)
        .bind(&resolved_account_ref)
        .bind(&resolved_mode)
        .bind(&stripe_req_id)
        .bind(&init_outcome.intent_status)
        .bind(payment_intent_id.as_uuid())
        .bind(store_uuid)
        .execute(&mut *stage2_tx)
        .await?;

        sqlx::query(
            r#"
            UPDATE payment_attempts
               SET status = $1,
                   redirect_url = $2,
                   updated_at = now()
             WHERE id = $3 AND store_id = $4
            "#,
        )
        .bind(&init_outcome.intent_status)
        .bind(&init_outcome.redirect_url)
        .bind(payment_attempt_id.as_uuid())
        .bind(store_uuid)
        .execute(&mut *stage2_tx)
        .await?;

        if init_outcome.checkout_status == "requires_action" {
            sqlx::query(
                "UPDATE checkout_sessions SET status = 'requires_action', updated_at = now() WHERE id = $1 AND store_id = $2",
            )
            .bind(checkout_id.as_uuid())
            .bind(store_uuid)
            .execute(&mut *stage2_tx)
            .await?;
        }

        PgIdempotencyStore::complete(
            &mut stage2_tx,
            scope.store_id(),
            "storefront_checkout_confirm",
            &route_key,
            idempotency_key,
            202,
            &response_json,
        )
        .await?;

        stage2_tx.commit().await?;

        Ok((202, response, false))
    }

    #[allow(clippy::too_many_arguments)]
    async fn compute_authoritative_quote_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        cart_id: CartId,
        provided_cart_token: Option<&str>,
        shipping_address: Option<&CheckoutAddress>,
        billing_address: Option<&CheckoutAddress>,
        shipping_method_id: Option<Uuid>,
        customer_email: Option<&str>,
        fx_quote_id: Option<Uuid>,
    ) -> Result<ComputedQuoteBundle, DomainError> {
        let store_uuid = scope.store_id().as_uuid();

        let (tax_inclusive,): (bool,) =
            sqlx::query_as("SELECT tax_inclusive_pricing FROM stores WHERE id = $1")
                .bind(store_uuid)
                .fetch_one(&mut **tx)
                .await?;

        type CartHeaderTuple = (
            Uuid,
            String,
            String,
            Option<String>,
            Option<Uuid>,
            Option<Uuid>,
            Option<String>,
            Option<String>,
        );
        let cart_row: Option<CartHeaderTuple> = sqlx::query_as(
            "SELECT channel_id, trim(currency), status, access_token_sha256, customer_id, coupon_code_id, trim(destination_country_code), destination_subdivision_code FROM carts WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(cart_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (
            channel_id,
            curr_str,
            cart_status,
            token_hash,
            customer_id,
            coupon_code_id,
            cart_dest_country,
            cart_dest_subdivision,
        ) = cart_row.ok_or_else(|| DomainError::NotFound {
            code: "CART_NOT_FOUND",
            message: format!("Cart {cart_id} not found"),
        })?;

        PgCartRepository::verify_guest_cart_token(token_hash.as_deref(), provided_cart_token)?;

        if cart_status != "open" {
            return Err(DomainError::Conflict {
                code: "CART_NOT_OPEN",
                message: format!("Cart {cart_id} is in '{cart_status}' status"),
            });
        }

        let currency = CurrencyCode::from_str(&curr_str)?;
        let now = Utc::now();

        let coupon_code_str: Option<String> = if let Some(cid) = coupon_code_id {
            let row: Option<(String,)> =
                sqlx::query_as("SELECT code FROM coupon_codes WHERE store_id = $1 AND id = $2")
                    .bind(store_uuid)
                    .bind(cid)
                    .fetch_optional(&mut **tx)
                    .await?;
            let code_val = row
                .ok_or_else(|| DomainError::NotFound {
                    code: "COUPON_NOT_FOUND",
                    message: "Coupon attached to cart no longer exists".to_string(),
                })?
                .0;
            // Validate coupon is still active, within schedule, and has remaining quota
            let _ = PgPromotionRepository::validate_coupon_for_cart_in_tx(
                tx,
                scope,
                &code_val,
                currency,
                customer_id,
                now,
            )
            .await?;
            Some(code_val)
        } else {
            None
        };

        type RawCartLineTuple = (
            Uuid,
            Uuid,
            String,
            String,
            String,
            String,
            bool,
            bool,
            bool,
            bool,
            i32,
            i32,
            String,
            Option<Uuid>,
            i64,
        );
        let raw_lines: Vec<RawCartLineTuple> = sqlx::query_as(
            r#"
            SELECT
                cl.variant_id,
                pv.product_id,
                pv.sku,
                p.title || ' - ' || pv.title AS full_title,
                p.status AS product_status,
                p.tax_class,
                pv.active AS variant_active,
                pv.requires_shipping,
                pv.track_inventory,
                pv.allow_backorder,
                cl.quantity,
                pv.weight_grams,
                pv.shipping_class,
                (
                    SELECT ib.location_id
                      FROM inventory_balances ib
                     WHERE ib.store_id = cl.store_id AND ib.variant_id = cl.variant_id
                     ORDER BY (ib.on_hand - ib.reserved - ib.allocated) DESC, ib.id ASC
                     LIMIT 1
                ) AS location_id,
                COALESCE((
                    SELECT SUM(ib.on_hand - ib.reserved - ib.allocated)
                      FROM inventory_balances ib
                     WHERE ib.store_id = cl.store_id AND ib.variant_id = cl.variant_id
                ), 0)::bigint AS ats
              FROM cart_lines cl
              JOIN product_variants pv ON pv.store_id = cl.store_id AND pv.id = cl.variant_id
              JOIN products p ON p.store_id = pv.store_id AND p.id = pv.product_id
             WHERE cl.store_id = $1 AND cl.cart_id = $2
             ORDER BY cl.variant_id ASC
            "#,
        )
        .bind(store_uuid)
        .bind(cart_id.as_uuid())
        .fetch_all(&mut **tx)
        .await?;

        if raw_lines.is_empty() {
            return Err(DomainError::Validation {
                code: "EMPTY_CART",
                message: "Cannot create checkout quote for an empty cart".to_string(),
            });
        }

        // Step 1 & 2: Resolve catalog items & authoritative product prices via PricingEngine
        struct PreTaxLine {
            variant_id: VariantId,
            location_id: LocationId,
            sku: String,
            title: String,
            tax_class: String,
            requires_shipping: bool,
            track_inventory: bool,
            quantity: u32,
            unit_minor: i64,
            subtotal_minor: i64,
        }

        let mut pre_tax_lines = Vec::with_capacity(raw_lines.len());
        let mut eval_lines = Vec::with_capacity(raw_lines.len());
        let mut shipping_pkg_lines = Vec::with_capacity(raw_lines.len());
        let mut market_items = Vec::with_capacity(raw_lines.len());
        let mut subtotal_minor: i64 = 0;

        for (
            var_uuid,
            prod_uuid,
            sku,
            full_title,
            prod_status,
            tax_class,
            var_active,
            req_ship,
            track_inv,
            allow_backorder,
            qty_i32,
            weight_g_i32,
            shipping_class,
            loc_opt,
            ats,
        ) in raw_lines
        {
            if prod_status != "active" || !var_active {
                return Err(DomainError::Conflict {
                    code: "VARIANT_NOT_PUBLISHED",
                    message: format!("Variant {var_uuid} is no longer active"),
                });
            }
            let qty = u32::try_from(qty_i32).unwrap_or(1);
            if track_inv && !allow_backorder && ats < i64::from(qty) {
                return Err(DomainError::Conflict {
                    code: "INSUFFICIENT_STOCK",
                    message: format!(
                        "Insufficient stock for SKU '{sku}': requested {qty}, available {ats}"
                    ),
                });
            }
            let location_uuid = match loc_opt {
                Some(id) => id,
                None if !track_inv => Uuid::nil(),
                None => {
                    return Err(DomainError::Validation {
                        code: "INVENTORY_LOCATION_NOT_FOUND",
                        message: format!("No inventory balance location found for SKU '{sku}'"),
                    });
                }
            };

            let variant_id = VariantId::from_uuid(var_uuid);
            let pricing_ctx = PricingContext {
                store_id: store_uuid,
                variant_id,
                currency,
                sales_channel_id: Some(channel_id),
                customer_group_id: None,
                quantity: qty,
                at: now,
            };
            let resolved_price = PricingEngine::resolve_in_tx(tx, &pricing_ctx)
                .await
                .map_err(|_| DomainError::Validation {
                    code: "VARIANT_PRICE_MISSING_FOR_CURRENCY",
                    message: format!("SKU '{sku}' has no active price in {}", currency.as_str()),
                })?;

            let unit_minor = resolved_price.unit_price.amount_minor();
            let line_sub_minor = resolved_price.line_subtotal.amount_minor();
            subtotal_minor = subtotal_minor
                .checked_add(line_sub_minor)
                .ok_or(DomainError::ArithmeticOverflow)?;

            let cat_rows: Vec<(Uuid,)> = sqlx::query_as(
                "SELECT category_id FROM product_categories WHERE store_id = $1 AND product_id = $2",
            )
            .bind(store_uuid)
            .bind(prod_uuid)
            .fetch_all(&mut **tx)
            .await?;
            let category_ids = cat_rows.into_iter().map(|r| r.0).collect();

            eval_lines.push(EvaluationLine {
                variant_id,
                product_id: Some(prod_uuid),
                category_ids,
                quantity: qty,
                unit_price: resolved_price.unit_price,
            });

            shipping_pkg_lines.push(ShippingPackageLine {
                variant_id,
                sku: sku.clone(),
                quantity: qty,
                requires_shipping: req_ship,
                weight_grams: u32::try_from(weight_g_i32).unwrap_or(0),
                length_mm: None,
                width_mm: None,
                height_mm: None,
                shipping_class,
            });

            pre_tax_lines.push(PreTaxLine {
                variant_id,
                location_id: LocationId::from_uuid(location_uuid),
                sku,
                title: full_title,
                tax_class,
                requires_shipping: req_ship,
                track_inventory: track_inv,
                quantity: qty,
                unit_minor,
                subtotal_minor: line_sub_minor,
            });
            market_items.push(MarketCheckTargetItem {
                product_id: prod_uuid,
                variant_id: Some(var_uuid),
                product_kind: if req_ship {
                    ProductKind::Physical
                } else {
                    ProductKind::Digital
                },
            });
        }

        // Step 2b: Central Server-Side Market-Access Policy Enforcement (physical + digital goods)
        // Authoritative destination derived strictly from server-side shipping/billing/cart context.
        let (auth_dest_country, auth_dest_subdivision): (String, Option<String>) =
            if let Some(addr) = shipping_address.or(billing_address) {
                (
                    addr.country_code.trim().to_ascii_uppercase(),
                    addr.effective_subdivision_hint().map(str::to_string),
                )
            } else if let Some(ref cart_cc) = cart_dest_country {
                (cart_cc.clone(), cart_dest_subdivision.clone())
            } else {
                ("US".to_string(), None)
            };
        let market_trace_id = format!("checkout-quote-{}", cart_id.as_uuid());
        let market_decision = PgMarketAccessRepository::evaluate_items_in_tx(
            tx,
            scope,
            &auth_dest_country,
            auth_dest_subdivision.as_deref(),
            &market_items,
            &BTreeSet::new(),
            false,
            &market_trace_id,
            None,
        )
        .await?;
        if !market_decision.outcome.is_permitted() {
            return Err(market_decision.into_enforcement_error());
        }

        // Step 3: Evaluate Product/Order Promotions first (Pass A) to obtain authoritative post_discount_subtotal
        let promo_candidates = PgPromotionRepository::load_evaluation_candidates_in_tx(
            tx,
            scope,
            currency,
            coupon_code_id,
            customer_id,
            None,
        )
        .await?;

        let pre_ship_eval_ctx = PromotionEvaluationContext {
            store_id: store_uuid,
            currency,
            customer_id,
            customer_email: None,
            customer_group_ids: Vec::new(),
            is_first_order: true,
            applied_coupon_codes: coupon_code_str.iter().cloned().collect(),
            cart_total: Money::new(subtotal_minor, currency)?,
            shipping_amount: Money::zero(currency),
            lines: eval_lines.clone(),
            at: now,
        };
        let pre_ship_promo_eval = PromotionEngine::evaluate(&promo_candidates, &pre_ship_eval_ctx)?;

        // Step 4 & 5: Determine Shipping Requirements & Resolve Shipping Rates via ShippingEngine
        let domain_dest = shipping_address.map(|a| DomainShippingAddress {
            country_code: a.country_code.clone(),
            region_code: a.region_code.clone(),
            postal_code: Some(a.postal_code.clone()),
        });
        let shipping_catalog = PgShippingRepository::load_catalog_snapshot_in_tx(tx, scope).await?;
        let shipping_ctx = ShippingRateContext {
            store_id: store_uuid,
            currency,
            destination: domain_dest,
            pre_discount_subtotal: Money::new(subtotal_minor, currency)?,
            post_discount_subtotal: pre_ship_promo_eval.net_subtotal,
            lines: shipping_pkg_lines,
            selected_method_id: shipping_method_id,
            dimensional_config: None,
            at: now,
        };

        let shipping_calc = ShippingEngine::evaluate(&shipping_catalog, &shipping_ctx).map_err(
            |err| match err {
                DomainError::Validation {
                    code: "SHIPPING_UNAVAILABLE",
                    message,
                } => DomainError::Validation {
                    code: "SHIPPING_NOT_CONFIGURED_FOR_DESTINATION",
                    message,
                },
                other => other,
            },
        )?;

        let (
            resolved_ship_method_id,
            ship_code,
            ship_name,
            shipping_minor,
            shipping_config_version,
            shipping_breakdown_json,
        ) = if let Some(ref sq) = shipping_calc.selected_quote {
            (
                Some(sq.method_id),
                sq.method_code.clone(),
                sq.method_name.clone(),
                sq.effective_amount.amount_minor(),
                sq.config_version,
                serde_json::to_value(sq).unwrap_or_else(|_| serde_json::json!({})),
            )
        } else {
            (
                None,
                "digital".to_string(),
                "Digital Delivery".to_string(),
                0,
                1,
                serde_json::json!({"mode": "digital_only"}),
            )
        };

        let tax_dest_addr = shipping_address.or(billing_address);
        let dest_country = if let Some(addr) = tax_dest_addr {
            addr.country_code.trim().to_ascii_uppercase()
        } else {
            "US".to_string()
        };

        // Step 6: Apply Eligible Shipping Promotions (Pass B) against resolved shipping_minor
        let full_eval_ctx = PromotionEvaluationContext {
            shipping_amount: Money::new(shipping_minor, currency)?,
            ..pre_ship_eval_ctx
        };
        let promo_eval = PromotionEngine::evaluate(&promo_candidates, &full_eval_ctx)?;
        let line_discounts = PgPromotionRepository::line_discount_map(&promo_eval);
        let discount_minor = promo_eval.total_discount.amount_minor();
        let shipping_discount_minor = promo_eval.shipping_discount.amount_minor();

        // Step 7 & 8: Compute multi-jurisdiction tax via TaxEngine on post-discount taxable subtotals
        let tax_catalog = PgTaxRepository::load_catalog_snapshot_in_tx(tx, scope).await?;

        // Build TaxableLineInputs from pre_tax_lines (post-discount amounts)
        let mut taxable_lines: Vec<TaxableLineInput> = Vec::with_capacity(pre_tax_lines.len());
        // We also need line discount map per-line to build line totals below
        struct PreTaxComputed {
            variant_id: VariantId,
            location_id: LocationId,
            sku: String,
            title: String,
            requires_shipping: bool,
            track_inventory: bool,
            quantity: u32,
            unit_minor: i64,
            subtotal_minor: i64,
            discount_minor: i64,
            net_line_minor: i64,
        }
        let mut pre_computed: Vec<PreTaxComputed> = Vec::with_capacity(pre_tax_lines.len());
        for pt in pre_tax_lines {
            let line_disc_minor = line_discounts
                .get(&pt.variant_id)
                .copied()
                .unwrap_or(0)
                .min(pt.subtotal_minor);
            let net_line_minor = pt.subtotal_minor.saturating_sub(line_disc_minor);
            let net_line_money = Money::new(net_line_minor, currency)?;
            let tax_class_enum = pt
                .tax_class
                .parse::<TaxClass>()
                .unwrap_or(TaxClass::Standard);
            taxable_lines.push(TaxableLineInput {
                line_key: pt.variant_id.as_uuid().to_string(),
                tax_class: tax_class_enum,
                post_discount_amount: net_line_money,
            });
            pre_computed.push(PreTaxComputed {
                variant_id: pt.variant_id,
                location_id: pt.location_id,
                sku: pt.sku,
                title: pt.title,
                requires_shipping: pt.requires_shipping,
                track_inventory: pt.track_inventory,
                quantity: pt.quantity,
                unit_minor: pt.unit_minor,
                subtotal_minor: pt.subtotal_minor,
                discount_minor: line_disc_minor,
                net_line_minor,
            });
        }

        // Build shipping tax input if a shipping method is selected
        let net_shipping_minor = shipping_minor.saturating_sub(shipping_discount_minor);
        let shipping_tax_input = resolved_ship_method_id.map(|method_id| {
            // Look up shipping method tax_class from catalog snapshot
            let ship_tax_class = shipping_catalog
                .methods
                .iter()
                .find(|m| m.id == method_id)
                .map(|m| {
                    m.tax_class
                        .parse::<TaxClass>()
                        .unwrap_or(TaxClass::Standard)
                })
                .unwrap_or(TaxClass::Standard);
            TaxableShippingInput {
                shipping_method_id: Some(method_id),
                tax_class: ship_tax_class,
                net_shipping_amount: Money::new(net_shipping_minor, currency)
                    .unwrap_or_else(|_| Money::new(0, currency).expect("zero")),
            }
        });

        let dest_region = tax_dest_addr.and_then(|a| a.region_code.clone());
        let dest_postal = tax_dest_addr.map(|a| a.postal_code.clone());

        // Step 5 (P5-12C): Enforce fail-closed tax jurisdiction governance & tax provider health
        // BEFORE computing any tax quote (never silently default unconfigured jurisdictions to 0).
        let tax_juris_cfg = PgTaxGovernanceRepository::require_jurisdiction_for_checkout_in_tx(
            tx,
            store_uuid,
            &dest_country,
            dest_region.as_deref(),
            runtime_is_production(),
        )
        .await?;
        if let Some(tax_prov_cfg) = PgTaxGovernanceRepository::get_provider_config_in_tx(
            tx,
            store_uuid,
            &tax_juris_cfg.provider_id,
        )
        .await?
        {
            if tax_prov_cfg.health_status == TaxProviderHealthStatus::Unavailable
                && tax_prov_cfg.fail_closed_on_outage
            {
                return Err(DomainError::Conflict {
                    code: "TAX_PROVIDER_UNAVAILABLE",
                    message: format!(
                        "Tax provider '{}' is unavailable; fail-closed outage policy blocks checkout",
                        tax_prov_cfg.provider_id
                    ),
                });
            }
        }

        let tax_ctx = TaxCalculationContext {
            store_id: store_uuid,
            currency,
            store_tax_inclusive: tax_inclusive,
            destination_country: dest_country.clone(),
            destination_region: dest_region.clone(),
            destination_postal_code: dest_postal,
            customer_id,
            customer_email: customer_email.map(str::to_string),
            lines: taxable_lines,
            shipping: shipping_tax_input,
            at: now,
        };

        let tax_result = TaxEngine::calculate(&tax_catalog, &tax_ctx)?;
        let tax_config_fingerprint = tax_result.config_fingerprint.clone();

        // Build ComputedLineQuotes from TaxEngine results (respecting per-zone `tax_inclusive_override`)
        let mut lines = Vec::with_capacity(pre_computed.len());
        let mut line_tuples_for_fp = Vec::with_capacity(pre_computed.len() + 2);
        let mut merch_tax_minor: i64 = 0;
        let mut merch_payable_minor: i64 = 0;

        for pc in pre_computed {
            let line_key = pc.variant_id.as_uuid().to_string();
            let breakdown = tax_result
                .line_breakdowns
                .iter()
                .find(|b| b.line_key == line_key);

            let (
                tax_minor_line,
                line_tax_inclusive,
                tax_title,
                tax_jurisdiction,
                components,
                effective_rate_bps,
            ) = if let Some(bd) = breakdown {
                let tm = bd.total_tax_amount.amount_minor();
                let title = bd.primary_title.clone();
                let juris = bd.primary_jurisdiction_code.clone();
                let comps = bd.components.clone();
                let rate = bd.effective_rate_bps;
                (tm, bd.tax_inclusive, title, juris, comps, rate)
            } else {
                // No tax configured for this jurisdiction/class — use zero tax (non_taxable or exempt)
                (
                    0i64,
                    tax_inclusive,
                    String::new(),
                    dest_country.clone(),
                    Vec::new(),
                    0u32,
                )
            };

            merch_tax_minor = merch_tax_minor
                .checked_add(tax_minor_line)
                .ok_or(DomainError::ArithmeticOverflow)?;

            let net_line_money = Money::new(pc.net_line_minor, currency)?;
            let line_total = if line_tax_inclusive {
                // Tax-inclusive (either store default or zone override): tax is already inside gross!
                net_line_money
            } else {
                Money::new(
                    pc.net_line_minor
                        .checked_add(tax_minor_line)
                        .ok_or(DomainError::ArithmeticOverflow)?,
                    currency,
                )?
            };
            merch_payable_minor = merch_payable_minor
                .checked_add(line_total.amount_minor())
                .ok_or(DomainError::ArithmeticOverflow)?;

            line_tuples_for_fp.push((
                pc.variant_id.as_uuid().to_string(),
                pc.quantity,
                pc.unit_minor,
            ));
            lines.push(ComputedLineQuote {
                variant_id: pc.variant_id,
                location_id: pc.location_id,
                sku: pc.sku,
                title: pc.title,
                requires_shipping: pc.requires_shipping,
                track_inventory: pc.track_inventory,
                quantity: pc.quantity,
                unit_minor: pc.unit_minor,
                subtotal_minor: pc.subtotal_minor,
                discount_minor: pc.discount_minor,
                tax_rate_bps: effective_rate_bps,
                tax_minor: tax_minor_line,
                total_minor: line_total.amount_minor(),
                tax_jurisdiction,
                tax_title,
                tax_components: components,
            });
        }

        // Shipping tax (also respects zone-level `tax_inclusive_override`!)
        let (shipping_tax_components, shipping_tax_minor, ship_tax_inclusive) =
            if let Some(ref ship_bd) = tax_result.shipping_breakdown {
                (
                    ship_bd.components.clone(),
                    ship_bd.total_tax_amount.amount_minor(),
                    ship_bd.tax_inclusive,
                )
            } else {
                (Vec::new(), 0i64, tax_inclusive)
            };

        let tax_minor = merch_tax_minor
            .checked_add(shipping_tax_minor)
            .ok_or(DomainError::ArithmeticOverflow)?;

        let tax_applicability_outcome = if tax_minor > 0 {
            "taxable".to_string()
        } else if tax_result.applied_exemption_id.is_some() {
            "exempt".to_string()
        } else {
            "zero_rated".to_string()
        };

        let mut calc_hasher = Sha256::new();
        calc_hasher.update(store_uuid.as_bytes());
        calc_hasher.update(tax_juris_cfg.provider_id.as_bytes());
        calc_hasher.update(tax_juris_cfg.rule_version.to_be_bytes());
        calc_hasher.update(currency.as_str().as_bytes());
        calc_hasher.update(dest_country.as_bytes());
        if let Some(ref reg) = dest_region {
            calc_hasher.update(reg.as_bytes());
        }
        calc_hasher.update(tax_config_fingerprint.as_bytes());
        calc_hasher.update(tax_minor.to_be_bytes());
        let tax_calculation_ref = format!("txc_{}", &hex::encode(calc_hasher.finalize())[..24]);

        let tax_snapshot_json = serde_json::json!({
            "provider_id": tax_juris_cfg.provider_id,
            "rule_version": tax_juris_cfg.rule_version,
            "jurisdiction_status": tax_juris_cfg.status.as_str(),
            "tax_regime": tax_juris_cfg.tax_regime.as_str(),
            "calculation_ref": tax_calculation_ref,
            "applicability_outcome": tax_applicability_outcome,
            "currency": currency.as_str(),
            "tax_inclusive": tax_result.tax_inclusive,
            "merchandise_tax_minor": merch_tax_minor,
            "shipping_tax_minor": shipping_tax_minor,
            "tax_total_minor": tax_minor,
            "config_fingerprint": tax_config_fingerprint,
            "line_breakdowns": tax_result.line_breakdowns,
            "shipping_breakdown": tax_result.shipping_breakdown,
        });

        // Bind shipping, tax governance/rule version, and market-access policy version into
        // quote_fingerprint so any concurrent policy/tax update between quote and confirm stales the quote.
        line_tuples_for_fp.push((
            format!("shipping:{}", shipping_calc.config_fingerprint),
            1,
            shipping_minor,
        ));
        line_tuples_for_fp.push((
            format!(
                "tax:{}:{}:{}:{}",
                tax_config_fingerprint,
                tax_juris_cfg.provider_id,
                tax_juris_cfg.rule_version,
                tax_calculation_ref
            ),
            0,
            0,
        ));
        line_tuples_for_fp.push((
            format!(
                "market:{}:{}:{}",
                market_decision.policy_version,
                market_decision.country_code,
                market_decision.subdivision_code.as_deref().unwrap_or("")
            ),
            0,
            0,
        ));

        // Unified Commerce Calculation Identity (P3-07):
        // Grand total is ALWAYS the exact sum of payable merchandise lines + payable shipping,
        // preventing any double-taxation when a tax zone overrides `tax_inclusive_override`.
        let shipping_payable_minor = if ship_tax_inclusive {
            net_shipping_minor
        } else {
            net_shipping_minor
                .checked_add(shipping_tax_minor)
                .ok_or(DomainError::ArithmeticOverflow)?
        };
        let total_minor = merch_payable_minor
            .checked_add(shipping_payable_minor)
            .ok_or(DomainError::ArithmeticOverflow)?;

        // Effective order-level tax_inclusive reflects whether all taxable components are inclusive
        let effective_tax_inclusive = if tax_result.line_breakdowns.is_empty() {
            tax_inclusive
        } else {
            tax_result.line_breakdowns.iter().all(|b| b.tax_inclusive)
        };

        // Workstream G (P5-12F): If an explicit transaction FX quote is bound to this checkout,
        // validate its freshness, policy version, source amount, and executable status, and bind
        // all FX conversion parameters into `quote_fingerprint`.
        let fx_snapshot_json = if let Some(fx_qid) = fx_quote_id {
            let fx_row = sqlx::query(
                r#"
                SELECT base_currency, quote_currency, source_amount_minor, converted_amount_minor,
                       base_scaled_rate::text AS base_scaled_str,
                       effective_scaled_rate::text AS eff_scaled_str,
                       rate_scale, rate_decimal_str, effective_rate_decimal_str,
                       provider_code, rate_type, status, rounding_mode,
                       spread_bps, spread_amount_minor, fee_total_minor,
                       policy_version, source_version, provenance_tag,
                       rate_timestamp, expires_at, quote_hash
                  FROM fx_quotes
                 WHERE store_id = $1 AND id = $2
                "#,
            )
            .bind(store_uuid)
            .bind(fx_qid)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(|| DomainError::NotFound {
                code: "FX_QUOTE_NOT_FOUND",
                message: format!("FX quote '{fx_qid}' not found"),
            })?;

            let q_base: String = fx_row.try_get("base_currency")?;
            let q_quote: String = fx_row.try_get("quote_currency")?;
            let q_src_minor: i64 = fx_row.try_get("source_amount_minor")?;
            let q_conv_minor: i64 = fx_row.try_get("converted_amount_minor")?;
            let q_base_scaled: String = fx_row.try_get("base_scaled_str")?;
            let q_eff_scaled: String = fx_row.try_get("eff_scaled_str")?;
            let q_scale: i16 = fx_row.try_get("rate_scale")?;
            let q_rate_str: String = fx_row.try_get("rate_decimal_str")?;
            let q_eff_rate_str: String = fx_row.try_get("effective_rate_decimal_str")?;
            let q_provider: String = fx_row.try_get("provider_code")?;
            let q_rate_type: String = fx_row.try_get("rate_type")?;
            let q_status: String = fx_row.try_get("status")?;
            let q_rounding: String = fx_row.try_get("rounding_mode")?;
            let q_spread_bps: i32 = fx_row.try_get("spread_bps")?;
            let q_spread_minor: i64 = fx_row.try_get("spread_amount_minor")?;
            let q_fee_minor: i64 = fx_row.try_get("fee_total_minor")?;
            let q_policy_ver: i32 = fx_row.try_get("policy_version")?;
            let q_src_ver: String = fx_row.try_get("source_version")?;
            let q_prov_tag: String = fx_row.try_get("provenance_tag")?;
            let q_rate_ts: DateTime<Utc> = fx_row.try_get("rate_timestamp")?;
            let q_exp: DateTime<Utc> = fx_row.try_get("expires_at")?;
            let q_hash: String = fx_row.try_get("quote_hash")?;

            if q_rate_type != "executable_rate" {
                return Err(DomainError::Forbidden {
                    code: "FX_INDICATIVE_RATE_NOT_EXECUTABLE",
                    message: "Only executable_rate FX quotes can be bound to checkout transactions"
                        .to_string(),
                });
            }
            if !matches!(q_status.as_str(), "validated" | "accepted") {
                return Err(DomainError::Conflict {
                    code: "FX_QUOTE_INVALID_STATE",
                    message: format!("FX quote '{fx_qid}' is in '{q_status}' status"),
                });
            }
            if q_exp <= now {
                return Err(DomainError::Conflict {
                    code: "FX_QUOTE_EXPIRED",
                    message: format!("FX quote '{fx_qid}' has expired"),
                });
            }
            if q_base != currency.as_str() || q_src_minor != total_minor {
                return Err(DomainError::Conflict {
                    code: "FX_QUOTE_AMOUNT_MISMATCH",
                    message: format!(
                        "FX quote source ({q_src_minor} {q_base}) does not match checkout grand total ({total_minor} {})",
                        currency.as_str()
                    ),
                });
            }
            if let Some((cur_pol_ver, tx_enabled)) = sqlx::query_as::<_, (i32, bool)>(
                "SELECT policy_version, transaction_conversion_enabled FROM store_fx_policies WHERE store_id = $1",
            )
            .bind(store_uuid)
            .fetch_optional(&mut **tx)
            .await?
            {
                if !tx_enabled || cur_pol_ver != q_policy_ver {
                    return Err(DomainError::Conflict {
                        code: "FX_POLICY_VERSION_CHANGED",
                        message: "Store FX conversion policy changed since quote was created".to_string(),
                    });
                }
            }

            line_tuples_for_fp.push((
                format!(
                    "fx:{fx_qid}:{q_base}:{q_quote}:{q_src_minor}:{q_conv_minor}:{q_base_scaled}:{q_eff_scaled}:{q_scale}:{q_provider}:{q_src_ver}:{}:{}:{q_spread_bps}:{q_fee_minor}:{q_rounding}:{q_policy_ver}:{q_hash}",
                    q_rate_ts.timestamp(),
                    q_exp.timestamp()
                ),
                0,
                q_conv_minor,
            ));

            Some(serde_json::json!({
                "quote_id": fx_qid,
                "base_currency": q_base,
                "quote_currency": q_quote,
                "source_amount_minor": q_src_minor,
                "converted_amount_minor": q_conv_minor,
                "base_rate_str": q_rate_str,
                "effective_rate_str": q_eff_rate_str,
                "provider_code": q_provider,
                "rate_type": q_rate_type,
                "rounding_mode": q_rounding,
                "spread_bps": q_spread_bps,
                "spread_amount_minor": q_spread_minor,
                "fee_total_minor": q_fee_minor,
                "policy_version": q_policy_ver,
                "source_version": q_src_ver,
                "provenance_tag": q_prov_tag,
                "rate_timestamp": q_rate_ts.to_rfc3339(),
                "quote_expires_at": q_exp.to_rfc3339(),
                "snapshot_hash": q_hash,
            }))
        } else {
            None
        };

        let canonical = CanonicalCheckoutQuote {
            store_id: store_uuid.to_string(),
            cart_id: cart_id.to_string(),
            currency,
            line_tuples: line_tuples_for_fp,
            subtotal_minor,
            discount_minor,
            shipping_minor,
            tax_minor,
            total_minor,
        };
        let quote_fingerprint = canonical.compute_fingerprint();

        Ok(ComputedQuoteBundle {
            channel_id,
            customer_id,
            currency,
            tax_inclusive: effective_tax_inclusive,
            lines,
            applied_discounts: promo_eval.applied_discounts,
            shipping_method_id: resolved_ship_method_id,
            shipping_code: ship_code,
            shipping_name: ship_name,
            shipping_config_version,
            shipping_discount_minor,
            shipping_breakdown_json,
            subtotal_minor,
            discount_minor,
            shipping_minor,
            tax_minor,
            total_minor,
            quote_fingerprint,
            shipping_tax_components,
            shipping_tax_minor,
            tax_config_fingerprint,
            market_decision,
            market_items,
            dest_country,
            dest_region,
            tax_provider_id: tax_juris_cfg.provider_id,
            tax_rule_version: tax_juris_cfg.rule_version,
            tax_calculation_ref,
            tax_applicability_outcome,
            tax_snapshot_json,
            fx_quote_id,
            fx_snapshot_json,
        })
    }

    /// Computes eligible shipping options & rate quotations for `cart_id` and `shipping_address` (`P3-04-06`).
    pub async fn quote_shipping_options(
        pool: &PgPool,
        scope: StoreScopeGuard,
        provided_cart_token: Option<&str>,
        input: &StorefrontShippingQuoteInput,
    ) -> Result<StorefrontShippingQuotesView, DomainError> {
        if let Some(ref addr) = input.shipping_address {
            addr.validate()?;
        }
        let mut tx = pool.begin().await?;
        let store_uuid = scope.store_id().as_uuid();
        let now = Utc::now();

        type CartMetaTuple = (
            Uuid,
            String,
            String,
            Option<String>,
            Option<Uuid>,
            Option<Uuid>,
        );
        let cart_row: Option<CartMetaTuple> = sqlx::query_as(
            "SELECT channel_id, trim(currency), status, access_token_sha256, customer_id, coupon_code_id FROM carts WHERE store_id = $1 AND id = $2",
        )
        .bind(store_uuid)
        .bind(input.cart_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;

        let (channel_id, curr_str, cart_status, token_hash, customer_id, coupon_code_id) = cart_row
            .ok_or_else(|| DomainError::NotFound {
                code: "CART_NOT_FOUND",
                message: format!("Cart {} not found", input.cart_id),
            })?;

        PgCartRepository::verify_guest_cart_token(token_hash.as_deref(), provided_cart_token)?;
        if cart_status != "open" {
            return Err(DomainError::Conflict {
                code: "CART_NOT_OPEN",
                message: format!("Cart {} is in '{cart_status}' status", input.cart_id),
            });
        }

        let currency = CurrencyCode::from_str(&curr_str)?;
        let coupon_code_str: Option<String> = if let Some(cid) = coupon_code_id {
            let row: Option<(String,)> =
                sqlx::query_as("SELECT code FROM coupon_codes WHERE store_id = $1 AND id = $2")
                    .bind(store_uuid)
                    .bind(cid)
                    .fetch_optional(&mut *tx)
                    .await?;
            row.map(|r| r.0)
        } else {
            None
        };

        type QuoteLineRow = (Uuid, Uuid, String, bool, i32, i32, String);
        let raw_lines: Vec<QuoteLineRow> = sqlx::query_as(
            r#"
            SELECT
                cl.variant_id,
                pv.product_id,
                pv.sku,
                pv.requires_shipping,
                cl.quantity,
                pv.weight_grams,
                pv.shipping_class
              FROM cart_lines cl
              JOIN product_variants pv ON pv.store_id = cl.store_id AND pv.id = cl.variant_id
             WHERE cl.store_id = $1 AND cl.cart_id = $2
             ORDER BY cl.variant_id ASC
            "#,
        )
        .bind(store_uuid)
        .bind(input.cart_id.as_uuid())
        .fetch_all(&mut *tx)
        .await?;

        if raw_lines.is_empty() {
            return Err(DomainError::Validation {
                code: "EMPTY_CART",
                message: "Cannot quote shipping for an empty cart".to_string(),
            });
        }

        let mut eval_lines = Vec::with_capacity(raw_lines.len());
        let mut pkg_lines = Vec::with_capacity(raw_lines.len());
        let mut market_items = Vec::with_capacity(raw_lines.len());
        let mut subtotal_minor: i64 = 0;

        for (var_uuid, prod_uuid, sku, req_ship, qty_i32, weight_g_i32, shipping_class) in raw_lines
        {
            market_items.push(MarketCheckTargetItem {
                product_id: prod_uuid,
                variant_id: Some(var_uuid),
                product_kind: if req_ship {
                    ProductKind::Physical
                } else {
                    ProductKind::Digital
                },
            });
            let qty = u32::try_from(qty_i32).unwrap_or(1);
            let variant_id = VariantId::from_uuid(var_uuid);
            let pricing_ctx = PricingContext {
                store_id: store_uuid,
                variant_id,
                currency,
                sales_channel_id: Some(channel_id),
                customer_group_id: None,
                quantity: qty,
                at: now,
            };
            let resolved_price = PricingEngine::resolve_in_tx(&mut tx, &pricing_ctx).await?;
            subtotal_minor = subtotal_minor
                .checked_add(resolved_price.line_subtotal.amount_minor())
                .ok_or(DomainError::ArithmeticOverflow)?;

            let cat_rows: Vec<(Uuid,)> = sqlx::query_as(
                "SELECT category_id FROM product_categories WHERE store_id = $1 AND product_id = $2",
            )
            .bind(store_uuid)
            .bind(prod_uuid)
            .fetch_all(&mut *tx)
            .await?;

            eval_lines.push(EvaluationLine {
                variant_id,
                product_id: Some(prod_uuid),
                category_ids: cat_rows.into_iter().map(|r| r.0).collect(),
                quantity: qty,
                unit_price: resolved_price.unit_price,
            });
            pkg_lines.push(ShippingPackageLine {
                variant_id,
                sku,
                quantity: qty,
                requires_shipping: req_ship,
                weight_grams: u32::try_from(weight_g_i32).unwrap_or(0),
                length_mm: None,
                width_mm: None,
                height_mm: None,
                shipping_class,
            });
        }

        let pre_discount_subtotal = Money::new(subtotal_minor, currency)?;
        let promo_candidates = PgPromotionRepository::load_evaluation_candidates_in_tx(
            &mut tx,
            scope,
            currency,
            coupon_code_id,
            customer_id,
            None,
        )
        .await?;

        let pre_ship_eval_ctx = PromotionEvaluationContext {
            store_id: store_uuid,
            currency,
            customer_id,
            customer_email: None,
            customer_group_ids: Vec::new(),
            is_first_order: true,
            applied_coupon_codes: coupon_code_str.iter().cloned().collect(),
            cart_total: pre_discount_subtotal,
            shipping_amount: Money::zero(currency),
            lines: eval_lines,
            at: now,
        };
        let pre_ship_eval = PromotionEngine::evaluate(&promo_candidates, &pre_ship_eval_ctx)?;

        // Server-side market-access enforcement at shipping-quote boundary (distinct from shipping unavailability)
        if let Some(ref ship_addr) = input.shipping_address {
            let trace_id = format!("shipping-quote-{}", input.cart_id.as_uuid());
            let market_decision = PgMarketAccessRepository::evaluate_items_in_tx(
                &mut tx,
                scope,
                &ship_addr.country_code.trim().to_ascii_uppercase(),
                ship_addr.effective_subdivision_hint(),
                &market_items,
                &BTreeSet::new(),
                false,
                &trace_id,
                Some(&MarketAuditTargetContext {
                    event_kind: "shipping_quote_check",
                    cart_id: Some(input.cart_id.as_uuid()),
                    checkout_session_id: None,
                    order_id: None,
                    actor_type: "customer",
                    actor_id: customer_id,
                }),
            )
            .await?;
            if !market_decision.outcome.is_permitted() {
                tx.commit().await?;
                return Err(market_decision.into_enforcement_error());
            }
        }

        let shipping_catalog =
            PgShippingRepository::load_catalog_snapshot_in_tx(&mut tx, scope).await?;
        let shipping_ctx = ShippingRateContext {
            store_id: store_uuid,
            currency,
            destination: input
                .shipping_address
                .as_ref()
                .map(|a| DomainShippingAddress {
                    country_code: a.country_code.clone(),
                    region_code: a.region_code.clone(),
                    postal_code: Some(a.postal_code.clone()),
                }),
            pre_discount_subtotal,
            post_discount_subtotal: pre_ship_eval.net_subtotal,
            lines: pkg_lines,
            selected_method_id: input.selected_method_id,
            dimensional_config: None,
            at: now,
        };
        let shipping_calc = ShippingEngine::evaluate(&shipping_catalog, &shipping_ctx)?;

        let full_eval_ctx = PromotionEvaluationContext {
            shipping_amount: shipping_calc.shipping_base_amount,
            ..pre_ship_eval_ctx
        };
        let full_eval = PromotionEngine::evaluate(&promo_candidates, &full_eval_ctx)?;
        tx.commit().await?;

        Ok(StorefrontShippingQuotesView {
            cart_id: input.cart_id,
            currency,
            requires_shipping: shipping_calc.requires_shipping,
            package: shipping_calc.package,
            pre_discount_subtotal,
            post_discount_subtotal: full_eval.net_subtotal,
            eligible_quotes: shipping_calc.eligible_quotes,
            selected_quote: shipping_calc.selected_quote,
            shipping_discount: full_eval.shipping_discount,
            net_shipping: full_eval.net_shipping,
            config_fingerprint: shipping_calc.config_fingerprint,
            expires_at: now + Duration::minutes(15),
        })
    }
}
