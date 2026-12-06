//! Global Foreign-Exchange (FX) Rate-Source Governance, Quote Lifecycle, Display/Transaction/Settlement
//! Separation, and Historical Refund FX Integrity (`crates/ferqora-payment/src/fx_governance.rs`).
//!
//! Governance & Financial Security Invariants (P5-12F):
//! - `PRODUCTION_FX_PROVIDERS_ACTIVE: 0` (zero active production FX providers).
//! - `REAL_FX_API_CALLS: 0` (zero external network calls; offline deterministic fixtures only).
//! - `REAL_FX_CONVERSIONS_EXECUTED: 0` (synthetic rates are strictly isolated and tagged `TEST_ONLY`).
//! - Reference and indicative rates can NEVER be accepted or consumed for transaction conversion.
//! - Settlement conversion records provider-reported evidence separately and NEVER fabricates
//!   settlement amounts from reference rates.
//! - Refunds preserve the original accepted `FxSnapshot` and NEVER use today's rate to rewrite
//!   historical orders.

use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use ferqora_foundation::{
    convert_money_single_leg, convert_money_triangulated, CurrencyCode, DomainError, FxConversion,
    FxConversionLeg, FxCurrencyPair, FxFee, FxFeeRecipient, FxQuoteStatus, FxRate, FxRateSource,
    FxRateType, FxSnapshot, FxSpread, Money, RoundingMode,
};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::{
    validate_payment_intent_for_provider, PaymentProvider, PaymentProviderHealthStatus,
    PaymentProviderLifecycleState,
};

pub const FX_POLICY_SCHEMA_VERSION: &str = "p5-12f-fx-v1";
pub const SYNTHETIC_TEST_FX_PROVIDER_CODE: &str = "ferqora_synthetic_test_fx_v1";

fn is_production_runtime() -> bool {
    std::env::var("FERQORA_ENV")
        .map(|v| v.trim().eq_ignore_ascii_case("production"))
        .unwrap_or(false)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxProviderConfigView {
    pub id: Uuid,
    pub store_id: Option<Uuid>,
    pub provider_code: String,
    pub display_name: String,
    pub rate_type: FxRateType,
    pub lifecycle_state: PaymentProviderLifecycleState,
    pub health_status: PaymentProviderHealthStatus,
    pub supported_pairs: Vec<String>,
    pub reference_freshness_ttl_seconds: i32,
    pub executable_quote_ttl_seconds: i32,
    pub is_synthetic_test_only: bool,
    pub owner_authorization_ref: Option<String>,
    pub external_verification_ref: Option<String>,
    pub test_evidence_ref: Option<String>,
    pub version: i32,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertFxProviderConfigInput {
    pub display_name: String,
    pub rate_type: String,
    pub lifecycle_state: String,
    #[serde(default)]
    pub health_status: Option<String>,
    #[serde(default)]
    pub supported_pairs: Vec<String>,
    #[serde(default)]
    pub reference_freshness_ttl_seconds: Option<i32>,
    #[serde(default)]
    pub executable_quote_ttl_seconds: Option<i32>,
    #[serde(default = "default_true")]
    pub is_synthetic_test_only: bool,
    #[serde(default)]
    pub owner_authorization_ref: Option<String>,
    #[serde(default)]
    pub external_verification_ref: Option<String>,
    #[serde(default)]
    pub test_evidence_ref: Option<String>,
}

const fn default_true() -> bool {
    true
}

/// Fail-closed production activation guard for FX providers (`PRODUCTION_FX_PROVIDERS_ACTIVE: 0`).
pub fn validate_fx_provider_activation(
    state: PaymentProviderLifecycleState,
    is_synthetic_test_only: bool,
    owner_ref: Option<&str>,
    external_ref: Option<&str>,
    test_ref: Option<&str>,
) -> Result<(), DomainError> {
    if state != PaymentProviderLifecycleState::Active {
        return Ok(());
    }
    let has_owner = owner_ref.map(str::trim).filter(|s| !s.is_empty()).is_some();
    let has_ext = external_ref
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some();
    let has_test = test_ref.map(str::trim).filter(|s| !s.is_empty()).is_some();

    if is_synthetic_test_only || !has_owner || !has_ext || !has_test {
        return Err(DomainError::Forbidden {
            code: "FX_PROVIDER_ACTIVATION_NOT_AUTHORIZED",
            message: "Promoting an FX rate provider to 'active' requires non-synthetic credentials plus explicit owner_authorization_ref, external_verification_ref, and test_evidence_ref".to_string(),
        });
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreFxPolicyView {
    pub store_id: Uuid,
    pub base_currency: CurrencyCode,
    pub allowed_display_currencies: Vec<String>,
    pub allowed_transaction_currencies: Vec<String>,
    pub display_conversion_enabled: bool,
    pub transaction_conversion_enabled: bool,
    pub triangulation_enabled: bool,
    pub triangulation_pivot_currency: Option<String>,
    pub rounding_mode: RoundingMode,
    pub spread_bps: u32,
    pub fixed_fee_minor: i64,
    pub fixed_fee_currency: Option<String>,
    pub proportional_fee_bps: u32,
    pub fee_recipient: FxFeeRecipient,
    pub policy_version: i32,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertStoreFxPolicyInput {
    pub base_currency: String,
    #[serde(default)]
    pub allowed_display_currencies: Vec<String>,
    #[serde(default)]
    pub allowed_transaction_currencies: Vec<String>,
    #[serde(default)]
    pub display_conversion_enabled: bool,
    #[serde(default)]
    pub transaction_conversion_enabled: bool,
    #[serde(default)]
    pub triangulation_enabled: bool,
    #[serde(default)]
    pub triangulation_pivot_currency: Option<String>,
    #[serde(default)]
    pub rounding_mode: Option<String>,
    #[serde(default)]
    pub spread_bps: u32,
    #[serde(default)]
    pub fixed_fee_minor: i64,
    #[serde(default)]
    pub fixed_fee_currency: Option<String>,
    #[serde(default)]
    pub proportional_fee_bps: u32,
    #[serde(default)]
    pub fee_recipient: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxRateObservationRecord {
    pub id: Uuid,
    pub store_id: Option<Uuid>,
    pub provider_code: String,
    pub base_currency: CurrencyCode,
    pub quote_currency: CurrencyCode,
    pub scaled_rate: i128,
    pub rate_scale: u8,
    pub rate_decimal_str: String,
    pub rate_type: FxRateType,
    pub source_version: String,
    pub provenance_tag: String,
    pub is_synthetic_test_only: bool,
    pub quoted_at: DateTime<Utc>,
    pub effective_from: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordFxRateObservationInput {
    pub provider_code: String,
    pub base_currency: String,
    pub quote_currency: String,
    pub rate_decimal_str: String,
    pub rate_type: String,
    pub source_version: String,
    #[serde(default = "default_test_only_tag")]
    pub provenance_tag: String,
    #[serde(default = "default_true")]
    pub is_synthetic_test_only: bool,
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
    #[serde(default)]
    pub quoted_at_offset_seconds: Option<i64>,
}

fn default_test_only_tag() -> String {
    "TEST_ONLY".to_string()
}

/// Presentation-only display conversion result (Workstream F 8.1).
/// Strictly indicative; never mutates cart, checkout, tax, or payment currency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayFxConversionView {
    pub base_currency: CurrencyCode,
    pub display_currency: CurrencyCode,
    pub source_amount: Money,
    pub display_converted_amount: Money,
    pub base_rate_str: String,
    pub effective_rate_str: String,
    pub rate_type: FxRateType,
    pub provider_code: String,
    pub source_version: String,
    pub provenance_tag: String,
    pub is_synthetic_test_only: bool,
    pub rate_timestamp: DateTime<Utc>,
    pub spread_bps: u32,
    pub spread_amount: Money,
    pub total_fee_amount: Money,
    pub legs: Vec<FxConversionLeg>,
    pub is_indicative_only: bool,
    pub guaranteed_payable: bool,
    pub cart_or_order_mutated: bool,
    pub disclosure_notice: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateTransactionFxQuoteInput {
    pub base_currency: String,
    pub quote_currency: String,
    pub source_amount_minor: i64,
    #[serde(default)]
    pub destination_country: Option<String>,
    #[serde(default)]
    pub payment_provider: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxQuoteView {
    pub id: Uuid,
    pub store_id: Uuid,
    pub status: FxQuoteStatus,
    pub snapshot: FxSnapshot,
    pub superseded_by_quote_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordSettlementConversionInput {
    pub order_id: Uuid,
    #[serde(default)]
    pub payment_intent_id: Option<Uuid>,
    #[serde(default)]
    pub refund_id: Option<Uuid>,
    #[serde(default)]
    pub record_kind: Option<String>,
    pub presentment_currency: String,
    pub presentment_amount_minor: i64,
    pub settlement_currency: String,
    #[serde(default)]
    pub settlement_amount_minor: Option<i64>,
    #[serde(default)]
    pub provider_reported_rate_str: Option<String>,
    #[serde(default)]
    pub provider_fee_minor: Option<i64>,
    #[serde(default)]
    pub provider_fee_currency: Option<String>,
    pub provider_code: String,
    #[serde(default)]
    pub provider_settlement_ref: Option<String>,
    pub evidence_source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxSettlementRecordView {
    pub id: Uuid,
    pub store_id: Uuid,
    pub order_id: Uuid,
    pub payment_intent_id: Option<Uuid>,
    pub refund_id: Option<Uuid>,
    pub record_kind: String,
    pub presentment_amount: Money,
    pub settlement_currency: CurrencyCode,
    pub settlement_amount: Option<Money>,
    pub provider_reported_rate_str: Option<String>,
    pub provider_fee: Option<Money>,
    pub provider_code: String,
    pub provider_settlement_ref: Option<String>,
    pub evidence_source: String,
    pub created_at: DateTime<Utc>,
}

/// Verified pro-rata historical refund FX allocation preserving the original accepted `FxSnapshot` (Workstream H).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalRefundFxAllocation {
    pub original_quote_id: Uuid,
    pub original_snapshot_hash: String,
    pub presentment_refund_amount: Money,
    pub original_presentment_total: Money,
    pub allocated_base_currency_amount: Money,
    pub allocated_fx_fee_amount: Money,
    pub historical_effective_rate_str: String,
    pub used_historical_snapshot: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FxAuditEventView {
    pub id: Uuid,
    pub store_id: Option<Uuid>,
    pub quote_id: Option<Uuid>,
    pub order_id: Option<Uuid>,
    pub event_kind: String,
    pub actor_type: String,
    pub outcome: String,
    pub reason_code: Option<String>,
    pub base_currency: Option<String>,
    pub quote_currency: Option<String>,
    pub policy_version: Option<i32>,
    pub correlation_id: String,
    pub metadata_json: serde_json::Value,
    pub occurred_at: DateTime<Utc>,
}

fn parse_rounding_mode(raw: Option<&str>) -> Result<RoundingMode, DomainError> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("half_even") => Ok(RoundingMode::HalfEven),
        Some("half_up") => Ok(RoundingMode::HalfUp),
        Some("down") => Ok(RoundingMode::Down),
        Some("up") => Ok(RoundingMode::Up),
        Some(other) => Err(DomainError::Validation {
            code: "INVALID_ROUNDING_MODE",
            message: format!(
                "Unknown rounding_mode '{other}' (expected half_even, half_up, down, or up)"
            ),
        }),
    }
}

fn rounding_mode_str(mode: RoundingMode) -> &'static str {
    match mode {
        RoundingMode::HalfEven => "half_even",
        RoundingMode::HalfUp => "half_up",
        RoundingMode::Down => "down",
        RoundingMode::Up => "up",
    }
}

/// Verifies a refund against the order's immutable accepted `FxSnapshot` (Workstream H).
/// - Requires refund currency == `snapshot.quote_currency` (the customer's original presentment currency).
/// - Rejects refund amounts exceeding `snapshot.final_converted_amount`.
/// - Allocates base-currency value and FX fee pro-rata using exact integer division (`div_round_i128_to_i64`)
///   against the **original accepted snapshot**, never re-quoting at today's exchange rate.
pub fn verify_historical_refund_fx_integrity(
    snapshot: &FxSnapshot,
    refund_presentment_amount: Money,
    already_refunded_presentment_minor: i64,
) -> Result<HistoricalRefundFxAllocation, DomainError> {
    if refund_presentment_amount.currency() != snapshot.quote_currency {
        return Err(DomainError::CurrencyMismatch {
            expected: snapshot.quote_currency,
            actual: refund_presentment_amount.currency(),
        });
    }
    if refund_presentment_amount.amount_minor() <= 0 {
        return Err(DomainError::Validation {
            code: "INVALID_REFUND_AMOUNT",
            message: "Refund amount must be strictly positive".to_string(),
        });
    }
    let cumulative = already_refunded_presentment_minor
        .checked_add(refund_presentment_amount.amount_minor())
        .ok_or(DomainError::ArithmeticOverflow)?;
    let orig_total_minor = snapshot.final_converted_amount.amount_minor();
    if cumulative > orig_total_minor {
        return Err(DomainError::Conflict {
            code: "REFUND_EXCEEDS_ORIGINAL_FX_PRESENTMENT",
            message: format!(
                "Cumulative refund ({cumulative}) exceeds original FX presentment total ({orig_total_minor} {})",
                snapshot.quote_currency.as_str()
            ),
        });
    }

    let (alloc_base_minor, alloc_fee_minor) = if orig_total_minor == 0 {
        (0, 0)
    } else if refund_presentment_amount.amount_minor() == orig_total_minor {
        (
            snapshot.source_amount.amount_minor(),
            snapshot.total_fee_amount.amount_minor(),
        )
    } else {
        let base_num = i128::from(snapshot.source_amount.amount_minor())
            .checked_mul(i128::from(refund_presentment_amount.amount_minor()))
            .ok_or(DomainError::ArithmeticOverflow)?;
        let fee_num = i128::from(snapshot.total_fee_amount.amount_minor())
            .checked_mul(i128::from(refund_presentment_amount.amount_minor()))
            .ok_or(DomainError::ArithmeticOverflow)?;
        let den = i128::from(orig_total_minor);
        let b = (base_num + (den / 2)) / den;
        let f = (fee_num + (den / 2)) / den;
        (
            i64::try_from(b).map_err(|_| DomainError::ArithmeticOverflow)?,
            i64::try_from(f).map_err(|_| DomainError::ArithmeticOverflow)?,
        )
    };

    Ok(HistoricalRefundFxAllocation {
        original_quote_id: snapshot.quote_id,
        original_snapshot_hash: snapshot.snapshot_hash.clone(),
        presentment_refund_amount: refund_presentment_amount,
        original_presentment_total: snapshot.final_converted_amount,
        allocated_base_currency_amount: Money::new(alloc_base_minor, snapshot.base_currency)?,
        allocated_fx_fee_amount: Money::new(alloc_fee_minor, snapshot.quote_currency)?,
        historical_effective_rate_str: snapshot.effective_rate_str.clone(),
        used_historical_snapshot: true,
    })
}

pub struct PgFxGovernanceRepository;

impl PgFxGovernanceRepository {
    #[allow(clippy::too_many_arguments)]
    pub async fn record_audit_event(
        pool: &PgPool,
        store_id: Option<Uuid>,
        quote_id: Option<Uuid>,
        order_id: Option<Uuid>,
        event_kind: &str,
        actor_type: &str,
        actor_id: Option<Uuid>,
        outcome: &str,
        reason_code: Option<&str>,
        base_currency: Option<&str>,
        quote_currency: Option<&str>,
        policy_version: Option<i32>,
        correlation_id: &str,
        metadata_json: serde_json::Value,
    ) -> Result<(), DomainError> {
        sqlx::query(
            r#"
            INSERT INTO fx_audit_events (
                id, store_id, quote_id, order_id, event_kind, actor_type, actor_id,
                outcome, reason_code, base_currency, quote_currency, policy_version,
                correlation_id, metadata_json, occurred_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, NOW())
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_id)
        .bind(quote_id)
        .bind(order_id)
        .bind(event_kind)
        .bind(actor_type)
        .bind(actor_id)
        .bind(outcome)
        .bind(reason_code)
        .bind(base_currency)
        .bind(quote_currency)
        .bind(policy_version)
        .bind(correlation_id)
        .bind(metadata_json)
        .execute(pool)
        .await?;
        Ok(())
    }

    pub async fn list_providers(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<Vec<FxProviderConfigView>, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let rows = sqlx::query(
            r#"
            SELECT id, store_id, provider_code, display_name, rate_type, lifecycle_state,
                   health_status, supported_pairs_json, reference_freshness_ttl_seconds,
                   executable_quote_ttl_seconds, is_synthetic_test_only,
                   owner_authorization_ref, external_verification_ref, test_evidence_ref,
                   version, updated_at
              FROM fx_provider_configs
             WHERE store_id = $1 OR store_id IS NULL
             ORDER BY provider_code ASC
            "#,
        )
        .bind(store_uuid)
        .fetch_all(pool)
        .await?;

        let mut list = Vec::with_capacity(rows.len() + 1);
        let mut has_synthetic = false;
        for row in rows {
            let code: String = row.try_get("provider_code")?;
            if code == SYNTHETIC_TEST_FX_PROVIDER_CODE {
                has_synthetic = true;
            }
            let rt_str: String = row.try_get("rate_type")?;
            let ls_str: String = row.try_get("lifecycle_state")?;
            let hs_str: String = row.try_get("health_status")?;
            let pairs_val: serde_json::Value = row.try_get("supported_pairs_json")?;
            let pairs: Vec<String> = serde_json::from_value(pairs_val).unwrap_or_default();
            list.push(FxProviderConfigView {
                id: row.try_get("id")?,
                store_id: row.try_get("store_id")?,
                provider_code: code,
                display_name: row.try_get("display_name")?,
                rate_type: FxRateType::from_str(&rt_str)?,
                lifecycle_state: PaymentProviderLifecycleState::from_str(&ls_str)?,
                health_status: PaymentProviderHealthStatus::from_str(&hs_str)?,
                supported_pairs: pairs,
                reference_freshness_ttl_seconds: row.try_get("reference_freshness_ttl_seconds")?,
                executable_quote_ttl_seconds: row.try_get("executable_quote_ttl_seconds")?,
                is_synthetic_test_only: row.try_get("is_synthetic_test_only")?,
                owner_authorization_ref: row.try_get("owner_authorization_ref")?,
                external_verification_ref: row.try_get("external_verification_ref")?,
                test_evidence_ref: row.try_get("test_evidence_ref")?,
                version: row.try_get("version")?,
                updated_at: row.try_get("updated_at")?,
            });
        }

        if !has_synthetic {
            list.insert(
                0,
                FxProviderConfigView {
                    id: Uuid::nil(),
                    store_id: Some(store_uuid),
                    provider_code: SYNTHETIC_TEST_FX_PROVIDER_CODE.to_string(),
                    display_name: "FERQORA Offline Synthetic FX Fixture (TEST_ONLY)".to_string(),
                    rate_type: FxRateType::ExecutableRate,
                    lifecycle_state: PaymentProviderLifecycleState::TestOnly,
                    health_status: PaymentProviderHealthStatus::Healthy,
                    supported_pairs: vec![
                        "USD/EUR".to_string(),
                        "EUR/USD".to_string(),
                        "USD/GBP".to_string(),
                        "USD/JPY".to_string(),
                        "USD/VND".to_string(),
                        "VND/USD".to_string(),
                        "USD/KWD".to_string(),
                        "SGD/USD".to_string(),
                    ],
                    reference_freshness_ttl_seconds: 3600,
                    executable_quote_ttl_seconds: 300,
                    is_synthetic_test_only: true,
                    owner_authorization_ref: None,
                    external_verification_ref: None,
                    test_evidence_ref: None,
                    version: 1,
                    updated_at: Utc::now(),
                },
            );
        }

        Ok(list)
    }

    pub async fn upsert_provider(
        pool: &PgPool,
        scope: StoreScopeGuard,
        provider_code: &str,
        input: UpsertFxProviderConfigInput,
        actor_id: Option<Uuid>,
        correlation_id: &str,
    ) -> Result<FxProviderConfigView, DomainError> {
        let code = provider_code.trim();
        if code.is_empty() || code.len() > 64 {
            return Err(DomainError::Validation {
                code: "INVALID_FX_PROVIDER_CODE",
                message: "FX provider_code must be 1..=64 characters".to_string(),
            });
        }
        let rate_type = FxRateType::from_str(&input.rate_type)?;
        let lifecycle = PaymentProviderLifecycleState::from_str(&input.lifecycle_state)?;
        let health = match input.health_status.as_deref() {
            Some(h) => PaymentProviderHealthStatus::from_str(h)?,
            None => PaymentProviderHealthStatus::Healthy,
        };

        validate_fx_provider_activation(
            lifecycle,
            input.is_synthetic_test_only,
            input.owner_authorization_ref.as_deref(),
            input.external_verification_ref.as_deref(),
            input.test_evidence_ref.as_deref(),
        )?;

        let ref_ttl = input.reference_freshness_ttl_seconds.unwrap_or(3600);
        let exec_ttl = input.executable_quote_ttl_seconds.unwrap_or(300);
        if !(1..=604_800).contains(&ref_ttl) || !(1..=86_400).contains(&exec_ttl) {
            return Err(DomainError::Validation {
                code: "INVALID_FX_TTL",
                message: "FX freshness and quote TTLs must be positive and within bounds"
                    .to_string(),
            });
        }

        let store_uuid = scope.store_id().as_uuid();
        let pairs_json =
            serde_json::to_value(&input.supported_pairs).unwrap_or_else(|_| serde_json::json!([]));
        let row = sqlx::query(
            r#"
            INSERT INTO fx_provider_configs (
                id, store_id, provider_code, display_name, rate_type, lifecycle_state,
                health_status, supported_pairs_json, reference_freshness_ttl_seconds,
                executable_quote_ttl_seconds, is_synthetic_test_only,
                owner_authorization_ref, external_verification_ref, test_evidence_ref,
                version, created_at, updated_at
            ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8, $9,
                $10, $11,
                $12, $13, $14,
                1, NOW(), NOW()
            )
            ON CONFLICT (store_id, provider_code) WHERE store_id IS NOT NULL
            DO UPDATE SET
                display_name = EXCLUDED.display_name,
                rate_type = EXCLUDED.rate_type,
                lifecycle_state = EXCLUDED.lifecycle_state,
                health_status = EXCLUDED.health_status,
                supported_pairs_json = EXCLUDED.supported_pairs_json,
                reference_freshness_ttl_seconds = EXCLUDED.reference_freshness_ttl_seconds,
                executable_quote_ttl_seconds = EXCLUDED.executable_quote_ttl_seconds,
                is_synthetic_test_only = EXCLUDED.is_synthetic_test_only,
                owner_authorization_ref = EXCLUDED.owner_authorization_ref,
                external_verification_ref = EXCLUDED.external_verification_ref,
                test_evidence_ref = EXCLUDED.test_evidence_ref,
                version = fx_provider_configs.version + 1,
                updated_at = NOW()
            RETURNING id, version, updated_at
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_uuid)
        .bind(code)
        .bind(input.display_name.trim())
        .bind(rate_type.as_str())
        .bind(lifecycle.as_str())
        .bind(health.as_str())
        .bind(&pairs_json)
        .bind(ref_ttl)
        .bind(exec_ttl)
        .bind(input.is_synthetic_test_only)
        .bind(&input.owner_authorization_ref)
        .bind(&input.external_verification_ref)
        .bind(&input.test_evidence_ref)
        .fetch_one(pool)
        .await?;

        Self::record_audit_event(
            pool,
            Some(store_uuid),
            None,
            None,
            "fx.provider.upserted",
            "staff",
            actor_id,
            "allowed",
            None,
            None,
            None,
            None,
            correlation_id,
            serde_json::json!({
                "provider_code": code,
                "lifecycle_state": lifecycle.as_str(),
                "health_status": health.as_str(),
                "is_synthetic_test_only": input.is_synthetic_test_only,
            }),
        )
        .await?;

        Ok(FxProviderConfigView {
            id: row.try_get("id")?,
            store_id: Some(store_uuid),
            provider_code: code.to_string(),
            display_name: input.display_name,
            rate_type,
            lifecycle_state: lifecycle,
            health_status: health,
            supported_pairs: input.supported_pairs,
            reference_freshness_ttl_seconds: ref_ttl,
            executable_quote_ttl_seconds: exec_ttl,
            is_synthetic_test_only: input.is_synthetic_test_only,
            owner_authorization_ref: input.owner_authorization_ref,
            external_verification_ref: input.external_verification_ref,
            test_evidence_ref: input.test_evidence_ref,
            version: row.try_get("version")?,
            updated_at: row.try_get("updated_at")?,
        })
    }

    pub async fn get_store_policy(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<StoreFxPolicyView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        if let Some(row) = sqlx::query(
            r#"
            SELECT store_id, base_currency, allowed_display_currencies, allowed_transaction_currencies,
                   display_conversion_enabled, transaction_conversion_enabled,
                   triangulation_enabled, triangulation_pivot_currency, rounding_mode,
                   spread_bps, fixed_fee_minor, fixed_fee_currency, proportional_fee_bps,
                   fee_recipient, policy_version, updated_at
              FROM store_fx_policies
             WHERE store_id = $1
            "#,
        )
        .bind(store_uuid)
        .fetch_optional(pool)
        .await?
        {
            let base_str: String = row.try_get("base_currency")?;
            let rm_str: String = row.try_get("rounding_mode")?;
            let rec_str: String = row.try_get("fee_recipient")?;
            let spread_i32: i32 = row.try_get("spread_bps")?;
            let prop_i32: i32 = row.try_get("proportional_fee_bps")?;
            return Ok(StoreFxPolicyView {
                store_id: store_uuid,
                base_currency: CurrencyCode::from_str(&base_str)?,
                allowed_display_currencies: row.try_get("allowed_display_currencies")?,
                allowed_transaction_currencies: row.try_get("allowed_transaction_currencies")?,
                display_conversion_enabled: row.try_get("display_conversion_enabled")?,
                transaction_conversion_enabled: row.try_get("transaction_conversion_enabled")?,
                triangulation_enabled: row.try_get("triangulation_enabled")?,
                triangulation_pivot_currency: row.try_get("triangulation_pivot_currency")?,
                rounding_mode: parse_rounding_mode(Some(&rm_str))?,
                spread_bps: u32::try_from(spread_i32).unwrap_or(0),
                fixed_fee_minor: row.try_get("fixed_fee_minor")?,
                fixed_fee_currency: row.try_get("fixed_fee_currency")?,
                proportional_fee_bps: u32::try_from(prop_i32).unwrap_or(0),
                fee_recipient: FxFeeRecipient::from_str(&rec_str)?,
                policy_version: row.try_get("policy_version")?,
                updated_at: row.try_get("updated_at")?,
            });
        }

        // Default fail-safe store FX policy: zero spread, zero fee, conversion disabled until merchant enables
        let store_row =
            sqlx::query("SELECT default_currency, updated_at FROM stores WHERE id = $1")
                .bind(store_uuid)
                .fetch_optional(pool)
                .await?;
        let (base_ccy, updated_at) = match store_row {
            Some(r) => {
                let c: String = r.try_get("default_currency")?;
                let u: DateTime<Utc> = r.try_get("updated_at")?;
                (CurrencyCode::from_str(&c)?, u)
            }
            None => (CurrencyCode::USD, Utc::now()),
        };

        Ok(StoreFxPolicyView {
            store_id: store_uuid,
            base_currency: base_ccy,
            allowed_display_currencies: vec![base_ccy.as_str().to_string()],
            allowed_transaction_currencies: vec![base_ccy.as_str().to_string()],
            display_conversion_enabled: false,
            transaction_conversion_enabled: false,
            triangulation_enabled: false,
            triangulation_pivot_currency: None,
            rounding_mode: RoundingMode::HalfEven,
            spread_bps: 0,
            fixed_fee_minor: 0,
            fixed_fee_currency: None,
            proportional_fee_bps: 0,
            fee_recipient: FxFeeRecipient::None,
            policy_version: 1,
            updated_at,
        })
    }

    pub async fn upsert_store_policy(
        pool: &PgPool,
        scope: StoreScopeGuard,
        input: UpsertStoreFxPolicyInput,
        actor_id: Option<Uuid>,
        correlation_id: &str,
    ) -> Result<StoreFxPolicyView, DomainError> {
        let base_ccy = CurrencyCode::from_str(input.base_currency.trim())?;
        let mut display_ccys = Vec::new();
        for raw in &input.allowed_display_currencies {
            let c = CurrencyCode::from_str(raw.trim())?;
            if !display_ccys.contains(&c.as_str().to_string()) {
                display_ccys.push(c.as_str().to_string());
            }
        }
        let mut tx_ccys = Vec::new();
        for raw in &input.allowed_transaction_currencies {
            let c = CurrencyCode::from_str(raw.trim())?;
            if !tx_ccys.contains(&c.as_str().to_string()) {
                tx_ccys.push(c.as_str().to_string());
            }
        }
        let pivot_ccy = match input
            .triangulation_pivot_currency
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(p) => Some(CurrencyCode::from_str(p)?.as_str().to_string()),
            None => None,
        };
        if input.triangulation_enabled && pivot_ccy.is_none() {
            return Err(DomainError::Validation {
                code: "FX_TRIANGULATION_PIVOT_REQUIRED",
                message:
                    "triangulation_pivot_currency is required when triangulation_enabled is true"
                        .to_string(),
            });
        }
        let rounding_mode = parse_rounding_mode(input.rounding_mode.as_deref())?;
        let _ = FxSpread::new(input.spread_bps)?;
        if input.fixed_fee_minor < 0 {
            return Err(DomainError::Validation {
                code: "INVALID_FX_FIXED_FEE",
                message: "fixed_fee_minor cannot be negative".to_string(),
            });
        }
        let fixed_fee_ccy = match input
            .fixed_fee_currency
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(c) => Some(CurrencyCode::from_str(c)?.as_str().to_string()),
            None => None,
        };
        if input.fixed_fee_minor > 0 && fixed_fee_ccy.is_none() {
            return Err(DomainError::Validation {
                code: "FX_FIXED_FEE_CURRENCY_REQUIRED",
                message: "fixed_fee_currency is required when fixed_fee_minor > 0".to_string(),
            });
        }
        let recipient = FxFeeRecipient::from_str(input.fee_recipient.as_deref().unwrap_or("none"))?;
        let _ = FxFee::new(
            Money::new(0, base_ccy)?,
            input.proportional_fee_bps,
            recipient,
        )?;

        let store_uuid = scope.store_id().as_uuid();
        let row = sqlx::query(
            r#"
            INSERT INTO store_fx_policies (
                store_id, base_currency, allowed_display_currencies, allowed_transaction_currencies,
                display_conversion_enabled, transaction_conversion_enabled,
                triangulation_enabled, triangulation_pivot_currency, rounding_mode,
                spread_bps, fixed_fee_minor, fixed_fee_currency, proportional_fee_bps,
                fee_recipient, policy_version, updated_by, created_at, updated_at
            ) VALUES (
                $1, $2, $3, $4,
                $5, $6,
                $7, $8, $9,
                $10, $11, $12, $13,
                $14, 1, $15, NOW(), NOW()
            )
            ON CONFLICT (store_id) DO UPDATE SET
                base_currency = EXCLUDED.base_currency,
                allowed_display_currencies = EXCLUDED.allowed_display_currencies,
                allowed_transaction_currencies = EXCLUDED.allowed_transaction_currencies,
                display_conversion_enabled = EXCLUDED.display_conversion_enabled,
                transaction_conversion_enabled = EXCLUDED.transaction_conversion_enabled,
                triangulation_enabled = EXCLUDED.triangulation_enabled,
                triangulation_pivot_currency = EXCLUDED.triangulation_pivot_currency,
                rounding_mode = EXCLUDED.rounding_mode,
                spread_bps = EXCLUDED.spread_bps,
                fixed_fee_minor = EXCLUDED.fixed_fee_minor,
                fixed_fee_currency = EXCLUDED.fixed_fee_currency,
                proportional_fee_bps = EXCLUDED.proportional_fee_bps,
                fee_recipient = EXCLUDED.fee_recipient,
                policy_version = store_fx_policies.policy_version + 1,
                updated_by = EXCLUDED.updated_by,
                updated_at = NOW()
            RETURNING policy_version, updated_at
            "#,
        )
        .bind(store_uuid)
        .bind(base_ccy.as_str())
        .bind(&display_ccys)
        .bind(&tx_ccys)
        .bind(input.display_conversion_enabled)
        .bind(input.transaction_conversion_enabled)
        .bind(input.triangulation_enabled)
        .bind(&pivot_ccy)
        .bind(rounding_mode_str(rounding_mode))
        .bind(i32::try_from(input.spread_bps).unwrap_or(0))
        .bind(input.fixed_fee_minor)
        .bind(&fixed_fee_ccy)
        .bind(i32::try_from(input.proportional_fee_bps).unwrap_or(0))
        .bind(recipient.as_str())
        .bind(actor_id)
        .fetch_one(pool)
        .await?;

        let policy_version: i32 = row.try_get("policy_version")?;
        let updated_at: DateTime<Utc> = row.try_get("updated_at")?;

        Self::record_audit_event(
            pool,
            Some(store_uuid),
            None,
            None,
            "fx.store_policy.updated",
            "staff",
            actor_id,
            "allowed",
            None,
            Some(base_ccy.as_str()),
            None,
            Some(policy_version),
            correlation_id,
            serde_json::json!({
                "display_conversion_enabled": input.display_conversion_enabled,
                "transaction_conversion_enabled": input.transaction_conversion_enabled,
                "triangulation_enabled": input.triangulation_enabled,
                "spread_bps": input.spread_bps,
                "proportional_fee_bps": input.proportional_fee_bps,
            }),
        )
        .await?;

        Ok(StoreFxPolicyView {
            store_id: store_uuid,
            base_currency: base_ccy,
            allowed_display_currencies: display_ccys,
            allowed_transaction_currencies: tx_ccys,
            display_conversion_enabled: input.display_conversion_enabled,
            transaction_conversion_enabled: input.transaction_conversion_enabled,
            triangulation_enabled: input.triangulation_enabled,
            triangulation_pivot_currency: pivot_ccy,
            rounding_mode,
            spread_bps: input.spread_bps,
            fixed_fee_minor: input.fixed_fee_minor,
            fixed_fee_currency: fixed_fee_ccy,
            proportional_fee_bps: input.proportional_fee_bps,
            fee_recipient: recipient,
            policy_version,
            updated_at,
        })
    }

    pub async fn record_rate_observation(
        pool: &PgPool,
        scope: StoreScopeGuard,
        input: RecordFxRateObservationInput,
        actor_id: Option<Uuid>,
        correlation_id: &str,
    ) -> Result<FxRateObservationRecord, DomainError> {
        if is_production_runtime() && input.is_synthetic_test_only {
            return Err(DomainError::Forbidden {
                code: "FX_SYNTHETIC_RATE_FORBIDDEN_IN_PROD",
                message: "Synthetic TEST_ONLY FX rates cannot be recorded in production"
                    .to_string(),
            });
        }
        if input.is_synthetic_test_only && input.provenance_tag.trim() != "TEST_ONLY" {
            return Err(DomainError::Validation {
                code: "FX_SYNTHETIC_PROVENANCE_MISMATCH",
                message: "Synthetic FX rate observations must use provenance_tag = 'TEST_ONLY'"
                    .to_string(),
            });
        }
        let base = CurrencyCode::from_str(input.base_currency.trim())?;
        let quote = CurrencyCode::from_str(input.quote_currency.trim())?;
        let pair = FxCurrencyPair::new(base, quote)?;
        let rate = FxRate::parse_decimal(pair, input.rate_decimal_str.trim())?;
        let rate_type = FxRateType::from_str(&input.rate_type)?;

        let now = Utc::now();
        let offset = input.quoted_at_offset_seconds.unwrap_or(0);
        let quoted_at = now + Duration::seconds(offset);
        let ttl = input.ttl_seconds.unwrap_or(300);
        if ttl <= 0 {
            return Err(DomainError::Validation {
                code: "INVALID_FX_TTL",
                message: "FX rate observation ttl_seconds must be > 0".to_string(),
            });
        }
        let effective_from = quoted_at;
        let expires_at = quoted_at + Duration::seconds(ttl);

        let id = Uuid::new_v4();
        let store_uuid = scope.store_id().as_uuid();
        sqlx::query(
            r#"
            INSERT INTO fx_rate_observations (
                id, store_id, provider_code, base_currency, quote_currency,
                scaled_rate, rate_scale, rate_decimal_str, rate_type,
                source_version, provenance_tag, is_synthetic_test_only,
                quoted_at, effective_from, expires_at, created_at
            ) VALUES (
                $1, $2, $3, $4, $5,
                $6::numeric, $7, $8, $9,
                $10, $11, $12,
                $13, $14, $15, NOW()
            )
            "#,
        )
        .bind(id)
        .bind(store_uuid)
        .bind(input.provider_code.trim())
        .bind(base.as_str())
        .bind(quote.as_str())
        .bind(rate.scaled_value.to_string())
        .bind(i16::from(rate.scale))
        .bind(&rate.decimal_str)
        .bind(rate_type.as_str())
        .bind(input.source_version.trim())
        .bind(input.provenance_tag.trim())
        .bind(input.is_synthetic_test_only)
        .bind(quoted_at)
        .bind(effective_from)
        .bind(expires_at)
        .execute(pool)
        .await?;

        Self::record_audit_event(
            pool,
            Some(store_uuid),
            None,
            None,
            "fx.rate_observation.recorded",
            "staff",
            actor_id,
            "allowed",
            None,
            Some(base.as_str()),
            Some(quote.as_str()),
            None,
            correlation_id,
            serde_json::json!({
                "observation_id": id,
                "provider_code": input.provider_code.trim(),
                "rate_decimal_str": rate.decimal_str,
                "rate_type": rate_type.as_str(),
                "provenance_tag": input.provenance_tag.trim(),
                "is_synthetic_test_only": input.is_synthetic_test_only,
            }),
        )
        .await?;

        Ok(FxRateObservationRecord {
            id,
            store_id: Some(store_uuid),
            provider_code: input.provider_code.trim().to_string(),
            base_currency: base,
            quote_currency: quote,
            scaled_rate: rate.scaled_value,
            rate_scale: rate.scale,
            rate_decimal_str: rate.decimal_str,
            rate_type,
            source_version: input.source_version.trim().to_string(),
            provenance_tag: input.provenance_tag.trim().to_string(),
            is_synthetic_test_only: input.is_synthetic_test_only,
            quoted_at,
            effective_from,
            expires_at,
        })
    }

    pub async fn list_rate_observations(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<Vec<FxRateObservationRecord>, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let rows = sqlx::query(
            r#"
            SELECT id, store_id, provider_code, base_currency, quote_currency,
                   scaled_rate::text AS scaled_rate_str, rate_scale, rate_decimal_str, rate_type,
                   source_version, provenance_tag, is_synthetic_test_only,
                   quoted_at, effective_from, expires_at
              FROM fx_rate_observations
             WHERE store_id = $1 OR store_id IS NULL
             ORDER BY quoted_at DESC
             LIMIT 100
            "#,
        )
        .bind(store_uuid)
        .fetch_all(pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let b_str: String = row.try_get("base_currency")?;
            let q_str: String = row.try_get("quote_currency")?;
            let sc_str: String = row.try_get("scaled_rate_str")?;
            let scale_i16: i16 = row.try_get("rate_scale")?;
            let rt_str: String = row.try_get("rate_type")?;
            out.push(FxRateObservationRecord {
                id: row.try_get("id")?,
                store_id: row.try_get("store_id")?,
                provider_code: row.try_get("provider_code")?,
                base_currency: CurrencyCode::from_str(&b_str)?,
                quote_currency: CurrencyCode::from_str(&q_str)?,
                scaled_rate: sc_str.parse::<i128>().unwrap_or(0),
                rate_scale: u8::try_from(scale_i16).unwrap_or(0),
                rate_decimal_str: row.try_get("rate_decimal_str")?,
                rate_type: FxRateType::from_str(&rt_str)?,
                source_version: row.try_get("source_version")?,
                provenance_tag: row.try_get("provenance_tag")?,
                is_synthetic_test_only: row.try_get("is_synthetic_test_only")?,
                quoted_at: row.try_get("quoted_at")?,
                effective_from: row.try_get("effective_from")?,
                expires_at: row.try_get("expires_at")?,
            });
        }
        Ok(out)
    }

    async fn resolve_direct_rate(
        pool: &PgPool,
        scope: StoreScopeGuard,
        pair: FxCurrencyPair,
        require_executable: bool,
        now: DateTime<Utc>,
    ) -> Result<(FxRate, FxRateSource), DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let row = sqlx::query(
            r#"
            SELECT provider_code, scaled_rate::text AS scaled_rate_str, rate_scale, rate_decimal_str,
                   rate_type, source_version, provenance_tag, is_synthetic_test_only,
                   quoted_at, effective_from, expires_at
              FROM fx_rate_observations
             WHERE (store_id = $1 OR store_id IS NULL)
               AND base_currency = $2
               AND quote_currency = $3
             ORDER BY quoted_at DESC
             LIMIT 1
            "#,
        )
        .bind(store_uuid)
        .bind(pair.base_currency.as_str())
        .bind(pair.quote_currency.as_str())
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| DomainError::Conflict {
            code: "FX_RATE_NOT_AVAILABLE",
            message: format!(
                "No FX rate observation is available for pair {}",
                pair.code()
            ),
        })?;

        let provider_code: String = row.try_get("provider_code")?;
        // Check provider health/lifecycle if configured
        if let Some(p_row) = sqlx::query(
            r#"
            SELECT lifecycle_state, health_status, reference_freshness_ttl_seconds, executable_quote_ttl_seconds
              FROM fx_provider_configs
             WHERE (store_id = $1 OR store_id IS NULL) AND provider_code = $2
             ORDER BY store_id NULLS LAST
             LIMIT 1
            "#,
        )
        .bind(store_uuid)
        .bind(&provider_code)
        .fetch_optional(pool)
        .await?
        {
            let ls: String = p_row.try_get("lifecycle_state")?;
            let hs: String = p_row.try_get("health_status")?;
            if ls == "suspended" || hs == "unavailable" {
                return Err(DomainError::Conflict {
                    code: "FX_PROVIDER_UNAVAILABLE",
                    message: format!("FX provider '{provider_code}' is currently unavailable or suspended"),
                });
            }
        }

        let rt_str: String = row.try_get("rate_type")?;
        let rate_type = FxRateType::from_str(&rt_str)?;
        if require_executable && !rate_type.is_executable() {
            return Err(DomainError::Forbidden {
                code: "FX_INDICATIVE_RATE_NOT_EXECUTABLE",
                message: format!(
                    "FX rate for {} has rate_type '{}' and cannot authorize an executable transaction conversion",
                    pair.code(),
                    rate_type.as_str()
                ),
            });
        }

        let sc_str: String = row.try_get("scaled_rate_str")?;
        let scale_i16: i16 = row.try_get("rate_scale")?;
        let scaled = sc_str
            .parse::<i128>()
            .map_err(|_| DomainError::ArithmeticOverflow)?;
        let scale = u8::try_from(scale_i16).map_err(|_| DomainError::ArithmeticOverflow)?;
        let rate = FxRate::from_scaled(pair, scaled, scale)?;

        let source = FxRateSource {
            provider_code,
            source_version: row.try_get("source_version")?,
            rate_type,
            provenance_tag: row.try_get("provenance_tag")?,
            is_synthetic_test_only: row.try_get("is_synthetic_test_only")?,
            quoted_at: row.try_get("quoted_at")?,
            effective_from: row.try_get("effective_from")?,
            expires_at: row.try_get("expires_at")?,
        };
        let max_age = if require_executable { 300 } else { 3600 };
        source.validate_freshness(now, max_age, is_production_runtime())?;

        Ok((rate, source))
    }

    async fn resolve_conversion_with_policy(
        pool: &PgPool,
        scope: StoreScopeGuard,
        policy: &StoreFxPolicyView,
        source_amount: Money,
        target_currency: CurrencyCode,
        require_executable: bool,
        now: DateTime<Utc>,
    ) -> Result<(FxConversion, FxRateSource), DomainError> {
        let pair = FxCurrencyPair::new(source_amount.currency(), target_currency)?;
        let spread = FxSpread::new(policy.spread_bps)?;
        let fixed_in_target = if policy.fixed_fee_minor > 0 {
            let fee_ccy = policy
                .fixed_fee_currency
                .as_deref()
                .map(CurrencyCode::from_str)
                .transpose()?
                .unwrap_or(target_currency);
            if fee_ccy == target_currency {
                Money::new(policy.fixed_fee_minor, target_currency)?
            } else {
                Money::zero(target_currency)
            }
        } else {
            Money::zero(target_currency)
        };
        let fee = FxFee::new(
            fixed_in_target,
            policy.proportional_fee_bps,
            policy.fee_recipient,
        )?;

        match Self::resolve_direct_rate(pool, scope, pair, require_executable, now).await {
            Ok((rate, src)) => {
                let conv = convert_money_single_leg(
                    source_amount,
                    &rate,
                    &src,
                    spread,
                    &fee,
                    policy.rounding_mode,
                )?;
                Ok((conv, src))
            }
            Err(direct_err) => {
                if !policy.triangulation_enabled {
                    return Err(direct_err);
                }
                let pivot_str = policy
                    .triangulation_pivot_currency
                    .as_deref()
                    .ok_or(direct_err)?;
                let pivot = CurrencyCode::from_str(pivot_str)?;
                if pivot == source_amount.currency() || pivot == target_currency {
                    return Err(DomainError::Conflict {
                        code: "FX_RATE_NOT_AVAILABLE",
                        message: format!(
                            "No direct or triangulated FX rate available for {}",
                            pair.code()
                        ),
                    });
                }
                let leg1_pair = FxCurrencyPair::new(source_amount.currency(), pivot)?;
                let leg2_pair = FxCurrencyPair::new(pivot, target_currency)?;
                let (r1, s1) =
                    Self::resolve_direct_rate(pool, scope, leg1_pair, require_executable, now)
                        .await?;
                let (r2, s2) =
                    Self::resolve_direct_rate(pool, scope, leg2_pair, require_executable, now)
                        .await?;
                let conv = convert_money_triangulated(
                    source_amount,
                    pivot,
                    true,
                    &r1,
                    &s1,
                    &r2,
                    &s2,
                    spread,
                    &fee,
                    policy.rounding_mode,
                )?;
                Ok((conv, s2))
            }
        }
    }

    /// Presentation-only Display Currency Conversion (Workstream F 8.1).
    /// - Requires `display_conversion_enabled == true` and `target_currency` in `allowed_display_currencies`.
    /// - Never creates an order/quote or mutates cart/transaction currency.
    pub async fn preview_display_conversion(
        pool: &PgPool,
        scope: StoreScopeGuard,
        source_amount: Money,
        target_currency: CurrencyCode,
        now: DateTime<Utc>,
    ) -> Result<DisplayFxConversionView, DomainError> {
        let policy = Self::get_store_policy(pool, scope).await?;
        if !policy.display_conversion_enabled {
            return Err(DomainError::Forbidden {
                code: "FX_DISPLAY_CONVERSION_DISABLED",
                message: "Display currency conversion is not enabled for this store".to_string(),
            });
        }
        if !policy
            .allowed_display_currencies
            .iter()
            .any(|c| c.eq_ignore_ascii_case(target_currency.as_str()))
        {
            return Err(DomainError::Forbidden {
                code: "FX_DISPLAY_CURRENCY_NOT_ALLOWED",
                message: format!(
                    "Currency '{}' is not enabled for display conversion by this store",
                    target_currency.as_str()
                ),
            });
        }

        if source_amount.currency() == target_currency {
            return Ok(DisplayFxConversionView {
                base_currency: source_amount.currency(),
                display_currency: target_currency,
                source_amount,
                display_converted_amount: source_amount,
                base_rate_str: "1".to_string(),
                effective_rate_str: "1".to_string(),
                rate_type: FxRateType::ReferenceRate,
                provider_code: "identity".to_string(),
                source_version: "1.0".to_string(),
                provenance_tag: "IDENTITY".to_string(),
                is_synthetic_test_only: false,
                rate_timestamp: now,
                spread_bps: 0,
                spread_amount: Money::zero(target_currency),
                total_fee_amount: Money::zero(target_currency),
                legs: Vec::new(),
                is_indicative_only: true,
                guaranteed_payable: false,
                cart_or_order_mutated: false,
                disclosure_notice: "Base catalog currency (no conversion applied).".to_string(),
            });
        }

        let (conv, src) = Self::resolve_conversion_with_policy(
            pool,
            scope,
            &policy,
            source_amount,
            target_currency,
            false,
            now,
        )
        .await?;

        Ok(DisplayFxConversionView {
            base_currency: source_amount.currency(),
            display_currency: target_currency,
            source_amount,
            display_converted_amount: conv.final_target_amount,
            base_rate_str: conv.base_rate.decimal_str,
            effective_rate_str: conv.effective_rate.decimal_str,
            rate_type: src.rate_type,
            provider_code: src.provider_code,
            source_version: src.source_version,
            provenance_tag: src.provenance_tag,
            is_synthetic_test_only: src.is_synthetic_test_only,
            rate_timestamp: src.quoted_at,
            spread_bps: conv.spread.basis_points,
            spread_amount: conv.spread_amount,
            total_fee_amount: conv.total_fee_amount,
            legs: conv.legs,
            is_indicative_only: true,
            guaranteed_payable: false,
            cart_or_order_mutated: false,
            disclosure_notice: format!(
                "Indicative display estimate only ({} rate). Cart and checkout transaction currency remain {} unless an executable transaction quote is explicitly accepted.",
                src.rate_type.as_str(),
                source_amount.currency().as_str()
            ),
        })
    }

    /// Creates a validated executable transaction FX quote (Workstream C & Workstream F 8.2).
    /// Supersedes any prior unconsumed quote for the same store and currency pair.
    pub async fn create_transaction_quote(
        pool: &PgPool,
        scope: StoreScopeGuard,
        input: CreateTransactionFxQuoteInput,
        actor_id: Option<Uuid>,
        correlation_id: &str,
    ) -> Result<FxQuoteView, DomainError> {
        let now = Utc::now();
        let store_uuid = scope.store_id().as_uuid();
        let base_ccy = CurrencyCode::from_str(input.base_currency.trim())?;
        let quote_ccy = CurrencyCode::from_str(input.quote_currency.trim())?;
        let source_money = Money::new(input.source_amount_minor, base_ccy)?;

        let policy = Self::get_store_policy(pool, scope).await?;
        if !policy.transaction_conversion_enabled {
            return Err(DomainError::Forbidden {
                code: "FX_TRANSACTION_CONVERSION_DISABLED",
                message: "Transaction currency conversion is not enabled for this store"
                    .to_string(),
            });
        }
        if !policy
            .allowed_transaction_currencies
            .iter()
            .any(|c| c.eq_ignore_ascii_case(quote_ccy.as_str()))
        {
            return Err(DomainError::Forbidden {
                code: "FX_TRANSACTION_CURRENCY_NOT_ALLOWED",
                message: format!(
                    "Currency '{}' is not enabled for transaction conversion by this store",
                    quote_ccy.as_str()
                ),
            });
        }

        // 1. Check destination country readiness & tax readiness if provided (Workstream F 8.2)
        if let Some(ref raw_cc) = input.destination_country {
            let cc = raw_cc.trim().to_ascii_uppercase();
            if !cc.is_empty() {
                let readiness: Option<(String,)> = sqlx::query_as(
                    "SELECT readiness_state FROM platform_country_readiness WHERE country_code = $1",
                )
                .bind(&cc)
                .fetch_optional(pool)
                .await?;
                match readiness.as_ref().map(|r| r.0.as_str()) {
                    Some("supported") | Some("conditional") => {}
                    Some(state) => {
                        return Err(DomainError::Forbidden {
                            code: "COUNTRY_NOT_SUPPORTED_FOR_FX_TRANSACTION",
                            message: format!(
                                "Destination country '{cc}' has readiness_state '{state}' and cannot execute transaction currency conversion"
                            ),
                        });
                    }
                    None => {
                        return Err(DomainError::Validation {
                            code: "INVALID_COUNTRY_CODE",
                            message: format!("Unknown destination country code '{cc}'"),
                        });
                    }
                }

                // Check store market-access policy blocklist & default_policy
                if let Some((default_policy, allowed, blocked)) =
                    sqlx::query_as::<_, (String, Vec<String>, Vec<String>)>(
                        "SELECT default_policy, allowed_countries, blocked_countries FROM store_market_access_policies WHERE store_id = $1",
                    )
                    .bind(store_uuid)
                    .fetch_optional(pool)
                    .await?
                {
                    if default_policy == "deny_all"
                        || blocked.iter().any(|b| b.eq_ignore_ascii_case(&cc))
                        || (default_policy == "allow_listed_only"
                            && !allowed.iter().any(|a| a.eq_ignore_ascii_case(&cc)))
                    {
                        return Err(DomainError::Forbidden {
                            code: "SALES_PROHIBITED_IN_REGION",
                            message: format!("Store market-access policy prohibits sales to '{cc}'"),
                        });
                    }
                }

                // Check tax configuration readiness for destination country
                let tax_status: Option<(String,)> = sqlx::query_as(
                    r#"
                    SELECT status FROM tax_jurisdiction_configs
                     WHERE (store_id = $1 OR store_id IS NULL) AND country_code = $2
                     ORDER BY store_id NULLS LAST LIMIT 1
                    "#,
                )
                .bind(store_uuid)
                .bind(&cc)
                .fetch_optional(pool)
                .await?;
                let active_rules: (i64,) = sqlx::query_as(
                    "SELECT COUNT(*) FROM tax_rules tr JOIN tax_zones tz ON tz.id = tr.tax_zone_id WHERE tr.store_id = $1 AND tz.country_code = $2",
                )
                .bind(store_uuid)
                .bind(&cc)
                .fetch_one(pool)
                .await?;
                if matches!(
                    tax_status.as_ref().map(|s| s.0.as_str()),
                    Some("not_configured") | Some("blocked")
                ) || (tax_status.is_none() && active_rules.0 == 0)
                {
                    return Err(DomainError::Conflict {
                        code: "TAX_CONFIGURATION_REQUIRED",
                        message: format!(
                            "Tax rules are not configured for destination '{cc}'; transaction FX conversion cannot proceed"
                        ),
                    });
                }
            }
        }

        // 2. Resolve fresh EXECUTABLE rate (blocks ReferenceRate and IndicativeRate!)
        let (conv, src) = Self::resolve_conversion_with_policy(
            pool,
            scope,
            &policy,
            source_money,
            quote_ccy,
            true,
            now,
        )
        .await?;

        // 3. Validate payment provider capability for the converted target amount if provider specified
        if let Some(ref raw_prov) = input.payment_provider {
            let trimmed = raw_prov.trim();
            if !trimmed.is_empty() {
                let provider = PaymentProvider::from_str(trimmed)?;
                let _ = validate_payment_intent_for_provider(
                    provider,
                    conv.final_target_amount,
                    input.destination_country.as_deref(),
                )?;
            }
        }

        let quote_id = Uuid::new_v4();
        let expires_at = (now + Duration::seconds(300)).min(src.expires_at);
        let snapshot = FxSnapshot::build(
            quote_id,
            &conv,
            &src,
            policy.policy_version,
            now,
            expires_at,
            None,
        );
        let legs_json =
            serde_json::to_value(&snapshot.legs).unwrap_or_else(|_| serde_json::json!([]));

        let mut tx = pool.begin().await?;

        // Supersede any existing Created/Validated/Accepted unconsumed quote for this store & pair
        sqlx::query(
            r#"
            UPDATE fx_quotes
               SET status = 'superseded',
                   superseded_by_quote_id = NULL
             WHERE store_id = $1
               AND base_currency = $2
               AND quote_currency = $3
               AND status IN ('created', 'validated')
            "#,
        )
        .bind(store_uuid)
        .bind(base_ccy.as_str())
        .bind(quote_ccy.as_str())
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO fx_quotes (
                id, store_id, base_currency, quote_currency,
                source_amount_minor, converted_amount_minor,
                base_scaled_rate, effective_scaled_rate, rate_scale,
                rate_decimal_str, effective_rate_decimal_str,
                provider_code, rate_type, status, rounding_mode,
                spread_bps, spread_amount_minor,
                fee_fixed_minor, fee_proportional_bps, fee_total_minor,
                fee_currency, fee_recipient, legs_json,
                policy_version, source_version, provenance_tag, is_synthetic_test_only,
                rate_timestamp, created_at, expires_at, quote_hash
            ) VALUES (
                $1, $2, $3, $4,
                $5, $6,
                $7::numeric, $8::numeric, $9,
                $10, $11,
                $12, $13, 'validated', $14,
                $15, $16,
                $17, $18, $19,
                $20, $21, $22,
                $23, $24, $25, $26,
                $27, $28, $29, $30
            )
            "#,
        )
        .bind(quote_id)
        .bind(store_uuid)
        .bind(base_ccy.as_str())
        .bind(quote_ccy.as_str())
        .bind(snapshot.source_amount.amount_minor())
        .bind(snapshot.final_converted_amount.amount_minor())
        .bind(snapshot.scaled_rate.to_string())
        .bind(snapshot.effective_scaled_rate.to_string())
        .bind(i16::from(snapshot.rate_scale))
        .bind(&snapshot.base_rate_str)
        .bind(&snapshot.effective_rate_str)
        .bind(&snapshot.provider_code)
        .bind(snapshot.rate_type.as_str())
        .bind(rounding_mode_str(snapshot.rounding_mode))
        .bind(i32::try_from(snapshot.spread_bps).unwrap_or(0))
        .bind(snapshot.spread_amount.amount_minor())
        .bind(snapshot.fixed_fee_amount.amount_minor())
        .bind(i32::try_from(snapshot.proportional_fee_bps).unwrap_or(0))
        .bind(snapshot.total_fee_amount.amount_minor())
        .bind(quote_ccy.as_str())
        .bind(snapshot.fee_recipient.as_str())
        .bind(&legs_json)
        .bind(snapshot.policy_version)
        .bind(&snapshot.source_version)
        .bind(&snapshot.provenance_tag)
        .bind(snapshot.is_synthetic_test_only)
        .bind(snapshot.rate_timestamp)
        .bind(snapshot.quote_created_at)
        .bind(snapshot.quote_expires_at)
        .bind(&snapshot.snapshot_hash)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        Self::record_audit_event(
            pool,
            Some(store_uuid),
            Some(quote_id),
            None,
            "fx.quote.created",
            "customer_or_staff",
            actor_id,
            "allowed",
            None,
            Some(base_ccy.as_str()),
            Some(quote_ccy.as_str()),
            Some(policy.policy_version),
            correlation_id,
            serde_json::json!({
                "source_amount_minor": snapshot.source_amount.amount_minor(),
                "final_converted_amount_minor": snapshot.final_converted_amount.amount_minor(),
                "effective_rate": snapshot.effective_rate_str,
                "snapshot_hash": snapshot.snapshot_hash,
            }),
        )
        .await?;

        Ok(FxQuoteView {
            id: quote_id,
            store_id: store_uuid,
            status: FxQuoteStatus::Validated,
            snapshot,
            superseded_by_quote_id: None,
        })
    }

    pub async fn get_quote(
        pool: &PgPool,
        scope: StoreScopeGuard,
        quote_id: Uuid,
    ) -> Result<FxQuoteView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let row = sqlx::query(
            r#"
            SELECT id, store_id, base_currency, quote_currency,
                   source_amount_minor, converted_amount_minor,
                   base_scaled_rate::text AS base_scaled_str,
                   effective_scaled_rate::text AS eff_scaled_str,
                   rate_scale, rate_decimal_str, effective_rate_decimal_str,
                   provider_code, rate_type, status, rounding_mode,
                   spread_bps, spread_amount_minor,
                   fee_fixed_minor, fee_proportional_bps, fee_total_minor,
                   fee_currency, fee_recipient, legs_json,
                   policy_version, source_version, provenance_tag, is_synthetic_test_only,
                   rate_timestamp, created_at, expires_at, accepted_at,
                   superseded_by_quote_id, quote_hash
              FROM fx_quotes
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(store_uuid)
        .bind(quote_id)
        .fetch_optional(pool)
        .await?
        .ok_or_else(|| DomainError::NotFound {
            code: "FX_QUOTE_NOT_FOUND",
            message: format!("FX quote '{quote_id}' not found"),
        })?;

        let base_str: String = row.try_get("base_currency")?;
        let quote_str: String = row.try_get("quote_currency")?;
        let base_ccy = CurrencyCode::from_str(&base_str)?;
        let quote_ccy = CurrencyCode::from_str(&quote_str)?;
        let src_minor: i64 = row.try_get("source_amount_minor")?;
        let conv_minor: i64 = row.try_get("converted_amount_minor")?;
        let spread_i32: i32 = row.try_get("spread_bps")?;
        let spread_minor: i64 = row.try_get("spread_amount_minor")?;
        let fee_fixed_minor: i64 = row.try_get("fee_fixed_minor")?;
        let fee_prop_i32: i32 = row.try_get("fee_proportional_bps")?;
        let fee_total_minor: i64 = row.try_get("fee_total_minor")?;
        let base_conv_minor = (conv_minor - fee_total_minor - spread_minor).max(0);
        let prop_fee_minor = (fee_total_minor - fee_fixed_minor).max(0);
        let base_sc_str: String = row.try_get("base_scaled_str")?;
        let eff_sc_str: String = row.try_get("eff_scaled_str")?;
        let scale_i16: i16 = row.try_get("rate_scale")?;
        let rt_str: String = row.try_get("rate_type")?;
        let st_str: String = row.try_get("status")?;
        let rm_str: String = row.try_get("rounding_mode")?;
        let rec_str: String = row.try_get("fee_recipient")?;
        let legs_val: serde_json::Value = row.try_get("legs_json")?;
        let legs: Vec<FxConversionLeg> = serde_json::from_value(legs_val).unwrap_or_default();
        let eff_rate_str: String = row.try_get("effective_rate_decimal_str")?;
        let eff_scale = eff_rate_str
            .split_once('.')
            .map(|(_, f)| u8::try_from(f.len()).unwrap_or(0))
            .unwrap_or(0);

        let snapshot = FxSnapshot {
            quote_id,
            base_currency: base_ccy,
            quote_currency: quote_ccy,
            source_amount: Money::new(src_minor, base_ccy)?,
            base_converted_amount: Money::new(base_conv_minor, quote_ccy)?,
            spread_bps: u32::try_from(spread_i32).unwrap_or(0),
            spread_amount: Money::new(spread_minor, quote_ccy)?,
            fixed_fee_amount: Money::new(fee_fixed_minor, quote_ccy)?,
            proportional_fee_bps: u32::try_from(fee_prop_i32).unwrap_or(0),
            proportional_fee_amount: Money::new(prop_fee_minor, quote_ccy)?,
            total_fee_amount: Money::new(fee_total_minor, quote_ccy)?,
            fee_recipient: FxFeeRecipient::from_str(&rec_str)?,
            final_converted_amount: Money::new(conv_minor, quote_ccy)?,
            base_rate_str: row.try_get("rate_decimal_str")?,
            effective_rate_str: eff_rate_str,
            scaled_rate: base_sc_str.parse::<i128>().unwrap_or(0),
            effective_scaled_rate: eff_sc_str.parse::<i128>().unwrap_or(0),
            rate_scale: u8::try_from(scale_i16).unwrap_or(0),
            effective_rate_scale: eff_scale,
            rate_type: FxRateType::from_str(&rt_str)?,
            provider_code: row.try_get("provider_code")?,
            source_version: row.try_get("source_version")?,
            provenance_tag: row.try_get("provenance_tag")?,
            is_synthetic_test_only: row.try_get("is_synthetic_test_only")?,
            rounding_mode: parse_rounding_mode(Some(&rm_str))?,
            policy_version: row.try_get("policy_version")?,
            rate_timestamp: row.try_get("rate_timestamp")?,
            quote_created_at: row.try_get("created_at")?,
            quote_expires_at: row.try_get("expires_at")?,
            accepted_at: row.try_get("accepted_at")?,
            legs,
            snapshot_hash: row.try_get("quote_hash")?,
        };

        Ok(FxQuoteView {
            id: quote_id,
            store_id: store_uuid,
            status: FxQuoteStatus::from_str(&st_str)?,
            snapshot,
            superseded_by_quote_id: row.try_get("superseded_by_quote_id")?,
        })
    }

    /// Accepts an executable transaction FX quote, locking it as immutable (Workstream C).
    pub async fn accept_transaction_quote(
        pool: &PgPool,
        scope: StoreScopeGuard,
        quote_id: Uuid,
        actor_id: Option<Uuid>,
        correlation_id: &str,
    ) -> Result<FxQuoteView, DomainError> {
        let now = Utc::now();
        let store_uuid = scope.store_id().as_uuid();
        let current = Self::get_quote(pool, scope, quote_id).await?;

        if !current.snapshot.rate_type.is_executable() {
            return Err(DomainError::Forbidden {
                code: "FX_INDICATIVE_RATE_NOT_EXECUTABLE",
                message: "Only executable_rate quotes can be accepted for transaction conversion"
                    .to_string(),
            });
        }
        if now > current.snapshot.quote_expires_at {
            let _ = sqlx::query(
                "UPDATE fx_quotes SET status = 'expired' WHERE store_id = $1 AND id = $2 AND status IN ('created', 'validated')",
            )
            .bind(store_uuid)
            .bind(quote_id)
            .execute(pool)
            .await;
            return Err(DomainError::Conflict {
                code: "FX_QUOTE_EXPIRED",
                message: format!(
                    "FX quote {quote_id} expired at {}",
                    current.snapshot.quote_expires_at.to_rfc3339()
                ),
            });
        }
        if current.status == FxQuoteStatus::Accepted {
            return Ok(current);
        }
        let next_status = current.status.transition_to(FxQuoteStatus::Accepted)?;

        // Also revalidate that the current store policy_version still matches the quote's policy_version
        let policy = Self::get_store_policy(pool, scope).await?;
        if policy.policy_version != current.snapshot.policy_version {
            return Err(DomainError::Conflict {
                code: "FX_POLICY_VERSION_CHANGED",
                message: format!(
                    "Store FX policy version changed (quote={} vs current={}); request a fresh FX quote",
                    current.snapshot.policy_version, policy.policy_version
                ),
            });
        }

        sqlx::query(
            r#"
            UPDATE fx_quotes
               SET status = $3,
                   accepted_at = COALESCE(accepted_at, $4)
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(store_uuid)
        .bind(quote_id)
        .bind(next_status.as_str())
        .bind(now)
        .execute(pool)
        .await?;

        Self::record_audit_event(
            pool,
            Some(store_uuid),
            Some(quote_id),
            None,
            "fx.quote.accepted",
            "customer_or_staff",
            actor_id,
            "allowed",
            None,
            Some(current.snapshot.base_currency.as_str()),
            Some(current.snapshot.quote_currency.as_str()),
            Some(current.snapshot.policy_version),
            correlation_id,
            serde_json::json!({
                "snapshot_hash": current.snapshot.snapshot_hash,
                "accepted_at": now.to_rfc3339(),
            }),
        )
        .await?;

        Self::get_quote(pool, scope, quote_id).await
    }

    /// Revalidates an accepted FX quote immediately before order/PaymentIntent creation and marks it `consumed`
    /// (preventing quote replay across multiple orders!).
    pub async fn consume_accepted_quote_for_order(
        pool: &PgPool,
        scope: StoreScopeGuard,
        quote_id: Uuid,
        expected_source_amount: Money,
        expected_snapshot_hash: Option<&str>,
        correlation_id: &str,
    ) -> Result<FxQuoteView, DomainError> {
        let now = Utc::now();
        let store_uuid = scope.store_id().as_uuid();
        let quote = Self::get_quote(pool, scope, quote_id).await?;

        if quote.status == FxQuoteStatus::Consumed {
            return Err(DomainError::Conflict {
                code: "FX_QUOTE_ALREADY_CONSUMED",
                message: format!("FX quote {quote_id} has already been consumed by an order"),
            });
        }
        if quote.status != FxQuoteStatus::Accepted {
            return Err(DomainError::Conflict {
                code: "FX_QUOTE_NOT_ACCEPTED",
                message: format!(
                    "FX quote {quote_id} must be in 'accepted' status before order confirmation (got '{}')",
                    quote.status.as_str()
                ),
            });
        }
        if now > quote.snapshot.quote_expires_at {
            return Err(DomainError::Conflict {
                code: "FX_QUOTE_EXPIRED",
                message: format!("Accepted FX quote {quote_id} expired before order confirmation"),
            });
        }
        if quote.snapshot.source_amount != expected_source_amount {
            return Err(DomainError::Conflict {
                code: "FX_QUOTE_AMOUNT_MISMATCH",
                message: format!(
                    "FX quote source amount ({} {}) does not match authoritative checkout total ({} {})",
                    quote.snapshot.source_amount.amount_minor(),
                    quote.snapshot.base_currency.as_str(),
                    expected_source_amount.amount_minor(),
                    expected_source_amount.currency().as_str()
                ),
            });
        }
        if let Some(exp_hash) = expected_snapshot_hash {
            if exp_hash != quote.snapshot.snapshot_hash {
                return Err(DomainError::Conflict {
                    code: "FX_SNAPSHOT_TAMPERED",
                    message: "Client FX snapshot hash does not match server-authoritative FX quote"
                        .to_string(),
                });
            }
        }
        let policy = Self::get_store_policy(pool, scope).await?;
        if policy.policy_version != quote.snapshot.policy_version {
            return Err(DomainError::Conflict {
                code: "FX_POLICY_VERSION_CHANGED",
                message: "Store FX policy changed after quote acceptance; re-quote required"
                    .to_string(),
            });
        }

        let res = sqlx::query(
            r#"
            UPDATE fx_quotes
               SET status = 'consumed',
                   consumed_at = $3
             WHERE store_id = $1 AND id = $2 AND status = 'accepted'
            "#,
        )
        .bind(store_uuid)
        .bind(quote_id)
        .bind(now)
        .execute(pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DomainError::Conflict {
                code: "FX_QUOTE_ALREADY_CONSUMED",
                message: format!("FX quote {quote_id} was concurrently consumed"),
            });
        }

        Self::record_audit_event(
            pool,
            Some(store_uuid),
            Some(quote_id),
            None,
            "fx.quote.consumed",
            "system",
            None,
            "allowed",
            None,
            Some(quote.snapshot.base_currency.as_str()),
            Some(quote.snapshot.quote_currency.as_str()),
            Some(quote.snapshot.policy_version),
            correlation_id,
            serde_json::json!({
                "snapshot_hash": quote.snapshot.snapshot_hash,
            }),
        )
        .await?;

        Self::get_quote(pool, scope, quote_id).await
    }

    /// Records provider-reported settlement conversion evidence (Workstream F 8.3).
    /// Strictly forbids fabricating a cross-currency settlement amount from a reference rate!
    pub async fn record_settlement_conversion(
        pool: &PgPool,
        scope: StoreScopeGuard,
        input: RecordSettlementConversionInput,
        actor_id: Option<Uuid>,
        correlation_id: &str,
    ) -> Result<FxSettlementRecordView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let pres_ccy = CurrencyCode::from_str(input.presentment_currency.trim())?;
        let pres_amount = Money::new(input.presentment_amount_minor, pres_ccy)?;
        let settle_ccy = CurrencyCode::from_str(input.settlement_currency.trim())?;

        let record_kind = match input.record_kind.as_deref().unwrap_or("payment_settlement") {
            "payment_settlement" => "payment_settlement",
            "refund_settlement" => "refund_settlement",
            other => {
                return Err(DomainError::Validation {
                    code: "INVALID_FX_SETTLEMENT_KIND",
                    message: format!("Unknown FX settlement record_kind '{other}'"),
                })
            }
        };

        let ev_src = input.evidence_source.trim();
        if !matches!(
            ev_src,
            "pending_provider_report" | "authorized_provider_webhook" | "synthetic_test_fixture"
        ) {
            return Err(DomainError::Forbidden {
                code: "FX_SETTLEMENT_FABRICATION_FORBIDDEN",
                message: format!(
                    "Settlement conversion evidence_source '{ev_src}' is forbidden; settlement amounts must never be fabricated from reference rates"
                ),
            });
        }
        if is_production_runtime() && ev_src == "synthetic_test_fixture" {
            return Err(DomainError::Forbidden {
                code: "FX_SYNTHETIC_SETTLEMENT_FORBIDDEN_IN_PROD",
                message: "synthetic_test_fixture settlement evidence is forbidden in production"
                    .to_string(),
            });
        }

        let settle_money = match input.settlement_amount_minor {
            Some(m) => {
                if pres_ccy != settle_ccy {
                    let has_rate = input
                        .provider_reported_rate_str
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .is_some();
                    let has_ref = input
                        .provider_settlement_ref
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .is_some();
                    if ev_src == "pending_provider_report" || !has_rate || !has_ref {
                        return Err(DomainError::Forbidden {
                            code: "FX_SETTLEMENT_EVIDENCE_REQUIRED",
                            message: "Cross-currency settlement_amount_minor cannot be recorded without provider_reported_rate_str, provider_settlement_ref, and provider evidence".to_string(),
                        });
                    }
                    // Validate provider_reported_rate_str is a valid positive decimal rate
                    let pair = FxCurrencyPair::new(pres_ccy, settle_ccy)?;
                    let _ = FxRate::parse_decimal(
                        pair,
                        input.provider_reported_rate_str.as_deref().unwrap().trim(),
                    )?;
                }
                Some(Money::new(m, settle_ccy)?)
            }
            None => None,
        };

        let prov_fee = match input.provider_fee_minor {
            Some(f) => {
                let fee_ccy = match input
                    .provider_fee_currency
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(c) => CurrencyCode::from_str(c)?,
                    None => settle_ccy,
                };
                Some(Money::new(f, fee_ccy)?)
            }
            None => None,
        };

        // Ensure order belongs to this store
        let order_exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM orders WHERE store_id = $1 AND id = $2")
                .bind(store_uuid)
                .bind(input.order_id)
                .fetch_optional(pool)
                .await?;
        if order_exists.is_none() {
            return Err(DomainError::NotFound {
                code: "ORDER_NOT_FOUND",
                message: format!("Order '{}' not found", input.order_id),
            });
        }

        let id = Uuid::new_v4();
        let now = Utc::now();
        sqlx::query(
            r#"
            INSERT INTO fx_settlement_records (
                id, store_id, order_id, payment_intent_id, refund_id, record_kind,
                presentment_currency, presentment_amount_minor,
                settlement_currency, settlement_amount_minor,
                provider_reported_rate_str, provider_fee_minor, provider_fee_currency,
                provider_code, provider_settlement_ref, evidence_source,
                settled_at, created_at
            ) VALUES (
                $1, $2, $3, $4, $5, $6,
                $7, $8,
                $9, $10,
                $11, $12, $13,
                $14, $15, $16,
                $17, $18
            )
            "#,
        )
        .bind(id)
        .bind(store_uuid)
        .bind(input.order_id)
        .bind(input.payment_intent_id)
        .bind(input.refund_id)
        .bind(record_kind)
        .bind(pres_ccy.as_str())
        .bind(pres_amount.amount_minor())
        .bind(settle_ccy.as_str())
        .bind(settle_money.map(|m| m.amount_minor()))
        .bind(&input.provider_reported_rate_str)
        .bind(prov_fee.map(|m| m.amount_minor()))
        .bind(prov_fee.map(|m| m.currency().as_str().to_string()))
        .bind(input.provider_code.trim())
        .bind(&input.provider_settlement_ref)
        .bind(ev_src)
        .bind(settle_money.map(|_| now))
        .bind(now)
        .execute(pool)
        .await?;

        Self::record_audit_event(
            pool,
            Some(store_uuid),
            None,
            Some(input.order_id),
            "fx.settlement.recorded",
            "staff_or_webhook",
            actor_id,
            "allowed",
            None,
            Some(pres_ccy.as_str()),
            Some(settle_ccy.as_str()),
            None,
            correlation_id,
            serde_json::json!({
                "settlement_record_id": id,
                "record_kind": record_kind,
                "evidence_source": ev_src,
            }),
        )
        .await?;

        Ok(FxSettlementRecordView {
            id,
            store_id: store_uuid,
            order_id: input.order_id,
            payment_intent_id: input.payment_intent_id,
            refund_id: input.refund_id,
            record_kind: record_kind.to_string(),
            presentment_amount: pres_amount,
            settlement_currency: settle_ccy,
            settlement_amount: settle_money,
            provider_reported_rate_str: input.provider_reported_rate_str,
            provider_fee: prov_fee,
            provider_code: input.provider_code,
            provider_settlement_ref: input.provider_settlement_ref,
            evidence_source: ev_src.to_string(),
            created_at: now,
        })
    }

    pub async fn list_audits(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: i64,
    ) -> Result<Vec<FxAuditEventView>, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let bounded = limit.clamp(1, 200);
        let rows = sqlx::query(
            r#"
            SELECT id, store_id, quote_id, order_id, event_kind, actor_type,
                   outcome, reason_code, base_currency, quote_currency,
                   policy_version, correlation_id, metadata_json, occurred_at
              FROM fx_audit_events
             WHERE store_id = $1 OR store_id IS NULL
             ORDER BY occurred_at DESC
             LIMIT $2
            "#,
        )
        .bind(store_uuid)
        .bind(bounded)
        .fetch_all(pool)
        .await?;

        let mut list = Vec::with_capacity(rows.len());
        for row in rows {
            list.push(FxAuditEventView {
                id: row.try_get("id")?,
                store_id: row.try_get("store_id")?,
                quote_id: row.try_get("quote_id")?,
                order_id: row.try_get("order_id")?,
                event_kind: row.try_get("event_kind")?,
                actor_type: row.try_get("actor_type")?,
                outcome: row.try_get("outcome")?,
                reason_code: row.try_get("reason_code")?,
                base_currency: row.try_get("base_currency")?,
                quote_currency: row.try_get("quote_currency")?,
                policy_version: row.try_get("policy_version")?,
                correlation_id: row.try_get("correlation_id")?,
                metadata_json: row.try_get("metadata_json")?,
                occurred_at: row.try_get("occurred_at")?,
            });
        }
        Ok(list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fx_provider_activation_fails_closed_for_synthetic_or_missing_authorizations() {
        assert!(validate_fx_provider_activation(
            PaymentProviderLifecycleState::TestOnly,
            true,
            None,
            None,
            None
        )
        .is_ok());

        // Synthetic provider cannot become active even with references
        assert!(validate_fx_provider_activation(
            PaymentProviderLifecycleState::Active,
            true,
            Some("OWN-001"),
            Some("EXT-001"),
            Some("TST-001")
        )
        .is_err());

        // Non-synthetic provider missing any reference cannot become active
        assert!(validate_fx_provider_activation(
            PaymentProviderLifecycleState::Active,
            false,
            Some("OWN-001"),
            Some("EXT-001"),
            None
        )
        .is_err());

        // Non-synthetic with all 3 authorization refs passes domain check
        assert!(validate_fx_provider_activation(
            PaymentProviderLifecycleState::Active,
            false,
            Some("OWN-001"),
            Some("EXT-001"),
            Some("TST-001")
        )
        .is_ok());
    }

    #[test]
    fn historical_refund_fx_integrity_preserves_original_snapshot_and_blocks_over_refund() {
        let now = Utc::now();
        let pair = FxCurrencyPair::new(CurrencyCode::USD, CurrencyCode::EUR).unwrap();
        let rate = FxRate::parse_decimal(pair, "0.90").unwrap();
        let src = FxRateSource {
            provider_code: SYNTHETIC_TEST_FX_PROVIDER_CODE.to_string(),
            source_version: "v1".to_string(),
            rate_type: FxRateType::ExecutableRate,
            provenance_tag: "TEST_ONLY".to_string(),
            is_synthetic_test_only: true,
            quoted_at: now,
            effective_from: now,
            expires_at: now + Duration::seconds(300),
        };
        let fee = FxFee::new(
            Money::new(200, CurrencyCode::EUR).unwrap(),
            0,
            FxFeeRecipient::Merchant,
        )
        .unwrap();
        // $100.00 USD -> €90.00 + €2.00 fee = €92.00 (9200 cents)
        let conv = convert_money_single_leg(
            Money::new(10_000, CurrencyCode::USD).unwrap(),
            &rate,
            &src,
            FxSpread::zero(),
            &fee,
            RoundingMode::HalfEven,
        )
        .unwrap();
        let snap = FxSnapshot::build(
            Uuid::new_v4(),
            &conv,
            &src,
            1,
            now,
            now + Duration::seconds(300),
            Some(now),
        );

        // Wrong currency rejected
        assert!(verify_historical_refund_fx_integrity(
            &snap,
            Money::new(1_000, CurrencyCode::USD).unwrap(),
            0
        )
        .is_err());

        // 50% partial refund (€46.00 EUR) allocates exactly $50.00 USD base and €1.00 fee
        let half = verify_historical_refund_fx_integrity(
            &snap,
            Money::new(4_600, CurrencyCode::EUR).unwrap(),
            0,
        )
        .unwrap();
        assert_eq!(half.allocated_base_currency_amount.amount_minor(), 5_000);
        assert_eq!(half.allocated_fx_fee_amount.amount_minor(), 100);
        assert!(half.used_historical_snapshot);

        // Over-refund rejected
        assert!(verify_historical_refund_fx_integrity(
            &snap,
            Money::new(4_601, CurrencyCode::EUR).unwrap(),
            4_600
        )
        .is_err());
    }
}
