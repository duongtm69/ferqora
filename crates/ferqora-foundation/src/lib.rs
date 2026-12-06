//! `ferqora-foundation` — Layer 0 (`L0`) domain primitives and PostgreSQL foundation.
//!
//! Ownership (`docs/02-architecture.md`):
//! - Tables: `currencies`, `schema_version`, `idempotency_keys`
//! - Internal crate dependencies: NONE (`L0` root)

pub mod address;
pub mod currency;
mod currency_data;
pub mod fx;
pub mod geography;
mod geography_data;
pub mod i18n;
pub mod market_access;
pub mod money;
pub mod privacy;
pub mod readiness;

pub use address::{
    address_formatting_profile, AddressAdvisoryWarning, AddressFormattingProfile,
    AdministrativeAreaEntry, InternationalAddress, NormalizedPhone, ValidatedInternationalAddress,
};
pub use currency::{
    all_active_currencies, all_iso4217_currencies, is_iso4217_list_one, lookup_iso4217_currency,
    CurrencyCategory, CurrencyCode, CurrencyMetadata, CurrencyStatus,
    ACTIVE_COMMERCE_CURRENCY_COUNT, CURRENCY_DATASET_LIST_ONE_PUBLISHED,
    CURRENCY_DATASET_LIST_THREE_PUBLISHED, CURRENCY_DATASET_RETRIEVED_DATE,
    CURRENCY_DATASET_SOURCE, CURRENCY_DATASET_VERSION, ISO4217_REGISTRY_TOTAL_COUNT,
};
pub use fx::{
    convert_minor_with_rate, convert_money_single_leg, convert_money_triangulated, FxConversion,
    FxConversionLeg, FxCurrencyPair, FxFee, FxFeeRecipient, FxPolicyVersion,
    FxProviderCapabilities, FxQuoteStatus, FxRate, FxRateQuote, FxRateSource, FxRateType,
    FxSnapshot, FxSpread, DEFAULT_INVERSE_FX_SCALE, MAX_FX_FEE_BPS, MAX_FX_RATE_SCALE,
    MAX_FX_SPREAD_BPS,
};
pub use geography::{
    all_active_countries, all_historical_and_special_countries, all_subdivisions,
    child_subdivisions, lookup_country, lookup_country_by_alpha3, lookup_country_by_numeric,
    lookup_country_by_stable_id, lookup_historical_or_special_country, lookup_subdivision,
    resolve_subdivision_for_country, subdivisions_for_country, CountryCode, CountryLifecycleStatus,
    CountryMetadata, GeographicEntityType, HistoricalCountryMetadata, PostalCodeRequirement,
    SubdivisionCode, SubdivisionMetadata, SubdivisionProvenanceStatus, SubdivisionRequirement,
    SubdivisionResolution, GEOGRAPHY_DATASET_LICENSE, GEOGRAPHY_DATASET_RETRIEVED_DATE,
    GEOGRAPHY_DATASET_SOURCE, GEOGRAPHY_DATASET_VERSION, GEOGRAPHY_ISO_3166_1_PARITY,
    GEOGRAPHY_ISO_3166_2_OFFICIAL_PARITY, HISTORICAL_AND_SPECIAL_COUNTRY_COUNT,
    ISO3166_2_SUBDIVISION_COUNT, OFFICIALLY_ASSIGNED_COUNTRY_COUNT,
};
pub use i18n::{
    escape_html_interpolation, render_safe_localized_message, resolve_locale,
    suggest_locale_from_accept_language, validate_iana_timezone, validate_localized_slug,
    validate_translation_publication, LocaleResolutionInput, LocaleResolutionResult,
    LocaleResolutionSource, LocaleTag, TextDirection, TranslationEntityType, TranslationStatus,
    MAX_LOCALE_TAG_LEN, MAX_TRANSLATION_IMPORT_ITEMS, MAX_TRANSLATION_TEXT_BYTES,
    PLATFORM_FALLBACK_LOCALE,
};
pub use market_access::{
    ConfiguredGeographyBoundaryAdapter, CountryGateEvidence, CountryPromotionGate,
    CountryReadinessState, MarketAccessDecision, MarketAccessEvaluationInput, MarketAccessOutcome,
    MarketAccessPolicyContext, MarketAccessPolicyEngine, MarketEvaluationMode,
    MerchantDefaultRegionPolicy, MerchantSalesRegionPolicy, PartyScreeningRequest,
    PlatformCountryReadinessRecord, ProductKind, ProductMarketRestriction, SanctionsPolicyMetadata,
    SanctionsScreeningAdapter, SanctionsScreeningResult, ScreeningOutcome,
    ScreeningProviderBehavior, SubdivisionRestrictionRule,
};
pub use money::{Money, RoundingMode, SignedMoney};
pub use privacy::{
    can_send_communication, evaluate_cross_border_transfer, evaluate_retention_policy,
    global_data_inventory, validate_region_transfer_approval, CommunicationClass, ConsentStatus,
    DataSubjectType, DataTransferStatus, DeletionPolicy, DsarRequestType, DsarStatus, LawfulBasis,
    PrivacyDataCategory, PrivacyFieldClassification, ResidencyConstraint, RetentionAction,
    RetentionEvaluationOutcome, RetentionEvaluationResult, RetentionPolicyRule, TenantOwnership,
    TransferDecisionOutcome, GLOBAL_DATA_INVENTORY, PRIVACY_POLICY_VERSION,
};
pub use readiness::{
    is_not_applicable_subcheck_allowed, AllowlistedNotApplicableSubCheck, BlockerClass,
    CountryRegistrySnapshot, CurrencySettlementMode, DomainReadinessEvaluation, EvidenceRecordRef,
    EvidenceRecordSnapshot, FulfillmentMode, FxProviderSnapshot, GlobalMarketReadinessEvaluation,
    GlobalMarketReadinessEvaluator, OwnerApprovalSnapshot, ParityDisclosures,
    PaymentProviderSnapshot, PaymentRailMode, PlatformCountryEvaluationInput,
    PlatformCountryReadinessSnapshot, PlatformHardBlockSnapshot, PlatformReleaseGovernanceInput,
    PrivacyRegionPolicySnapshot, PrivacyRetentionPolicySnapshot, ReadinessBlocker,
    ReadinessCondition, ReadinessDomain, ReadinessScope, ReadinessStatus, ReleaseAction,
    SanctionsAdapterSnapshot, ShippingCoverageSnapshot, StoreFxPolicySnapshot,
    StoreLocalizationSnapshot, StoreMarketConfigSnapshot, StoreMarketEvaluationInput,
    StripeConfigSnapshot, SubCheckEvaluation, TaxJurisdictionSnapshot, TaxProviderSnapshot,
};

use std::{fmt, marker::PhantomData, net::IpAddr, str::FromStr, time::Duration};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{
    postgres::{PgConnectOptions, PgPoolOptions},
    PgPool, Postgres, Transaction,
};
use thiserror::Error;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

// =============================================================================
// 0. STRONGLY TYPED ENTITY IDS (ZERO-COST PHANTOM NEWTYPE)
// =============================================================================

#[derive(Serialize, Deserialize)]
#[serde(transparent)]
pub struct EntityId<Tag> {
    value: Uuid,
    #[serde(skip)]
    _marker: PhantomData<fn() -> Tag>,
}

impl<Tag> Clone for EntityId<Tag> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<Tag> Copy for EntityId<Tag> {}

impl<Tag> PartialEq for EntityId<Tag> {
    fn eq(&self, other: &Self) -> bool {
        self.value == other.value
    }
}
impl<Tag> Eq for EntityId<Tag> {}

impl<Tag> PartialOrd for EntityId<Tag> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl<Tag> Ord for EntityId<Tag> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.value.cmp(&other.value)
    }
}

impl<Tag> std::hash::Hash for EntityId<Tag> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.value.hash(state);
    }
}

impl<Tag> fmt::Debug for EntityId<Tag> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.value)
    }
}

impl<Tag> fmt::Display for EntityId<Tag> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.value)
    }
}

impl<Tag> EntityId<Tag> {
    #[must_use]
    pub fn new() -> Self {
        Self::from_uuid(Uuid::new_v4())
    }

    #[must_use]
    pub const fn from_uuid(value: Uuid) -> Self {
        Self {
            value,
            _marker: PhantomData,
        }
    }

    #[must_use]
    pub const fn as_uuid(self) -> Uuid {
        self.value
    }
}

impl<Tag> Default for EntityId<Tag> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Tag> FromStr for EntityId<Tag> {
    type Err = uuid::Error;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::from_uuid(Uuid::parse_str(s)?))
    }
}

macro_rules! define_entity_id {
    ($tag:ident, $alias:ident) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $tag;
        pub type $alias = EntityId<$tag>;
    };
}

define_entity_id!(StoreTag, StoreId);
define_entity_id!(ChannelTag, ChannelId);
define_entity_id!(UserTag, UserId);
define_entity_id!(SessionTag, SessionId);
define_entity_id!(RoleTag, RoleId);
define_entity_id!(CustomerTag, CustomerId);
define_entity_id!(ProductTag, ProductId);
define_entity_id!(VariantTag, VariantId);
define_entity_id!(CategoryTag, CategoryId);
define_entity_id!(PriceListTag, PriceListId);
define_entity_id!(LocationTag, LocationId);
define_entity_id!(InventoryItemTag, InventoryItemId);
define_entity_id!(InventoryBalanceTag, InventoryBalanceId);
define_entity_id!(ReservationTag, ReservationId);
define_entity_id!(CartTag, CartId);
define_entity_id!(CheckoutTag, CheckoutId);
define_entity_id!(OrderTag, OrderId);
define_entity_id!(OrderLineTag, OrderLineId);
define_entity_id!(PaymentIntentTag, PaymentIntentId);
define_entity_id!(PaymentAttemptTag, PaymentAttemptId);
define_entity_id!(RefundTag, RefundId);
define_entity_id!(FulfillmentTag, FulfillmentId);
define_entity_id!(ShipmentTag, ShipmentId);
define_entity_id!(ReturnTag, ReturnId);
define_entity_id!(CycleCountTag, CycleCountId);
define_entity_id!(MovementTag, MovementId);
define_entity_id!(PromotionTag, PromotionId);
define_entity_id!(CouponCodeTag, CouponCodeId);
define_entity_id!(ThemeInstanceTag, ThemeInstanceId);
define_entity_id!(InstalledAppTag, InstalledAppId);
define_entity_id!(OutboxEventTag, OutboxEventId);
define_entity_id!(AuditEventTag, AuditEventId);
define_entity_id!(RequestTag, RequestId);
define_entity_id!(CorrelationTag, CorrelationId);

// =============================================================================
// 1. DOMAIN ERRORS, API ERROR ENVELOPE & PAGINATION
// =============================================================================

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DomainError {
    #[error("currency mismatch: expected {expected:?}, got {actual:?}")]
    CurrencyMismatch {
        expected: CurrencyCode,
        actual: CurrencyCode,
    },
    #[error("arithmetic overflow or negative money amount")]
    ArithmeticOverflow,
    #[error("invalid allocation weights: weights must be non-empty and sum > 0")]
    InvalidAllocationWeights,
    #[error("invalid state transition on {machine}: cannot transition from {from} to {to}")]
    InvalidStateTransition {
        machine: &'static str,
        from: &'static str,
        to: &'static str,
    },
    #[error("order cancellation forbidden when fulfillment status is {fulfillment_status}")]
    OrderCancellationForbidden { fulfillment_status: &'static str },
    #[error("webhook timestamp outside allowed tolerance window")]
    WebhookTimestampExpired,
    #[error("webhook cryptographic signature verification failed")]
    WebhookSignatureInvalid,
    #[error("SSRF protection blocked non-public IP address: {0}")]
    SsrfBlockedIp(IpAddr),
    #[error("validation error ({code}): {message}")]
    Validation { code: &'static str, message: String },
    #[error("unauthorized ({code}): {message}")]
    Unauthorized { code: &'static str, message: String },
    #[error("forbidden ({code}): {message}")]
    Forbidden { code: &'static str, message: String },
    #[error("resource not found ({code}): {message}")]
    NotFound { code: &'static str, message: String },
    #[error("conflict ({code}): {message}")]
    Conflict { code: &'static str, message: String },
    #[error("database error: {0}")]
    Database(String),
}

impl From<sqlx::Error> for DomainError {
    fn from(err: sqlx::Error) -> Self {
        Self::Database(err.to_string())
    }
}

/// Standardized API error envelope matching `specs/openapi-v1.yaml` (`components/schemas/ApiError`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiErrorEnvelope {
    pub code: String,
    pub message: String,
    pub request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl ApiErrorEnvelope {
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>, request_id: RequestId) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            request_id: request_id.to_string(),
            details: None,
        }
    }

    #[must_use]
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CursorPage<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaginationLimit(u32);

impl PaginationLimit {
    pub fn new(raw: Option<u32>) -> Result<Self, DomainError> {
        let limit = raw.unwrap_or(20);
        if !(1..=100).contains(&limit) {
            return Err(DomainError::Validation {
                code: "INVALID_PAGINATION_LIMIT",
                message: format!("limit must be between 1 and 100, got {limit}"),
            });
        }
        Ok(Self(limit))
    }

    #[must_use]
    pub const fn get(self) -> i64 {
        self.0 as i64
    }
}

// =============================================================================
// 2. CURRENCY & INTEGER MINOR-UNIT MONEY (ADR-011 + P5-12A)
// =============================================================================
// Implemented in `crate::currency` and `crate::money` and re-exported at crate root.

// =============================================================================
// 3. QUOTE FINGERPRINTING, WEBHOOK HMAC & SSRF PROTECTION
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CanonicalCheckoutQuote {
    pub store_id: String,
    pub cart_id: String,
    pub currency: CurrencyCode,
    pub line_tuples: Vec<(String, u32, i64)>,
    pub subtotal_minor: i64,
    pub discount_minor: i64,
    pub shipping_minor: i64,
    pub tax_minor: i64,
    pub total_minor: i64,
}

impl CanonicalCheckoutQuote {
    #[must_use]
    pub fn compute_fingerprint(&self) -> String {
        let mut lines = self.line_tuples.clone();
        lines.sort_by(|a, b| a.0.cmp(&b.0));

        let mut hasher = Sha256::new();
        hasher.update(self.store_id.as_bytes());
        hasher.update(b"|");
        hasher.update(self.cart_id.as_bytes());
        hasher.update(b"|");
        hasher.update(self.currency.as_str().as_bytes());
        for (variant_id, qty, unit_minor) in lines {
            hasher.update(format!("|{variant_id}:{qty}:{unit_minor}").as_bytes());
        }
        hasher.update(
            format!(
                "|sub={}|disc={}|ship={}|tax={}|tot={}",
                self.subtotal_minor,
                self.discount_minor,
                self.shipping_minor,
                self.tax_minor,
                self.total_minor
            )
            .as_bytes(),
        );
        hex::encode(hasher.finalize())
    }
}

#[must_use]
pub fn sign_webhook_payload(secret: &[u8], timestamp_secs: i64, raw_body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(timestamp_secs.to_string().as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    let bytes = mac.finalize().into_bytes();
    format!("v1={}", hex::encode(bytes))
}

/// Produces a standard `Stripe-Signature` header string: `t=<timestamp>,v1=<hmac_sha256_hex>`.
#[must_use]
pub fn sign_stripe_webhook_header(secret: &[u8], timestamp_secs: i64, raw_body: &[u8]) -> String {
    let v1 = sign_webhook_payload(secret, timestamp_secs, raw_body);
    format!("t={timestamp_secs},{v1}")
}

/// Verifies a `Stripe-Signature: t=<timestamp>,v1=<hex>[,v1=<hex2>][,v0=<legacy>]` header against
/// exact raw request bytes following Stripe's official webhook signature specification:
/// - Extracts integer timestamp `t` (rejects missing/invalid `t`).
/// - Extracts ALL `v1=` signature values (required for Stripe endpoint secret rotation) and safely
///   ignores unknown fields (such as `v0=`).
/// - Enforces timestamp replay tolerance (`|now_secs - t| <= max_skew_secs`).
/// - Uses constant-time HMAC-SHA256 verification over `"{t}.{raw_body}"` against ANY valid `v1=`
///   signature for ANY configured secret in `secrets`.
pub fn verify_stripe_webhook_header_with_secrets(
    secrets: &[&[u8]],
    now_secs: i64,
    max_skew_secs: i64,
    raw_body: &[u8],
    stripe_sig_header: &str,
) -> Result<i64, DomainError> {
    if secrets.is_empty() {
        return Err(DomainError::WebhookSignatureInvalid);
    }
    let mut timestamp_opt: Option<i64> = None;
    let mut v1_sigs: Vec<&str> = Vec::new();

    for part in stripe_sig_header.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some(t_str) = part.strip_prefix("t=") {
            // Reject conflicting duplicate timestamps
            let parsed = t_str
                .parse::<i64>()
                .map_err(|_| DomainError::WebhookSignatureInvalid)?;
            if let Some(existing) = timestamp_opt {
                if existing != parsed {
                    return Err(DomainError::WebhookSignatureInvalid);
                }
            } else {
                timestamp_opt = Some(parsed);
            }
        } else if part.starts_with("v1=") {
            v1_sigs.push(part);
        }
        // Unknown optional Stripe fields (e.g. `v0=`) are safely ignored per official spec.
    }

    let ts = timestamp_opt.ok_or(DomainError::WebhookSignatureInvalid)?;
    if v1_sigs.is_empty() {
        return Err(DomainError::WebhookSignatureInvalid);
    }
    if (now_secs - ts).abs() > max_skew_secs {
        return Err(DomainError::WebhookTimestampExpired);
    }

    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        for v1_sig in &v1_sigs {
            if verify_webhook_signature(secret, ts, now_secs, max_skew_secs, raw_body, v1_sig)
                .is_ok()
            {
                return Ok(ts);
            }
        }
    }

    Err(DomainError::WebhookSignatureInvalid)
}

/// Verifies a `Stripe-Signature: t=<timestamp>,v1=<hex>` header against raw request bytes
/// with constant-time HMAC-SHA256 comparison and timestamp skew enforcement.
pub fn verify_stripe_webhook_header(
    secret: &[u8],
    now_secs: i64,
    max_skew_secs: i64,
    raw_body: &[u8],
    stripe_sig_header: &str,
) -> Result<i64, DomainError> {
    verify_stripe_webhook_header_with_secrets(
        &[secret],
        now_secs,
        max_skew_secs,
        raw_body,
        stripe_sig_header,
    )
}

pub fn verify_webhook_signature(
    secret: &[u8],
    timestamp_secs: i64,
    now_secs: i64,
    max_skew_secs: i64,
    raw_body: &[u8],
    signature_header: &str,
) -> Result<(), DomainError> {
    if (now_secs - timestamp_secs).abs() > max_skew_secs {
        return Err(DomainError::WebhookTimestampExpired);
    }
    let hex_sig = signature_header
        .strip_prefix("v1=")
        .ok_or(DomainError::WebhookSignatureInvalid)?;
    let sig_bytes = hex::decode(hex_sig).map_err(|_| DomainError::WebhookSignatureInvalid)?;

    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(timestamp_secs.to_string().as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    mac.verify_slice(&sig_bytes)
        .map_err(|_| DomainError::WebhookSignatureInvalid)
}

pub fn validate_public_egress_ip(ip: IpAddr) -> Result<(), DomainError> {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 0b0100_0000;
            let is_ietf_protocol = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
            let is_benchmarking = octets[0] == 198 && (octets[1] & 0xfe) == 18;
            let is_reserved_or_this_net = octets[0] == 0 || octets[0] >= 240;

            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.is_documentation()
                || is_cgnat
                || is_ietf_protocol
                || is_benchmarking
                || is_reserved_or_this_net
            {
                return Err(DomainError::SsrfBlockedIp(ip));
            }
            Ok(())
        }
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return validate_public_egress_ip(IpAddr::V4(mapped_v4))
                    .map_err(|_| DomainError::SsrfBlockedIp(ip));
            }
            let seg = v6.segments();
            // Also block IPv4-compatible addresses (::a.b.c.d)
            if seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0
            {
                return Err(DomainError::SsrfBlockedIp(ip));
            }
            let is_unique_local = (seg[0] & 0xfe00) == 0xfc00;
            let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
            let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
            let is_documentation = seg[0] == 0x2001 && seg[1] == 0x0db8;
            let is_discard_only = seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0;
            // AWS/Cloud IPv6 metadata fd00:ec2::254 falls under fc00::/7 (unique local)
            if v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || is_unique_local
                || is_link_local
                || is_site_local
                || is_documentation
                || is_discard_only
            {
                return Err(DomainError::SsrfBlockedIp(ip));
            }
            Ok(())
        }
    }
}

// =============================================================================
// 4. FORMAL COMMERCE STATE MACHINES (OBJECTIVE 5 / DOCS 09)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckoutState {
    Open,
    Quoted,
    PaymentPending,
    RequiresAction,
    Completed,
    Expired,
    Cancelled,
}

impl CheckoutState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Quoted => "quoted",
            Self::PaymentPending => "payment_pending",
            Self::RequiresAction => "requires_action",
            Self::Completed => "completed",
            Self::Expired => "expired",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn transition_to(self, next: Self) -> Result<Self, DomainError> {
        use CheckoutState::*;
        let valid = matches!(
            (self, next),
            (Open, Quoted)
                | (Quoted, Quoted)
                | (Quoted, Open)
                | (Quoted, PaymentPending)
                | (PaymentPending, RequiresAction)
                | (RequiresAction, PaymentPending)
                | (PaymentPending, Completed)
                | (RequiresAction, Completed)
                | (PaymentPending, Quoted)
                | (RequiresAction, Quoted)
                | (Open | Quoted | PaymentPending | RequiresAction, Expired)
                | (Open | Quoted, Cancelled)
        );
        if valid {
            Ok(next)
        } else {
            Err(DomainError::InvalidStateTransition {
                machine: "CheckoutState",
                from: self.as_str(),
                to: next.as_str(),
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InventoryReservationState {
    Held,
    Committed,
    Released,
    Expired,
    Fulfilled,
}

impl InventoryReservationState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Held => "held",
            Self::Committed => "committed",
            Self::Released => "released",
            Self::Expired => "expired",
            Self::Fulfilled => "fulfilled",
        }
    }

    pub fn transition_to(self, next: Self) -> Result<Self, DomainError> {
        use InventoryReservationState::*;
        let valid = matches!(
            (self, next),
            (Held, Committed)
                | (Held, Released)
                | (Held, Expired)
                | (Committed, Fulfilled)
                | (Committed, Released)
        );
        if valid {
            Ok(next)
        } else {
            Err(DomainError::InvalidStateTransition {
                machine: "InventoryReservationState",
                from: self.as_str(),
                to: next.as_str(),
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PaymentIntentState {
    Created,
    RequiresAction,
    Processing,
    Authorized,
    PartiallyCaptured,
    Captured,
    Failed,
    Cancelled,
}

impl PaymentIntentState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::RequiresAction => "requires_action",
            Self::Processing => "processing",
            Self::Authorized => "authorized",
            Self::PartiallyCaptured => "partially_captured",
            Self::Captured => "captured",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn transition_to(self, next: Self) -> Result<Self, DomainError> {
        use PaymentIntentState::*;
        let valid = matches!(
            (self, next),
            (Created, RequiresAction | Processing | Cancelled)
                | (RequiresAction, Processing | Failed | Cancelled)
                | (Processing, Authorized | Captured | Failed)
                | (Failed, Processing | Cancelled)
                | (Authorized, PartiallyCaptured | Captured | Cancelled)
                | (PartiallyCaptured, PartiallyCaptured | Captured)
        );
        if valid {
            Ok(next)
        } else {
            Err(DomainError::InvalidStateTransition {
                machine: "PaymentIntentState",
                from: self.as_str(),
                to: next.as_str(),
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrderState {
    Draft,
    Placed,
    Confirmed,
    Completed,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrderFulfillmentStatus {
    Unfulfilled,
    PartiallyFulfilled,
    Fulfilled,
    Cancelled,
}

impl OrderFulfillmentStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unfulfilled => "unfulfilled",
            Self::PartiallyFulfilled => "partially_fulfilled",
            Self::Fulfilled => "fulfilled",
            Self::Cancelled => "cancelled",
        }
    }
}

impl OrderState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Placed => "placed",
            Self::Confirmed => "confirmed",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn transition_to(
        self,
        next: Self,
        fulfillment_status: OrderFulfillmentStatus,
    ) -> Result<Self, DomainError> {
        use OrderState::*;
        if next == Cancelled && fulfillment_status != OrderFulfillmentStatus::Unfulfilled {
            return Err(DomainError::OrderCancellationForbidden {
                fulfillment_status: fulfillment_status.as_str(),
            });
        }
        let valid = matches!(
            (self, next),
            (Draft, Placed | Cancelled)
                | (Placed, Confirmed | Cancelled)
                | (Confirmed, Completed | Cancelled)
        );
        if valid {
            Ok(next)
        } else {
            Err(DomainError::InvalidStateTransition {
                machine: "OrderState",
                from: self.as_str(),
                to: next.as_str(),
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RefundState {
    Requested,
    Approved,
    Processing,
    Succeeded,
    Failed,
    Cancelled,
}

impl RefundState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Approved => "approved",
            Self::Processing => "processing",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn transition_to(self, next: Self) -> Result<Self, DomainError> {
        use RefundState::*;
        let valid = matches!(
            (self, next),
            (Requested, Approved | Cancelled)
                | (Approved, Processing | Cancelled)
                | (Processing, Succeeded | Failed)
                | (Failed, Approved | Cancelled)
        );
        if valid {
            Ok(next)
        } else {
            Err(DomainError::InvalidStateTransition {
                machine: "RefundState",
                from: self.as_str(),
                to: next.as_str(),
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FulfillmentState {
    Pending,
    Allocated,
    Packed,
    Shipped,
    Delivered,
    Cancelled,
}

impl FulfillmentState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Allocated => "allocated",
            Self::Packed => "packed",
            Self::Shipped => "shipped",
            Self::Delivered => "delivered",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn transition_to(self, next: Self) -> Result<Self, DomainError> {
        use FulfillmentState::*;
        let valid = matches!(
            (self, next),
            (Pending, Allocated | Cancelled)
                | (Allocated, Packed | Cancelled)
                | (Packed, Shipped | Cancelled)
                | (Shipped, Delivered)
        );
        if valid {
            Ok(next)
        } else {
            Err(DomainError::InvalidStateTransition {
                machine: "FulfillmentState",
                from: self.as_str(),
                to: next.as_str(),
            })
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReturnState {
    Requested,
    Approved,
    InTransit,
    Received,
    Inspected,
    Completed,
    Rejected,
}

impl ReturnState {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Approved => "approved",
            Self::InTransit => "in_transit",
            Self::Received => "received",
            Self::Inspected => "inspected",
            Self::Completed => "completed",
            Self::Rejected => "rejected",
        }
    }

    pub fn transition_to(self, next: Self) -> Result<Self, DomainError> {
        use ReturnState::*;
        let valid = matches!(
            (self, next),
            (Requested, Approved | Rejected)
                | (Approved, InTransit | Received)
                | (InTransit, Received)
                | (Received, Inspected)
                | (Inspected, Completed)
        );
        if valid {
            Ok(next)
        } else {
            Err(DomainError::InvalidStateTransition {
                machine: "ReturnState",
                from: self.as_str(),
                to: next.as_str(),
            })
        }
    }
}

// =============================================================================
// 5. POSTGRESQL CONNECTION POOL, SAFE MIGRATION RUNNER & IDEMPOTENCY STORE
// =============================================================================

#[derive(Debug, Clone)]
pub struct DbPoolConfig {
    pub database_url: String,
    pub max_connections: u32,
    pub min_connections: u32,
    pub acquire_timeout_secs: u64,
    pub statement_timeout_ms: u64,
    pub lock_timeout_ms: u64,
}

impl DbPoolConfig {
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.database_url.trim().is_empty()
            || (!self.database_url.starts_with("postgres://")
                && !self.database_url.starts_with("postgresql://"))
        {
            return Err(DomainError::Validation {
                code: "INVALID_DATABASE_URL",
                message: "DATABASE_URL must start with postgres:// or postgresql://".to_string(),
            });
        }
        if self.max_connections == 0 || self.max_connections > 90 {
            return Err(DomainError::Validation {
                code: "INVALID_DB_POOL_SIZE",
                message: format!(
                    "max_connections ({}) must be between 1 and 90",
                    self.max_connections
                ),
            });
        }
        if self.min_connections > self.max_connections {
            return Err(DomainError::Validation {
                code: "INVALID_DB_POOL_BOUNDS",
                message: "min_connections cannot exceed max_connections".to_string(),
            });
        }
        if self.statement_timeout_ms < 100 || self.lock_timeout_ms < 50 {
            return Err(DomainError::Validation {
                code: "INVALID_DB_TIMEOUTS",
                message: "statement_timeout_ms (>=100) and lock_timeout_ms (>=50) required"
                    .to_string(),
            });
        }
        Ok(())
    }

    pub async fn connect_pool(&self) -> Result<PgPool, DomainError> {
        self.validate()?;
        let connect_opts = PgConnectOptions::from_str(&self.database_url).map_err(|e| {
            DomainError::Validation {
                code: "INVALID_DATABASE_URL",
                message: e.to_string(),
            }
        })?;
        let stmt_timeout = self.statement_timeout_ms;
        let lck_timeout = self.lock_timeout_ms;

        let pool = PgPoolOptions::new()
            .max_connections(self.max_connections)
            .min_connections(self.min_connections)
            .acquire_timeout(Duration::from_secs(self.acquire_timeout_secs))
            .test_before_acquire(false)
            .idle_timeout(Duration::from_secs(300))
            .max_lifetime(Duration::from_secs(1800))
            .after_connect(move |conn, _meta| {
                Box::pin(async move {
                    sqlx::query(&format!("SET statement_timeout = {stmt_timeout}"))
                        .execute(&mut *conn)
                        .await?;
                    sqlx::query(&format!("SET lock_timeout = {lck_timeout}"))
                        .execute(&mut *conn)
                        .await?;
                    Ok(())
                })
            })
            .connect_with(connect_opts)
            .await?;

        Ok(pool)
    }
}

pub const MIGRATION_0001_UP_SQL: &str =
    include_str!("../../../db/migrations/0001_initial_schema.up.sql");
pub const MIGRATION_0002_UP_SQL: &str =
    include_str!("../../../db/migrations/0002_phase1_operational_indexes.up.sql");
pub const MIGRATION_0003_UP_SQL: &str =
    include_str!("../../../db/migrations/0003_phase2_commerce_vertical_slice.up.sql");
pub const MIGRATION_0004_UP_SQL: &str =
    include_str!("../../../db/migrations/0004_phase3_advanced_pricing.up.sql");
pub const MIGRATION_0005_UP_SQL: &str =
    include_str!("../../../db/migrations/0005_phase3_advanced_shipping.up.sql");
pub const MIGRATION_0006_UP_SQL: &str =
    include_str!("../../../db/migrations/0006_phase3_advanced_tax.up.sql");
pub const MIGRATION_0007_UP_SQL: &str =
    include_str!("../../../db/migrations/0007_phase3_advanced_inventory.up.sql");
pub const MIGRATION_0008_UP_SQL: &str =
    include_str!("../../../db/migrations/0008_phase3_unified_commerce_calculation.up.sql");
pub const MIGRATION_0009_UP_SQL: &str =
    include_str!("../../../db/migrations/0009_phase4_admin_auth_mfa_bootstrap.up.sql");
pub const MIGRATION_0010_UP_SQL: &str =
    include_str!("../../../db/migrations/0010_phase4_themes_apps_webhooks.up.sql");
pub const MIGRATION_0011_UP_SQL: &str =
    include_str!("../../../db/migrations/0011_phase5_stripe_merchant_integration.up.sql");
pub const MIGRATION_0012_UP_SQL: &str =
    include_str!("../../../db/migrations/0012_phase5_global_iso4217_currencies.up.sql");
pub const MIGRATION_0013_UP_SQL: &str =
    include_str!("../../../db/migrations/0013_phase5_global_geography_market_access.up.sql");
pub const MIGRATION_0014_UP_SQL: &str =
    include_str!("../../../db/migrations/0014_phase5_global_tax_payment_architecture.up.sql");
pub const MIGRATION_0015_UP_SQL: &str =
    include_str!("../../../db/migrations/0015_phase5_global_privacy_data_governance.up.sql");
pub const MIGRATION_0016_UP_SQL: &str =
    include_str!("../../../db/migrations/0016_phase5_global_merchant_experience.up.sql");
pub const MIGRATION_0017_UP_SQL: &str =
    include_str!("../../../db/migrations/0017_phase5_global_fx_currency_conversion.up.sql");
pub const MIGRATION_0018_UP_SQL: &str =
    include_str!("../../../db/migrations/0018_phase5_global_readiness_evidence_ledger.up.sql");
pub const MIGRATION_0019_UP_SQL: &str =
    include_str!("../../../db/migrations/0019_phase5_transactional_email_and_onboarding.up.sql");
pub const MIGRATION_0020_UP_SQL: &str =
    include_str!("../../../db/migrations/0020_wave2_visual_theme_editor.up.sql");
pub const MIGRATION_0021_UP_SQL: &str =
    include_str!("../../../db/migrations/0021_wave2_inventory_routing.up.sql");
pub const MIGRATION_0022_UP_SQL: &str =
    include_str!("../../../db/migrations/0022_wave2_gift_cards_credit_bulk_jobs.up.sql");
pub const MIGRATION_0023_UP_SQL: &str =
    include_str!("../../../db/migrations/0023_wave2_analytics_and_extended_adapters.up.sql");
pub const MIGRATION_0024_UP_SQL: &str =
    include_str!("../../../db/migrations/0024_wave3_b2b_organizations_quotes.up.sql");
pub const MIGRATION_0025_UP_SQL: &str =
    include_str!("../../../db/migrations/0025_wave3_composite_products_bundles.up.sql");
pub const MIGRATION_0026_UP_SQL: &str =
    include_str!("../../../db/migrations/0026_wave3_wasm_policy_hooks.up.sql");
pub const MIGRATION_0027_UP_SQL: &str =
    include_str!("../../../db/migrations/0027_wave3_pos_channel.up.sql");
pub const MIGRATION_0028_UP_SQL: &str =
    include_str!("../../../db/migrations/0028_wave3_enterprise_sso_scim_einvoicing_siem.up.sql");

pub const LATEST_SCHEMA_VERSION: i64 = 28;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedMigration {
    pub version: i64,
    pub name: String,
    pub checksum_sha256: String,
}

/// Forward-only, non-destructive PostgreSQL migration runner.
///
/// Never runs `.down.sql` migrations on startup. Verifies SHA-256 checksums of already-applied
/// versions and applies unapplied migrations in ascending order.
pub struct MigrationRunner;

impl MigrationRunner {
    #[must_use]
    pub fn expected_migrations() -> Vec<(i64, &'static str, &'static str, String)> {
        vec![
            (
                1,
                "0001_initial_schema",
                MIGRATION_0001_UP_SQL,
                hex::encode(Sha256::digest(b"0001_initial_schema_v1")),
            ),
            (
                2,
                "0002_phase1_operational_indexes",
                MIGRATION_0002_UP_SQL,
                hex::encode(Sha256::digest(b"0002_phase1_operational_indexes_v1")),
            ),
            (
                3,
                "0003_phase2_commerce_vertical_slice",
                MIGRATION_0003_UP_SQL,
                hex::encode(Sha256::digest(b"0003_phase2_commerce_vertical_slice_v1")),
            ),
            (
                4,
                "0004_phase3_advanced_pricing",
                MIGRATION_0004_UP_SQL,
                hex::encode(Sha256::digest(b"0004_phase3_advanced_pricing_v1")),
            ),
            (
                5,
                "0005_phase3_advanced_shipping",
                MIGRATION_0005_UP_SQL,
                hex::encode(Sha256::digest(b"0005_phase3_advanced_shipping_v1")),
            ),
            (
                6,
                "0006_phase3_advanced_tax",
                MIGRATION_0006_UP_SQL,
                hex::encode(Sha256::digest(b"0006_phase3_advanced_tax_v1")),
            ),
            (
                7,
                "0007_phase3_advanced_inventory",
                MIGRATION_0007_UP_SQL,
                hex::encode(Sha256::digest(b"0007_phase3_advanced_inventory_v1")),
            ),
            (
                8,
                "0008_phase3_unified_commerce_calculation",
                MIGRATION_0008_UP_SQL,
                hex::encode(Sha256::digest(
                    b"0008_phase3_unified_commerce_calculation_v1",
                )),
            ),
            (
                9,
                "0009_phase4_admin_auth_mfa_bootstrap",
                MIGRATION_0009_UP_SQL,
                hex::encode(Sha256::digest(b"0009_phase4_admin_auth_mfa_bootstrap_v1")),
            ),
            (
                10,
                "0010_phase4_themes_apps_webhooks",
                MIGRATION_0010_UP_SQL,
                hex::encode(Sha256::digest(b"0010_phase4_themes_apps_webhooks_v1")),
            ),
            (
                11,
                "0011_phase5_stripe_merchant_integration",
                MIGRATION_0011_UP_SQL,
                hex::encode(Sha256::digest(
                    b"0011_phase5_stripe_merchant_integration_v1",
                )),
            ),
            (
                12,
                "0012_phase5_global_iso4217_currencies",
                MIGRATION_0012_UP_SQL,
                hex::encode(Sha256::digest(b"0012_phase5_global_iso4217_currencies_v1")),
            ),
            (
                13,
                "0013_phase5_global_geography_market_access",
                MIGRATION_0013_UP_SQL,
                hex::encode(Sha256::digest(
                    b"0013_phase5_global_geography_market_access_v1",
                )),
            ),
            (
                14,
                "0014_phase5_global_tax_payment_architecture",
                MIGRATION_0014_UP_SQL,
                hex::encode(Sha256::digest(
                    b"0014_phase5_global_tax_payment_architecture_v1",
                )),
            ),
            (
                15,
                "0015_phase5_global_privacy_data_governance",
                MIGRATION_0015_UP_SQL,
                hex::encode(Sha256::digest(
                    b"0015_phase5_global_privacy_data_governance_v1",
                )),
            ),
            (
                16,
                "0016_phase5_global_merchant_experience",
                MIGRATION_0016_UP_SQL,
                hex::encode(Sha256::digest(b"0016_phase5_global_merchant_experience_v1")),
            ),
            (
                17,
                "0017_phase5_global_fx_currency_conversion",
                MIGRATION_0017_UP_SQL,
                hex::encode(Sha256::digest(
                    b"0017_phase5_global_fx_currency_conversion_v1",
                )),
            ),
            (
                18,
                "0018_phase5_global_readiness_evidence_ledger",
                MIGRATION_0018_UP_SQL,
                hex::encode(Sha256::digest(
                    b"0018_phase5_global_readiness_evidence_ledger_v1",
                )),
            ),
            (
                19,
                "0019_phase5_transactional_email_and_onboarding",
                MIGRATION_0019_UP_SQL,
                hex::encode(Sha256::digest(
                    b"0019_phase5_transactional_email_and_onboarding_v1",
                )),
            ),
            (
                20,
                "0020_wave2_visual_theme_editor",
                MIGRATION_0020_UP_SQL,
                hex::encode(Sha256::digest(b"0020_wave2_visual_theme_editor_v1")),
            ),
            (
                21,
                "0021_wave2_inventory_routing",
                MIGRATION_0021_UP_SQL,
                hex::encode(Sha256::digest(b"0021_wave2_inventory_routing_v1")),
            ),
            (
                22,
                "0022_wave2_gift_cards_credit_bulk_jobs",
                MIGRATION_0022_UP_SQL,
                hex::encode(Sha256::digest(b"0022_wave2_gift_cards_credit_bulk_jobs_v1")),
            ),
            (
                23,
                "0023_wave2_analytics_and_extended_adapters",
                MIGRATION_0023_UP_SQL,
                hex::encode(Sha256::digest(
                    b"0023_wave2_analytics_and_extended_adapters_v1",
                )),
            ),
            (
                24,
                "0024_wave3_b2b_organizations_quotes",
                MIGRATION_0024_UP_SQL,
                hex::encode(Sha256::digest(b"0024_wave3_b2b_organizations_quotes_v1")),
            ),
            (
                25,
                "0025_wave3_composite_products_bundles",
                MIGRATION_0025_UP_SQL,
                hex::encode(Sha256::digest(b"0025_wave3_composite_products_bundles_v1")),
            ),
            (
                26,
                "0026_wave3_wasm_policy_hooks",
                MIGRATION_0026_UP_SQL,
                hex::encode(Sha256::digest(b"0026_wave3_wasm_policy_hooks_v1")),
            ),
            (
                27,
                "0027_wave3_pos_channel",
                MIGRATION_0027_UP_SQL,
                hex::encode(Sha256::digest(b"0027_wave3_pos_channel_v1")),
            ),
            (
                28,
                "0028_wave3_enterprise_sso_scim_einvoicing_siem",
                MIGRATION_0028_UP_SQL,
                hex::encode(Sha256::digest(
                    b"0028_wave3_enterprise_sso_scim_einvoicing_siem_v1",
                )),
            ),
        ]
    }

    /// Runs any pending forward migrations on `pool` safely, serialized across processes via
    /// a dedicated PostgreSQL advisory lock (`7391042026`).
    /// Supports both fresh installations (`v0 -> v1 -> v2`) and incremental upgrades (`v1 -> v2`).
    pub async fn run_pending_migrations(pool: &PgPool) -> Result<Vec<i64>, DomainError> {
        const MIGRATION_ADVISORY_LOCK_KEY: i64 = 7_391_042_026;
        let mut conn = pool.acquire().await?;
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(MIGRATION_ADVISORY_LOCK_KEY)
            .execute(&mut *conn)
            .await?;

        let result = Self::run_pending_migrations_locked(pool).await;

        let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(MIGRATION_ADVISORY_LOCK_KEY)
            .execute(&mut *conn)
            .await;

        result
    }

    async fn run_pending_migrations_locked(pool: &PgPool) -> Result<Vec<i64>, DomainError> {
        let has_schema_table: (bool,) = sqlx::query_as(
            r#"
            SELECT EXISTS (
                SELECT 1 FROM information_schema.tables
                 WHERE table_schema = 'public' AND table_name = 'schema_version'
            )
            "#,
        )
        .fetch_one(pool)
        .await?;

        let existing: Vec<(i64, String, String)> = if has_schema_table.0 {
            sqlx::query_as(
                "SELECT version, name, checksum_sha256 FROM schema_version ORDER BY version ASC",
            )
            .fetch_all(pool)
            .await?
        } else {
            Vec::new()
        };

        let mut applied_now = Vec::new();
        for (ver, name, sql, expected_checksum) in Self::expected_migrations() {
            if let Some((_, existing_name, existing_checksum)) =
                existing.iter().find(|(v, _, _)| *v == ver)
            {
                if existing_name != name || existing_checksum != &expected_checksum {
                    return Err(DomainError::Conflict {
                        code: "MIGRATION_CHECKSUM_MISMATCH",
                        message: format!(
                            "Applied migration v{ver} ({existing_name}) checksum {existing_checksum} != expected {expected_checksum}"
                        ),
                    });
                }
                continue;
            }

            sqlx::raw_sql(sql).execute(pool).await?;
            applied_now.push(ver);
        }

        Ok(applied_now)
    }

    pub async fn current_version(pool: &PgPool) -> Result<i64, DomainError> {
        let has_schema_table: (bool,) = sqlx::query_as(
            r#"
            SELECT EXISTS (
                SELECT 1 FROM information_schema.tables
                 WHERE table_schema = 'public' AND table_name = 'schema_version'
            )
            "#,
        )
        .fetch_one(pool)
        .await?;
        if !has_schema_table.0 {
            return Ok(0);
        }
        let row: Option<(Option<i64>,)> = sqlx::query_as("SELECT MAX(version) FROM schema_version")
            .fetch_optional(pool)
            .await?;
        Ok(row.and_then(|r| r.0).unwrap_or(0))
    }
}

/// Verified PostgreSQL connection identity for production runtime services (`ferqora-api`, `ferqora-worker`).
/// Contains zero credentials or connection strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRuntimeDbIdentity {
    pub current_user: String,
    pub is_superuser: bool,
    pub has_runtime_role: bool,
    pub has_owner_projection_role: bool,
    pub can_write_owner_approvals: bool,
    pub can_write_schema_version: bool,
    pub owns_governance_tables: bool,
}

/// Independently verifies that a production runtime service (`ferqora-api` or `ferqora-worker`)
/// is connected to PostgreSQL as a least-privilege non-superuser runtime account before serving
/// traffic or processing jobs (P5-12G-01-R2 Section 2).
///
/// Fails closed if the connected identity:
/// - is a PostgreSQL superuser (`rolsuper = true`),
/// - owns `owner_approval_records` or `schema_version` (migration / table-owner account),
/// - is NOT a member of `ferqora_runtime_role`,
/// - IS a member of `ferqora_owner_projection_role`, or
/// - holds any write privilege (`INSERT`/`UPDATE`/`DELETE`/`TRUNCATE`) on
///   `owner_approval_records` or `schema_version`.
pub async fn verify_production_runtime_db_identity(
    pool: &PgPool,
) -> Result<VerifiedRuntimeDbIdentity, DomainError> {
    type IdentityRow = (String, bool, bool, bool, bool, bool, bool, bool);
    let (
        current_user,
        is_superuser,
        has_runtime_role,
        has_owner_projection_role,
        can_write_owner_approvals,
        can_write_schema_version,
        owns_owner_approvals,
        owns_schema_version,
    ): IdentityRow = sqlx::query_as(
        r#"
        SELECT
            current_user::text,
            r.rolsuper,
            CASE
                WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_runtime_role')
                THEN pg_has_role(current_user, 'ferqora_runtime_role', 'MEMBER')
                ELSE false
            END AS has_runtime_role,
            CASE
                WHEN EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ferqora_owner_projection_role')
                THEN pg_has_role(current_user, 'ferqora_owner_projection_role', 'MEMBER')
                ELSE false
            END AS has_owner_projection_role,
            (
                has_table_privilege(current_user, 'public.owner_approval_records', 'INSERT')
                OR has_table_privilege(current_user, 'public.owner_approval_records', 'UPDATE')
                OR has_table_privilege(current_user, 'public.owner_approval_records', 'DELETE')
                OR has_table_privilege(current_user, 'public.owner_approval_records', 'TRUNCATE')
            ) AS can_write_owner_approvals,
            (
                has_table_privilege(current_user, 'public.schema_version', 'INSERT')
                OR has_table_privilege(current_user, 'public.schema_version', 'UPDATE')
                OR has_table_privilege(current_user, 'public.schema_version', 'DELETE')
                OR has_table_privilege(current_user, 'public.schema_version', 'TRUNCATE')
            ) AS can_write_schema_version,
            COALESCE((
                SELECT c.relowner = r.oid
                  FROM pg_class c
                  JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = 'public' AND c.relname = 'owner_approval_records'
            ), false) AS owns_owner_approvals,
            COALESCE((
                SELECT c.relowner = r.oid
                  FROM pg_class c
                  JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = 'public' AND c.relname = 'schema_version'
            ), false) AS owns_schema_version
          FROM pg_roles r
         WHERE r.rolname = current_user
        "#,
    )
    .fetch_one(pool)
    .await?;

    let owns_governance_tables = owns_owner_approvals || owns_schema_version;

    if is_superuser {
        return Err(DomainError::Forbidden {
            code: "PRODUCTION_DB_SUPERUSER_FORBIDDEN",
            message: format!(
                "Production runtime database role '{current_user}' must not be a PostgreSQL superuser; configure dedicated least-privilege POSTGRES_RUNTIME_USER/POSTGRES_RUNTIME_PASSWORD"
            ),
        });
    }
    if owns_governance_tables {
        return Err(DomainError::Forbidden {
            code: "PRODUCTION_DB_TABLE_OWNER_FORBIDDEN",
            message: format!(
                "Production runtime database role '{current_user}' must not own governance tables (owner_approval_records / schema_version); use dedicated least-privilege runtime role"
            ),
        });
    }
    if !has_runtime_role {
        return Err(DomainError::Forbidden {
            code: "PRODUCTION_DB_MISSING_RUNTIME_ROLE",
            message: format!(
                "Production runtime database role '{current_user}' is not a member of ferqora_runtime_role; run 'ferqora migrate' with POSTGRES_RUNTIME_USER and POSTGRES_RUNTIME_PASSWORD"
            ),
        });
    }
    if has_owner_projection_role {
        return Err(DomainError::Forbidden {
            code: "PRODUCTION_DB_PROJECTION_ROLE_FORBIDDEN",
            message: format!(
                "Production runtime database role '{current_user}' must not be a member of ferqora_owner_projection_role"
            ),
        });
    }
    if can_write_owner_approvals {
        return Err(DomainError::Forbidden {
            code: "PRODUCTION_DB_APPROVAL_WRITE_PRIVILEGE_FORBIDDEN",
            message: format!(
                "Production runtime database role '{current_user}' must not hold write privileges on owner_approval_records"
            ),
        });
    }
    if can_write_schema_version {
        return Err(DomainError::Forbidden {
            code: "PRODUCTION_DB_SCHEMA_WRITE_PRIVILEGE_FORBIDDEN",
            message: format!(
                "Production runtime database role '{current_user}' must not hold write privileges on schema_version"
            ),
        });
    }

    Ok(VerifiedRuntimeDbIdentity {
        current_user,
        is_superuser,
        has_runtime_role,
        has_owner_projection_role,
        can_write_owner_approvals,
        can_write_schema_version,
        owns_governance_tables,
    })
}

/// Outcome of checking an `Idempotency-Key` inside a PostgreSQL transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyOutcome {
    /// First time seeing this key; caller owns the row lock and should execute the business mutation.
    AcquiredFresh,
    /// Key was already completed with an identical request payload hash; caller should replay the stored response.
    Replay {
        status_code: u16,
        response_json: serde_json::Value,
    },
}

pub struct PgIdempotencyStore;

impl PgIdempotencyStore {
    pub fn validate_key(key: &str) -> Result<(), DomainError> {
        let len = key.trim().len();
        if !(8..=255).contains(&len) {
            return Err(DomainError::Validation {
                code: "INVALID_IDEMPOTENCY_KEY",
                message: "Idempotency-Key must be between 8 and 255 characters".to_string(),
            });
        }
        Ok(())
    }

    pub async fn acquire_or_replay(
        tx: &mut Transaction<'_, Postgres>,
        store_id: StoreId,
        principal_scope: &str,
        route: &str,
        key: &str,
        request_payload_bytes: &[u8],
    ) -> Result<IdempotencyOutcome, DomainError> {
        Self::validate_key(key)?;
        let req_hash = hex::encode(Sha256::digest(request_payload_bytes));

        sqlx::query(
            r#"
            INSERT INTO idempotency_keys (
                store_id, principal_scope, route, key, request_sha256, status, expires_at
            ) VALUES ($1, $2, $3, $4, $5, 'in_progress', now() + interval '24 hours')
            ON CONFLICT (store_id, principal_scope, route, key) DO NOTHING
            "#,
        )
        .bind(store_id.as_uuid())
        .bind(principal_scope)
        .bind(route)
        .bind(key)
        .bind(&req_hash)
        .execute(&mut **tx)
        .await?;

        let existing: (String, String, Option<i32>, Option<serde_json::Value>) = sqlx::query_as(
            r#"
            SELECT request_sha256, status, result_status, result_json
              FROM idempotency_keys
             WHERE store_id = $1 AND principal_scope = $2 AND route = $3 AND key = $4
             FOR UPDATE
            "#,
        )
        .bind(store_id.as_uuid())
        .bind(principal_scope)
        .bind(route)
        .bind(key)
        .fetch_one(&mut **tx)
        .await?;

        if existing.0 != req_hash {
            return Err(DomainError::Conflict {
                code: "IDEMPOTENCY_PAYLOAD_MISMATCH",
                message: "Idempotency-Key reused with different request payload".to_string(),
            });
        }

        if existing.1 == "completed" {
            let status_code = u16::try_from(existing.2.unwrap_or(200)).unwrap_or(200);
            let response_json = existing.3.unwrap_or_else(|| serde_json::json!({}));
            return Ok(IdempotencyOutcome::Replay {
                status_code,
                response_json,
            });
        }

        Ok(IdempotencyOutcome::AcquiredFresh)
    }

    pub async fn complete(
        tx: &mut Transaction<'_, Postgres>,
        store_id: StoreId,
        principal_scope: &str,
        route: &str,
        key: &str,
        status_code: u16,
        response_json: &serde_json::Value,
    ) -> Result<(), DomainError> {
        sqlx::query(
            r#"
            UPDATE idempotency_keys
               SET status = 'completed',
                   result_status = $1,
                   result_json = $2
             WHERE store_id = $3 AND principal_scope = $4 AND route = $5 AND key = $6
            "#,
        )
        .bind(i32::from(status_code))
        .bind(response_json)
        .bind(store_id.as_uuid())
        .bind(principal_scope)
        .bind(route)
        .bind(key)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn money_arithmetic_and_allocation_zero_penny_drift() {
        assert_eq!(CurrencyCode::VND.minor_units(), 0);
        assert_eq!(CurrencyCode::USD.minor_units(), 2);
        assert_eq!(CurrencyCode::KWD.minor_units(), 3);

        let usd_100 = Money::new(100, CurrencyCode::USD).unwrap();
        let eur_100 = Money::new(100, CurrencyCode::EUR).unwrap();
        assert_eq!(
            usd_100.checked_add(eur_100),
            Err(DomainError::CurrencyMismatch {
                expected: CurrencyCode::USD,
                actual: CurrencyCode::EUR
            })
        );

        let parts = usd_100.allocate_pro_rata(&[1, 1, 1]).unwrap();
        let amounts: Vec<i64> = parts.iter().map(|m| m.amount_minor()).collect();
        assert_eq!(amounts, vec![34, 33, 33]);
        assert_eq!(amounts.iter().sum::<i64>(), 100);

        let taxable = Money::new(16_200, CurrencyCode::USD).unwrap();
        let tax = taxable.apply_bps_half_up(888).unwrap();
        assert_eq!(tax.amount_minor(), 1439);
    }

    #[test]
    fn state_machines_enforce_guards_and_forbid_invalid_transitions() {
        let mut co = CheckoutState::Open;
        co = co.transition_to(CheckoutState::Quoted).unwrap();
        co = co.transition_to(CheckoutState::PaymentPending).unwrap();
        co = co.transition_to(CheckoutState::RequiresAction).unwrap();
        co = co.transition_to(CheckoutState::Completed).unwrap();
        assert!(co.transition_to(CheckoutState::Cancelled).is_err());

        let mut res = InventoryReservationState::Held;
        res = res
            .transition_to(InventoryReservationState::Committed)
            .unwrap();
        assert!(res
            .transition_to(InventoryReservationState::Expired)
            .is_err());
        res = res
            .transition_to(InventoryReservationState::Fulfilled)
            .unwrap();
        assert_eq!(res, InventoryReservationState::Fulfilled);

        let ord = OrderState::Confirmed;
        assert!(ord
            .transition_to(OrderState::Cancelled, OrderFulfillmentStatus::Unfulfilled)
            .is_ok());
        assert_eq!(
            ord.transition_to(
                OrderState::Cancelled,
                OrderFulfillmentStatus::PartiallyFulfilled
            ),
            Err(DomainError::OrderCancellationForbidden {
                fulfillment_status: "partially_fulfilled"
            })
        );

        let mut rf = RefundState::Requested;
        rf = rf.transition_to(RefundState::Approved).unwrap();
        rf = rf.transition_to(RefundState::Processing).unwrap();
        rf = rf.transition_to(RefundState::Succeeded).unwrap();
        assert!(rf.transition_to(RefundState::Cancelled).is_err());

        let mut ff = FulfillmentState::Pending;
        ff = ff.transition_to(FulfillmentState::Allocated).unwrap();
        ff = ff.transition_to(FulfillmentState::Packed).unwrap();
        ff = ff.transition_to(FulfillmentState::Shipped).unwrap();
        assert!(ff.transition_to(FulfillmentState::Cancelled).is_err());

        let mut rma = ReturnState::Requested;
        rma = rma.transition_to(ReturnState::Approved).unwrap();
        rma = rma.transition_to(ReturnState::InTransit).unwrap();
        rma = rma.transition_to(ReturnState::Received).unwrap();
        rma = rma.transition_to(ReturnState::Inspected).unwrap();
        rma = rma.transition_to(ReturnState::Completed).unwrap();
        assert_eq!(rma, ReturnState::Completed);
    }

    #[test]
    fn webhook_signature_and_ssrf_guards_work() {
        let secret = b"whsec_test_secret_key_for_ferqora";
        let body = br#"{"id":"evt_01","type":"order.placed.v1"}"#;
        let sig = sign_webhook_payload(secret, 1_700_000_000, body);
        assert!(
            verify_webhook_signature(secret, 1_700_000_000, 1_700_000_120, 300, body, &sig).is_ok()
        );
        assert_eq!(
            verify_webhook_signature(secret, 1_700_000_000, 1_700_000_500, 300, body, &sig),
            Err(DomainError::WebhookTimestampExpired)
        );
        assert_eq!(
            verify_webhook_signature(secret, 1_700_000_000, 1_700_000_120, 300, b"tampered", &sig),
            Err(DomainError::WebhookSignatureInvalid)
        );

        assert!(validate_public_egress_ip("127.0.0.1".parse().unwrap()).is_err());
        assert!(validate_public_egress_ip("10.0.0.42".parse().unwrap()).is_err());
        assert!(validate_public_egress_ip("169.254.169.254".parse().unwrap()).is_err());
        assert!(validate_public_egress_ip("::1".parse().unwrap()).is_err());
        assert!(validate_public_egress_ip("93.184.216.34".parse().unwrap()).is_ok());
    }

    #[test]
    fn strongly_typed_ids_and_pagination_limits_validated() {
        let store_id = StoreId::new();
        let parsed: StoreId = store_id.to_string().parse().unwrap();
        assert_eq!(store_id, parsed);

        assert_eq!(PaginationLimit::new(None).unwrap().get(), 20);
        assert_eq!(PaginationLimit::new(Some(100)).unwrap().get(), 100);
        assert!(PaginationLimit::new(Some(0)).is_err());
        assert!(PaginationLimit::new(Some(101)).is_err());
    }
}
