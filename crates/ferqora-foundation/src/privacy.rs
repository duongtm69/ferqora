//! Global Privacy Classification, DSAR State Machine, Retention, Consent & Cross-Border Governance (`L0`).
//!
//! Pure, zero-PII domain primitives shared across `ferqora-customer`, `ferqora-api`, and `ferqora-worker`.
//! This module implements technical privacy engineering controls only — it is NOT legal compliance certification.

use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::DomainError;

pub const PRIVACY_POLICY_VERSION: &str = "privacy-governance-v1";

// =============================================================================
// 1. DATA CLASSIFICATION & GLOBAL INVENTORY METADATA (ZERO PII)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyDataCategory {
    Public,
    Internal,
    Personal,
    SensitivePersonal,
    FinancialAccounting,
    AuthSecuritySecret,
    OperationalTelemetry,
}

impl PrivacyDataCategory {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Internal => "internal",
            Self::Personal => "personal",
            Self::SensitivePersonal => "sensitive_personal",
            Self::FinancialAccounting => "financial_accounting",
            Self::AuthSecuritySecret => "auth_security_secret",
            Self::OperationalTelemetry => "operational_telemetry",
        }
    }
}

impl FromStr for PrivacyDataCategory {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "public" => Ok(Self::Public),
            "internal" => Ok(Self::Internal),
            "personal" => Ok(Self::Personal),
            "sensitive_personal" => Ok(Self::SensitivePersonal),
            "financial_accounting" => Ok(Self::FinancialAccounting),
            "auth_security_secret" => Ok(Self::AuthSecuritySecret),
            "operational_telemetry" => Ok(Self::OperationalTelemetry),
            other => Err(DomainError::Validation {
                code: "INVALID_PRIVACY_DATA_CATEGORY",
                message: format!("Unsupported privacy data category '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataSubjectType {
    Customer,
    GuestOrderSubject,
    StaffUser,
    MerchantBusiness,
    None,
}

impl DataSubjectType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Customer => "customer",
            Self::GuestOrderSubject => "guest_order_subject",
            Self::StaffUser => "staff_user",
            Self::MerchantBusiness => "merchant_business",
            Self::None => "none",
        }
    }
}

impl FromStr for DataSubjectType {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "customer" => Ok(Self::Customer),
            "guest_order_subject" => Ok(Self::GuestOrderSubject),
            "staff_user" => Ok(Self::StaffUser),
            "merchant_business" => Ok(Self::MerchantBusiness),
            "none" => Ok(Self::None),
            other => Err(DomainError::Validation {
                code: "INVALID_DATA_SUBJECT_TYPE",
                message: format!("Unsupported data subject type '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TenantOwnership {
    Platform,
    Merchant,
    SharedBoundary,
    ExternalProvider,
}

impl TenantOwnership {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Platform => "platform",
            Self::Merchant => "merchant",
            Self::SharedBoundary => "shared_boundary",
            Self::ExternalProvider => "external_provider",
        }
    }
}

impl FromStr for TenantOwnership {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "platform" => Ok(Self::Platform),
            "merchant" => Ok(Self::Merchant),
            "shared_boundary" => Ok(Self::SharedBoundary),
            "external_provider" => Ok(Self::ExternalProvider),
            other => Err(DomainError::Validation {
                code: "INVALID_TENANT_OWNERSHIP",
                message: format!("Unsupported tenant ownership '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeletionPolicy {
    HardDelete,
    AnonymizeInPlace,
    RetainFinancialImmutable,
    RevokeAndPurge,
    ExternalManualFollowup,
    NotImplemented,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct PrivacyFieldClassification {
    pub table_name: &'static str,
    pub fields: &'static [&'static str],
    pub category: PrivacyDataCategory,
    pub subject_type: DataSubjectType,
    pub tenant_ownership: TenantOwnership,
    pub processing_purpose: &'static str,
    pub data_source: &'static str,
    pub encrypted_at_rest: bool,
    pub logged_or_replicated: &'static str,
    pub retention_policy_ref: &'static str,
    pub region_classification: &'static str,
    pub export_eligible: bool,
    pub deletion_policy: DeletionPolicy,
    pub legal_hold_capable: bool,
    pub implemented_in_schema_v15: bool,
}

/// Complete, zero-PII classification catalog covering personal, sensitive, financial, secret,
/// telemetry, and explicitly unimplemented surfaces across FERQORA schema v15.
pub const GLOBAL_DATA_INVENTORY: &[PrivacyFieldClassification] = &[
    PrivacyFieldClassification {
        table_name: "customers",
        fields: &["email", "first_name", "last_name", "phone", "locale"],
        category: PrivacyDataCategory::Personal,
        subject_type: DataSubjectType::Customer,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "storefront_customer_account_and_order_fulfillment",
        data_source: "customer_direct_submission",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_and_dsar_export",
        retention_policy_ref: "merchant_configured_customer_retention",
        region_classification: "not_assessed",
        export_eligible: true,
        deletion_policy: DeletionPolicy::AnonymizeInPlace,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "customers",
        fields: &["password_hash"],
        category: PrivacyDataCategory::AuthSecuritySecret,
        subject_type: DataSubjectType::Customer,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "customer_authentication_verification",
        data_source: "customer_direct_submission",
        encrypted_at_rest: true,
        logged_or_replicated: "never_logged_excluded_from_export",
        retention_policy_ref: "cleared_on_erasure",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RevokeAndPurge,
        legal_hold_capable: false,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "customer_addresses",
        fields: &[
            "recipient_name",
            "company",
            "line1",
            "line2",
            "dependent_locality",
            "city",
            "subdivision_code",
            "postal_code",
            "country_code",
            "phone",
            "phone_normalized",
            "delivery_instructions",
            "raw_address_json",
        ],
        category: PrivacyDataCategory::Personal,
        subject_type: DataSubjectType::Customer,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "shipping_and_billing_address_book",
        data_source: "customer_direct_submission",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_and_dsar_export",
        retention_policy_ref: "merchant_configured_customer_retention",
        region_classification: "not_assessed",
        export_eligible: true,
        deletion_policy: DeletionPolicy::HardDelete,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "customer_consents",
        fields: &[
            "consent_type",
            "granted",
            "lawful_basis",
            "communication_class",
            "status",
            "policy_version",
            "ip_hash",
            "recorded_at",
            "withdrawn_at",
        ],
        category: PrivacyDataCategory::Personal,
        subject_type: DataSubjectType::Customer,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "consent_and_communication_preference_proof",
        data_source: "customer_direct_submission",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_and_dsar_export",
        retention_policy_ref: "merchant_configured_consent_audit_retention",
        region_classification: "not_assessed",
        export_eligible: true,
        deletion_policy: DeletionPolicy::RetainFinancialImmutable,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "carts",
        fields: &[
            "customer_id",
            "destination_country_code",
            "destination_subdivision_code",
        ],
        category: PrivacyDataCategory::Personal,
        subject_type: DataSubjectType::Customer,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "shopping_cart_and_market_eligibility",
        data_source: "storefront_session",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups",
        retention_policy_ref: "merchant_configured_cart_expiry",
        region_classification: "not_assessed",
        export_eligible: true,
        deletion_policy: DeletionPolicy::AnonymizeInPlace,
        legal_hold_capable: false,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "carts",
        fields: &["access_token_sha256"],
        category: PrivacyDataCategory::AuthSecuritySecret,
        subject_type: DataSubjectType::Customer,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "cart_bearer_token_hash",
        data_source: "system_generated",
        encrypted_at_rest: true,
        logged_or_replicated: "never_logged_excluded_from_export",
        retention_policy_ref: "cart_expiry",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RevokeAndPurge,
        legal_hold_capable: false,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "checkout_sessions",
        fields: &[
            "customer_email",
            "shipping_address_json",
            "billing_address_json",
        ],
        category: PrivacyDataCategory::Personal,
        subject_type: DataSubjectType::GuestOrderSubject,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "checkout_quote_and_order_confirmation",
        data_source: "customer_direct_submission",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_and_dsar_export",
        retention_policy_ref: "merchant_configured_checkout_retention",
        region_classification: "not_assessed",
        export_eligible: true,
        deletion_policy: DeletionPolicy::AnonymizeInPlace,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "orders",
        fields: &["customer_email"],
        category: PrivacyDataCategory::Personal,
        subject_type: DataSubjectType::GuestOrderSubject,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "order_receipt_and_fulfillment_contact",
        data_source: "checkout_confirmation",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_and_dsar_export",
        retention_policy_ref: "merchant_configured_order_pii_retention",
        region_classification: "not_assessed",
        export_eligible: true,
        deletion_policy: DeletionPolicy::AnonymizeInPlace,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "orders",
        fields: &[
            "order_number",
            "currency",
            "presentment_currency",
            "settlement_currency",
            "subtotal_minor",
            "discount_minor",
            "shipping_minor",
            "tax_minor",
            "total_minor",
            "tax_snapshot_json",
        ],
        category: PrivacyDataCategory::FinancialAccounting,
        subject_type: DataSubjectType::Customer,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "immutable_financial_and_tax_accounting_ledger",
        data_source: "checkout_confirmation",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_and_dsar_export",
        retention_policy_ref: "jurisdiction_accounting_retention_pending_counsel",
        region_classification: "not_assessed",
        export_eligible: true,
        deletion_policy: DeletionPolicy::RetainFinancialImmutable,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "orders",
        fields: &["guest_lookup_token_sha256"],
        category: PrivacyDataCategory::AuthSecuritySecret,
        subject_type: DataSubjectType::GuestOrderSubject,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "guest_order_status_lookup_token",
        data_source: "system_generated",
        encrypted_at_rest: true,
        logged_or_replicated: "never_logged_excluded_from_export",
        retention_policy_ref: "cleared_on_erasure",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RevokeAndPurge,
        legal_hold_capable: false,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "order_addresses",
        fields: &[
            "recipient_name",
            "company",
            "line1",
            "line2",
            "dependent_locality",
            "city",
            "postal_code",
            "phone",
            "phone_normalized",
            "delivery_instructions",
            "raw_address_json",
        ],
        category: PrivacyDataCategory::Personal,
        subject_type: DataSubjectType::GuestOrderSubject,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "order_shipping_and_billing_snapshot",
        data_source: "checkout_confirmation",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_and_dsar_export",
        retention_policy_ref: "merchant_configured_order_pii_retention",
        region_classification: "not_assessed",
        export_eligible: true,
        deletion_policy: DeletionPolicy::AnonymizeInPlace,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "order_shipping_lines",
        fields: &["destination_snapshot"],
        category: PrivacyDataCategory::Personal,
        subject_type: DataSubjectType::GuestOrderSubject,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "shipping_rate_destination_snapshot",
        data_source: "checkout_confirmation",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_and_dsar_export",
        retention_policy_ref: "merchant_configured_order_pii_retention",
        region_classification: "not_assessed",
        export_eligible: true,
        deletion_policy: DeletionPolicy::AnonymizeInPlace,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "coupon_redemptions",
        fields: &["customer_id", "customer_email"],
        category: PrivacyDataCategory::Personal,
        subject_type: DataSubjectType::Customer,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "promotion_usage_enforcement",
        data_source: "checkout_confirmation",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups",
        retention_policy_ref: "merchant_configured_order_pii_retention",
        region_classification: "not_assessed",
        export_eligible: true,
        deletion_policy: DeletionPolicy::AnonymizeInPlace,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "tax_exemptions",
        fields: &[
            "customer_id",
            "customer_email",
            "certificate_reference",
            "tax_identifier_sha256",
        ],
        category: PrivacyDataCategory::SensitivePersonal,
        subject_type: DataSubjectType::Customer,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "tax_exemption_verification",
        data_source: "customer_or_merchant_submission",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_and_dsar_export",
        retention_policy_ref: "jurisdiction_tax_retention_pending_counsel",
        region_classification: "not_assessed",
        export_eligible: true,
        deletion_policy: DeletionPolicy::AnonymizeInPlace,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "payment_intents",
        fields: &[
            "provider",
            "provider_intent_ref",
            "currency",
            "amount_minor",
            "status",
            "presentment_currency",
            "settlement_currency",
        ],
        category: PrivacyDataCategory::FinancialAccounting,
        subject_type: DataSubjectType::Customer,
        tenant_ownership: TenantOwnership::SharedBoundary,
        processing_purpose: "payment_authorization_and_reconciliation",
        data_source: "payment_provider_adapter",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_and_external_payment_provider",
        retention_policy_ref: "jurisdiction_accounting_retention_pending_counsel",
        region_classification: "not_assessed",
        export_eligible: true,
        deletion_policy: DeletionPolicy::ExternalManualFollowup,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "payment_refunds",
        fields: &[
            "amount_minor",
            "tax_refund_minor",
            "credit_note_ref",
            "reason",
            "status",
        ],
        category: PrivacyDataCategory::FinancialAccounting,
        subject_type: DataSubjectType::Customer,
        tenant_ownership: TenantOwnership::SharedBoundary,
        processing_purpose: "refund_accounting_and_credit_notes",
        data_source: "merchant_or_provider_reconciliation",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_and_external_payment_provider",
        retention_policy_ref: "jurisdiction_accounting_retention_pending_counsel",
        region_classification: "not_assessed",
        export_eligible: true,
        deletion_policy: DeletionPolicy::RetainFinancialImmutable,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "users",
        fields: &["email", "full_name"],
        category: PrivacyDataCategory::Personal,
        subject_type: DataSubjectType::StaffUser,
        tenant_ownership: TenantOwnership::Platform,
        processing_purpose: "merchant_staff_and_platform_admin_identity",
        data_source: "admin_bootstrap_or_staff_invite",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups",
        retention_policy_ref: "platform_staff_account_retention",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::AnonymizeInPlace,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "users",
        fields: &["password_hash"],
        category: PrivacyDataCategory::AuthSecuritySecret,
        subject_type: DataSubjectType::StaffUser,
        tenant_ownership: TenantOwnership::Platform,
        processing_purpose: "staff_authentication_argon2id_hash",
        data_source: "staff_direct_submission",
        encrypted_at_rest: true,
        logged_or_replicated: "never_logged_excluded_from_export",
        retention_policy_ref: "cleared_on_staff_offboarding",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RevokeAndPurge,
        legal_hold_capable: false,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "sessions",
        fields: &["token_sha256", "csrf_token_sha256", "ip_inet", "user_agent"],
        category: PrivacyDataCategory::AuthSecuritySecret,
        subject_type: DataSubjectType::StaffUser,
        tenant_ownership: TenantOwnership::Platform,
        processing_purpose: "admin_session_and_csrf_enforcement",
        data_source: "authentication_runtime",
        encrypted_at_rest: true,
        logged_or_replicated: "never_logged_excluded_from_export",
        retention_policy_ref: "session_expiry",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RevokeAndPurge,
        legal_hold_capable: false,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "mfa_factors",
        fields: &["secret_ciphertext"],
        category: PrivacyDataCategory::AuthSecuritySecret,
        subject_type: DataSubjectType::StaffUser,
        tenant_ownership: TenantOwnership::Platform,
        processing_purpose: "totp_mfa_verification",
        data_source: "staff_mfa_enrollment",
        encrypted_at_rest: true,
        logged_or_replicated: "never_logged_excluded_from_export",
        retention_policy_ref: "revoked_on_staff_offboarding",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RevokeAndPurge,
        legal_hold_capable: false,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "mfa_recovery_codes",
        fields: &["code_sha256"],
        category: PrivacyDataCategory::AuthSecuritySecret,
        subject_type: DataSubjectType::StaffUser,
        tenant_ownership: TenantOwnership::Platform,
        processing_purpose: "mfa_account_recovery",
        data_source: "system_generated",
        encrypted_at_rest: true,
        logged_or_replicated: "never_logged_excluded_from_export",
        retention_policy_ref: "revoked_on_staff_offboarding",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RevokeAndPurge,
        legal_hold_capable: false,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "store_stripe_configs",
        fields: &[
            "secret_key_ciphertext",
            "webhook_secret_ciphertext",
            "previous_webhook_secret_ciphertext",
        ],
        category: PrivacyDataCategory::AuthSecuritySecret,
        subject_type: DataSubjectType::MerchantBusiness,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "merchant_stripe_integration_credentials",
        data_source: "merchant_admin_configuration",
        encrypted_at_rest: true,
        logged_or_replicated: "never_logged_excluded_from_export",
        retention_policy_ref: "revoked_on_merchant_disconnect",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RevokeAndPurge,
        legal_hold_capable: false,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "tax_provider_configs",
        fields: &["encrypted_credentials_b64"],
        category: PrivacyDataCategory::AuthSecuritySecret,
        subject_type: DataSubjectType::MerchantBusiness,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "merchant_tax_provider_credentials",
        data_source: "merchant_admin_configuration",
        encrypted_at_rest: true,
        logged_or_replicated: "never_logged_excluded_from_export",
        retention_policy_ref: "revoked_on_provider_disconnect",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RevokeAndPurge,
        legal_hold_capable: false,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "payment_provider_configs",
        fields: &["encrypted_credentials_b64"],
        category: PrivacyDataCategory::AuthSecuritySecret,
        subject_type: DataSubjectType::MerchantBusiness,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "merchant_payment_provider_credentials",
        data_source: "merchant_admin_configuration",
        encrypted_at_rest: true,
        logged_or_replicated: "never_logged_excluded_from_export",
        retention_policy_ref: "revoked_on_provider_disconnect",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RevokeAndPurge,
        legal_hold_capable: false,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "outbox_events",
        fields: &["payload", "correlation_id"],
        category: PrivacyDataCategory::OperationalTelemetry,
        subject_type: DataSubjectType::None,
        tenant_ownership: TenantOwnership::Platform,
        processing_purpose: "transactional_async_event_delivery",
        data_source: "domain_event_emission",
        encrypted_at_rest: false,
        logged_or_replicated: "worker_and_webhook_dispatch_subject_to_tombstone_guard",
        retention_policy_ref: "platform_operational_queue_retention",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::HardDelete,
        legal_hold_capable: false,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "audit_events",
        fields: &["actor_id", "ip_hash", "metadata"],
        category: PrivacyDataCategory::OperationalTelemetry,
        subject_type: DataSubjectType::StaffUser,
        tenant_ownership: TenantOwnership::Platform,
        processing_purpose: "security_and_governance_audit_trail",
        data_source: "platform_runtime",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_data_minimized_no_secrets",
        retention_policy_ref: "platform_security_audit_retention",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RetainFinancialImmutable,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "privacy_export_artifacts",
        fields: &[
            "payload_ciphertext",
            "download_token_sha256",
            "manifest_json",
        ],
        category: PrivacyDataCategory::SensitivePersonal,
        subject_type: DataSubjectType::Customer,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "time_limited_dsar_portability_download",
        data_source: "dsar_export_generator",
        encrypted_at_rest: true,
        logged_or_replicated: "encrypted_at_rest_auto_expired_by_worker",
        retention_policy_ref: "short_lived_export_ttl",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RevokeAndPurge,
        legal_hold_capable: false,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "privacy_erasure_tombstones",
        fields: &[
            "subject_email_sha256",
            "scrubbed_tables",
            "tombstone_sha256",
        ],
        category: PrivacyDataCategory::Internal,
        subject_type: DataSubjectType::None,
        tenant_ownership: TenantOwnership::SharedBoundary,
        processing_purpose: "post_restore_anti_resurrection_erasure_proof",
        data_source: "dsar_erasure_orchestrator",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_zero_raw_pii",
        retention_policy_ref: "retained_for_backup_resurrection_prevention",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RetainFinancialImmutable,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    // Schema v16 tables (P5-12E Global Merchant Experience)
    PrivacyFieldClassification {
        table_name: "store_localization_settings",
        fields: &[
            "default_locale",
            "fallback_locale",
            "enabled_locales",
            "default_timezone",
            "currency_display_mode",
        ],
        category: PrivacyDataCategory::Internal,
        subject_type: DataSubjectType::MerchantBusiness,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "store_locale_and_timezone_configuration_schema_v16",
        data_source: "merchant_admin_configuration",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_zero_customer_pii",
        retention_policy_ref: "merchant_store_configuration_lifecycle",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::HardDelete,
        legal_hold_capable: false,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "catalog_translations",
        fields: &[
            "entity_type",
            "entity_id",
            "locale_code",
            "title",
            "description_sanitized_html",
            "slug",
            "seo_title",
            "seo_description",
            "status",
        ],
        category: PrivacyDataCategory::Public,
        subject_type: DataSubjectType::MerchantBusiness,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "localized_storefront_catalog_content_schema_v16",
        data_source: "merchant_admin_configuration",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_and_storefront_public_read",
        retention_policy_ref: "merchant_catalog_lifecycle",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::HardDelete,
        legal_hold_capable: false,
        implemented_in_schema_v15: true,
    },
    // Schema v17 tables (P5-12F Global FX & Currency Conversion)
    PrivacyFieldClassification {
        table_name: "fx_provider_configs",
        fields: &["credentials_encrypted"],
        category: PrivacyDataCategory::AuthSecuritySecret,
        subject_type: DataSubjectType::MerchantBusiness,
        tenant_ownership: TenantOwnership::SharedBoundary,
        processing_purpose: "fx_provider_encrypted_credentials_schema_v17",
        data_source: "merchant_or_platform_admin_configuration",
        encrypted_at_rest: true,
        logged_or_replicated: "never_logged_excluded_from_export",
        retention_policy_ref: "revoked_on_provider_disconnect",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RevokeAndPurge,
        legal_hold_capable: false,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "fx_provider_configs",
        fields: &[
            "provider_code",
            "rate_type",
            "lifecycle_state",
            "health_status",
            "owner_authorization_ref",
            "external_verification_ref",
            "specialist_evidence_id",
            "owner_approval_id",
        ],
        category: PrivacyDataCategory::Internal,
        subject_type: DataSubjectType::MerchantBusiness,
        tenant_ownership: TenantOwnership::SharedBoundary,
        processing_purpose: "fx_provider_governance_configuration_schema_v17",
        data_source: "merchant_or_platform_admin_configuration",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_zero_customer_pii_zero_secrets",
        retention_policy_ref: "platform_governance_configuration_lifecycle",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RetainFinancialImmutable,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "store_fx_policies",
        fields: &[
            "base_currency",
            "allowed_display_currencies",
            "allowed_transaction_currencies",
            "display_conversion_enabled",
            "transaction_conversion_enabled",
            "rounding_mode",
            "spread_bps",
        ],
        category: PrivacyDataCategory::Internal,
        subject_type: DataSubjectType::MerchantBusiness,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "store_fx_display_and_conversion_policy_schema_v17",
        data_source: "merchant_admin_configuration",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_zero_customer_pii",
        retention_policy_ref: "merchant_store_configuration_lifecycle",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::HardDelete,
        legal_hold_capable: false,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "fx_rate_observations",
        fields: &[
            "provider_code",
            "base_currency",
            "quote_currency",
            "rate_decimal_str",
            "rate_type",
            "provenance_tag",
            "quoted_at",
            "expires_at",
        ],
        category: PrivacyDataCategory::Internal,
        subject_type: DataSubjectType::None,
        tenant_ownership: TenantOwnership::SharedBoundary,
        processing_purpose: "auditable_fx_rate_observations_schema_v17",
        data_source: "authorized_fx_provider_or_synthetic_test",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_zero_customer_pii",
        retention_policy_ref: "financial_rate_observation_retention",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RetainFinancialImmutable,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "fx_quotes",
        fields: &[
            "base_currency",
            "quote_currency",
            "source_amount_minor",
            "converted_amount_minor",
            "effective_rate_decimal_str",
            "status",
            "quote_hash",
        ],
        category: PrivacyDataCategory::FinancialAccounting,
        subject_type: DataSubjectType::Customer,
        tenant_ownership: TenantOwnership::Merchant,
        processing_purpose: "immutable_order_fx_quote_accounting_schema_v17",
        data_source: "checkout_fx_quote_engine",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_zero_raw_customer_pii",
        retention_policy_ref: "jurisdiction_accounting_retention_pending_counsel",
        region_classification: "not_assessed",
        export_eligible: true,
        deletion_policy: DeletionPolicy::RetainFinancialImmutable,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "fx_settlement_records",
        fields: &[
            "order_id",
            "presentment_currency",
            "presentment_amount_minor",
            "settlement_currency",
            "settlement_amount_minor",
            "provider_settlement_ref",
            "evidence_source",
        ],
        category: PrivacyDataCategory::FinancialAccounting,
        subject_type: DataSubjectType::Customer,
        tenant_ownership: TenantOwnership::SharedBoundary,
        processing_purpose: "authoritative_fx_settlement_reconciliation_schema_v17",
        data_source: "payment_provider_reconciliation",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_and_external_payment_provider",
        retention_policy_ref: "jurisdiction_accounting_retention_pending_counsel",
        region_classification: "not_assessed",
        export_eligible: true,
        deletion_policy: DeletionPolicy::RetainFinancialImmutable,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "fx_audit_events",
        fields: &[
            "event_kind",
            "actor_type",
            "outcome",
            "reason_code",
            "correlation_id",
            "metadata_json",
        ],
        category: PrivacyDataCategory::OperationalTelemetry,
        subject_type: DataSubjectType::None,
        tenant_ownership: TenantOwnership::Platform,
        processing_purpose: "zero_pii_fx_governance_audit_trail_schema_v17",
        data_source: "fx_governance_runtime",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_data_minimized_no_pii",
        retention_policy_ref: "platform_security_audit_retention",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RetainFinancialImmutable,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    // Schema v18 tables (P5-12G-01 Global Readiness Evidence Ledger)
    PrivacyFieldClassification {
        table_name: "owner_approval_records",
        fields: &[
            "decision_id",
            "auth_id",
            "country_code",
            "scope_code",
            "status",
            "approver_ref",
            "source_doc_path",
            "source_commit_sha",
            "source_doc_sha256",
        ],
        category: PrivacyDataCategory::Internal,
        subject_type: DataSubjectType::None,
        tenant_ownership: TenantOwnership::Platform,
        processing_purpose: "append_only_owner_approval_provenance_projection_schema_v18",
        data_source: "offline_git_verified_owner_decision_projection",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_zero_customer_pii_zero_secrets",
        retention_policy_ref: "platform_governance_immutable_ledger",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RetainFinancialImmutable,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "readiness_evidence_records",
        fields: &[
            "evidence_code",
            "readiness_scope",
            "domain_id",
            "country_code",
            "gate_id",
            "evidence_kind",
            "status",
            "reviewer_role",
            "artifact_sha256",
            "verified_at",
            "expires_at",
        ],
        category: PrivacyDataCategory::Internal,
        subject_type: DataSubjectType::None,
        tenant_ownership: TenantOwnership::SharedBoundary,
        processing_purpose: "scope_isolated_readiness_evidence_ledger_schema_v18",
        data_source: "controlled_compliance_and_specialist_review",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_zero_customer_pii_zero_secrets",
        retention_policy_ref: "platform_governance_immutable_ledger",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RetainFinancialImmutable,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    PrivacyFieldClassification {
        table_name: "readiness_evidence_audits",
        fields: &[
            "event_kind",
            "evidence_id",
            "owner_approval_id",
            "country_code",
            "actor_type",
            "outcome",
            "correlation_id",
            "metadata_json",
        ],
        category: PrivacyDataCategory::OperationalTelemetry,
        subject_type: DataSubjectType::None,
        tenant_ownership: TenantOwnership::Platform,
        processing_purpose: "append_only_zero_pii_readiness_lifecycle_audit_schema_v18",
        data_source: "postgresql_governance_triggers",
        encrypted_at_rest: false,
        logged_or_replicated: "db_backups_data_minimized_no_pii_no_secrets",
        retention_policy_ref: "platform_security_audit_retention",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::RetainFinancialImmutable,
        legal_hold_capable: true,
        implemented_in_schema_v15: true,
    },
    // Explicitly documented unimplemented surfaces (not fabricated)
    PrivacyFieldClassification {
        table_name: "chat_messages_not_implemented",
        fields: &[],
        category: PrivacyDataCategory::Personal,
        subject_type: DataSubjectType::None,
        tenant_ownership: TenantOwnership::Platform,
        processing_purpose: "not_implemented_in_ferqora_schema_v15",
        data_source: "none",
        encrypted_at_rest: false,
        logged_or_replicated: "none",
        retention_policy_ref: "not_applicable",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::NotImplemented,
        legal_hold_capable: false,
        implemented_in_schema_v15: false,
    },
    PrivacyFieldClassification {
        table_name: "kyc_identity_documents_not_implemented",
        fields: &[],
        category: PrivacyDataCategory::SensitivePersonal,
        subject_type: DataSubjectType::None,
        tenant_ownership: TenantOwnership::Platform,
        processing_purpose: "not_implemented_in_ferqora_schema_v15",
        data_source: "none",
        encrypted_at_rest: false,
        logged_or_replicated: "none",
        retention_policy_ref: "not_applicable",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::NotImplemented,
        legal_hold_capable: false,
        implemented_in_schema_v15: false,
    },
    PrivacyFieldClassification {
        table_name: "outbound_email_history_not_implemented",
        fields: &[],
        category: PrivacyDataCategory::Personal,
        subject_type: DataSubjectType::None,
        tenant_ownership: TenantOwnership::Platform,
        processing_purpose: "not_implemented_in_ferqora_schema_v15",
        data_source: "none",
        encrypted_at_rest: false,
        logged_or_replicated: "none",
        retention_policy_ref: "not_applicable",
        region_classification: "not_assessed",
        export_eligible: false,
        deletion_policy: DeletionPolicy::NotImplemented,
        legal_hold_capable: false,
        implemented_in_schema_v15: false,
    },
];

#[must_use]
pub const fn global_data_inventory() -> &'static [PrivacyFieldClassification] {
    GLOBAL_DATA_INVENTORY
}

// =============================================================================
// 2. DSAR TYPES & STRICT LIFECYCLE STATE MACHINE
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DsarRequestType {
    Access,
    Export,
    Rectification,
    Erasure,
    Restriction,
    Objection,
}

impl DsarRequestType {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Access => "access",
            Self::Export => "export",
            Self::Rectification => "rectification",
            Self::Erasure => "erasure",
            Self::Restriction => "restriction",
            Self::Objection => "objection",
        }
    }
}

impl FromStr for DsarRequestType {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "access" => Ok(Self::Access),
            "export" => Ok(Self::Export),
            "rectification" => Ok(Self::Rectification),
            "erasure" => Ok(Self::Erasure),
            "restriction" => Ok(Self::Restriction),
            "objection" => Ok(Self::Objection),
            other => Err(DomainError::Validation {
                code: "INVALID_DSAR_REQUEST_TYPE",
                message: format!("Unsupported DSAR request type '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DsarStatus {
    Received,
    IdentityVerificationRequired,
    Verified,
    InProgress,
    PartiallyCompleted,
    BlockedLegalHold,
    Rejected,
    Completed,
    Closed,
}

impl DsarStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Received => "received",
            Self::IdentityVerificationRequired => "identity_verification_required",
            Self::Verified => "verified",
            Self::InProgress => "in_progress",
            Self::PartiallyCompleted => "partially_completed",
            Self::BlockedLegalHold => "blocked_legal_hold",
            Self::Rejected => "rejected",
            Self::Completed => "completed",
            Self::Closed => "closed",
        }
    }

    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        use DsarStatus::*;
        matches!(
            (self, next),
            (Received, IdentityVerificationRequired | Verified | Rejected)
                | (IdentityVerificationRequired, Verified | Rejected)
                | (
                    Verified,
                    InProgress | BlockedLegalHold | PartiallyCompleted | Completed | Rejected
                )
                | (
                    InProgress,
                    PartiallyCompleted | BlockedLegalHold | Completed | Rejected
                )
                | (PartiallyCompleted, InProgress | Completed | Closed)
                | (BlockedLegalHold, Verified | InProgress | Rejected | Closed)
                | (Completed | Rejected, Closed)
        )
    }

    pub fn transition_to(self, next: Self) -> Result<Self, DomainError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(DomainError::InvalidStateTransition {
                machine: "DsarStatus",
                from: self.as_str(),
                to: next.as_str(),
            })
        }
    }
}

impl FromStr for DsarStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "received" => Ok(Self::Received),
            "identity_verification_required" => Ok(Self::IdentityVerificationRequired),
            "verified" => Ok(Self::Verified),
            "in_progress" => Ok(Self::InProgress),
            "partially_completed" => Ok(Self::PartiallyCompleted),
            "blocked_legal_hold" => Ok(Self::BlockedLegalHold),
            "rejected" => Ok(Self::Rejected),
            "completed" => Ok(Self::Completed),
            "closed" => Ok(Self::Closed),
            other => Err(DomainError::Validation {
                code: "INVALID_DSAR_STATUS",
                message: format!("Unsupported DSAR status '{other}'"),
            }),
        }
    }
}

// =============================================================================
// 3. RETENTION POLICY & LEGAL HOLD EVALUATION ENGINE (FAIL-CLOSED)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionAction {
    Delete,
    Anonymize,
    ReviewOnly,
    RetainFinancial,
}

impl RetentionAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Delete => "delete",
            Self::Anonymize => "anonymize",
            Self::ReviewOnly => "review_only",
            Self::RetainFinancial => "retain_financial",
        }
    }
}

impl FromStr for RetentionAction {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "delete" => Ok(Self::Delete),
            "anonymize" => Ok(Self::Anonymize),
            "review_only" => Ok(Self::ReviewOnly),
            "retain_financial" => Ok(Self::RetainFinancial),
            other => Err(DomainError::Validation {
                code: "INVALID_RETENTION_ACTION",
                message: format!("Unsupported retention action '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionPolicyRule {
    pub id: Uuid,
    pub store_id: Option<Uuid>,
    pub data_category: PrivacyDataCategory,
    pub record_type: String,
    pub purpose: String,
    pub ownership: TenantOwnership,
    pub policy_reference: String,
    pub start_event: String,
    pub retention_days: Option<i32>,
    pub action: RetentionAction,
    pub active: bool,
    pub policy_version: i32,
    pub effective_from: Option<DateTime<Utc>>,
    pub effective_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionEvaluationOutcome {
    ConfigurationRequired,
    BlockedLegalHold,
    RetainUntilDue,
    EligibleForAction,
    ReviewRequired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionEvaluationResult {
    pub outcome: RetentionEvaluationOutcome,
    pub reason_code: &'static str,
    pub matched_policy_id: Option<Uuid>,
    pub matched_policy_version: Option<i32>,
    pub recommended_action: Option<RetentionAction>,
    pub eligible_at: Option<DateTime<Utc>>,
}

/// Evaluates retention eligibility deterministically and fails closed whenever no active policy
/// is configured (`RETENTION_POLICY_CONFIGURATION_REQUIRED`), or whenever a legal hold applies.
/// Precedence: active store-scoped policy overrides active platform-scoped policy (`store_id = None`).
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_retention_policy(
    policies: &[RetentionPolicyRule],
    store_id: Uuid,
    category: PrivacyDataCategory,
    record_type: &str,
    purpose: &str,
    event_occurred_at: DateTime<Utc>,
    now: DateTime<Utc>,
    has_active_legal_hold: bool,
) -> RetentionEvaluationResult {
    if has_active_legal_hold {
        return RetentionEvaluationResult {
            outcome: RetentionEvaluationOutcome::BlockedLegalHold,
            reason_code: "LEGAL_HOLD_ACTIVE",
            matched_policy_id: None,
            matched_policy_version: None,
            recommended_action: None,
            eligible_at: None,
        };
    }

    let is_effective = |p: &&RetentionPolicyRule| -> bool {
        if !p.active
            || p.data_category != category
            || !p.record_type.eq_ignore_ascii_case(record_type)
            || !p.purpose.eq_ignore_ascii_case(purpose)
        {
            return false;
        }
        if let Some(from) = p.effective_from {
            if now < from {
                return false;
            }
        }
        if let Some(until) = p.effective_until {
            if now >= until {
                return false;
            }
        }
        true
    };

    // Store-specific policy takes precedence over platform-level policy.
    let matched = policies
        .iter()
        .filter(is_effective)
        .filter(|p| p.store_id == Some(store_id))
        .max_by_key(|p| p.policy_version)
        .or_else(|| {
            policies
                .iter()
                .filter(is_effective)
                .filter(|p| p.store_id.is_none())
                .max_by_key(|p| p.policy_version)
        });

    let Some(policy) = matched else {
        return RetentionEvaluationResult {
            outcome: RetentionEvaluationOutcome::ConfigurationRequired,
            reason_code: "RETENTION_POLICY_CONFIGURATION_REQUIRED",
            matched_policy_id: None,
            matched_policy_version: None,
            recommended_action: None,
            eligible_at: None,
        };
    };

    if matches!(
        policy.action,
        RetentionAction::ReviewOnly | RetentionAction::RetainFinancial
    ) {
        return RetentionEvaluationResult {
            outcome: RetentionEvaluationOutcome::ReviewRequired,
            reason_code: "RETENTION_MANUAL_REVIEW_OR_FINANCIAL_HOLD",
            matched_policy_id: Some(policy.id),
            matched_policy_version: Some(policy.policy_version),
            recommended_action: Some(policy.action),
            eligible_at: policy
                .retention_days
                .map(|days| event_occurred_at + Duration::days(i64::from(days))),
        };
    }

    let Some(days) = policy.retention_days else {
        return RetentionEvaluationResult {
            outcome: RetentionEvaluationOutcome::ReviewRequired,
            reason_code: "RETENTION_REVIEW_TRIGGER_NO_FIXED_DURATION",
            matched_policy_id: Some(policy.id),
            matched_policy_version: Some(policy.policy_version),
            recommended_action: Some(policy.action),
            eligible_at: None,
        };
    };

    let due_at = event_occurred_at + Duration::days(i64::from(days));
    if now >= due_at {
        RetentionEvaluationResult {
            outcome: RetentionEvaluationOutcome::EligibleForAction,
            reason_code: "RETENTION_WINDOW_ELAPSED",
            matched_policy_id: Some(policy.id),
            matched_policy_version: Some(policy.policy_version),
            recommended_action: Some(policy.action),
            eligible_at: Some(due_at),
        }
    } else {
        RetentionEvaluationResult {
            outcome: RetentionEvaluationOutcome::RetainUntilDue,
            reason_code: "RETENTION_WINDOW_ACTIVE",
            matched_policy_id: Some(policy.id),
            matched_policy_version: Some(policy.policy_version),
            recommended_action: Some(policy.action),
            eligible_at: Some(due_at),
        }
    }
}

// =============================================================================
// 4. CONSENT & COMMUNICATION PREFERENCE MODEL
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LawfulBasis {
    Consent,
    Contract,
    LegalObligation,
    LegitimateInterest,
}

impl LawfulBasis {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Consent => "consent",
            Self::Contract => "contract",
            Self::LegalObligation => "legal_obligation",
            Self::LegitimateInterest => "legitimate_interest",
        }
    }
}

impl FromStr for LawfulBasis {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "consent" => Ok(Self::Consent),
            "contract" => Ok(Self::Contract),
            "legal_obligation" => Ok(Self::LegalObligation),
            "legitimate_interest" => Ok(Self::LegitimateInterest),
            other => Err(DomainError::Validation {
                code: "INVALID_LAWFUL_BASIS",
                message: format!("Unsupported lawful basis '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommunicationClass {
    RequiredServiceComm,
    OptionalMarketing,
    AnalyticsCookies,
    Other,
}

impl CommunicationClass {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RequiredServiceComm => "required_service_comm",
            Self::OptionalMarketing => "optional_marketing",
            Self::AnalyticsCookies => "analytics_cookies",
            Self::Other => "other",
        }
    }
}

impl FromStr for CommunicationClass {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "required_service_comm" => Ok(Self::RequiredServiceComm),
            "optional_marketing" => Ok(Self::OptionalMarketing),
            "analytics_cookies" => Ok(Self::AnalyticsCookies),
            "other" => Ok(Self::Other),
            other => Err(DomainError::Validation {
                code: "INVALID_COMMUNICATION_CLASS",
                message: format!("Unsupported communication class '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentStatus {
    Granted,
    Withdrawn,
}

impl ConsentStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Granted => "granted",
            Self::Withdrawn => "withdrawn",
        }
    }
}

/// Evaluates whether a communication class may be sent for a customer.
/// Withdrawing optional marketing or analytics consent NEVER disables required account/transaction
/// communications (`RequiredServiceComm`).
#[must_use]
pub const fn can_send_communication(
    class: CommunicationClass,
    latest_consent_status: Option<ConsentStatus>,
) -> bool {
    match class {
        CommunicationClass::RequiredServiceComm => true,
        CommunicationClass::OptionalMarketing
        | CommunicationClass::AnalyticsCookies
        | CommunicationClass::Other => {
            matches!(latest_consent_status, Some(ConsentStatus::Granted))
        }
    }
}

// =============================================================================
// 5. CROSS-BORDER DATA TRANSFER & RESIDENCY GOVERNANCE (FAIL-CLOSED)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataTransferStatus {
    NotAssessed,
    PendingReview,
    Conditional,
    Approved,
    Blocked,
}

impl DataTransferStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotAssessed => "not_assessed",
            Self::PendingReview => "pending_review",
            Self::Conditional => "conditional",
            Self::Approved => "approved",
            Self::Blocked => "blocked",
        }
    }
}

impl FromStr for DataTransferStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "not_assessed" => Ok(Self::NotAssessed),
            "pending_review" => Ok(Self::PendingReview),
            "conditional" => Ok(Self::Conditional),
            "approved" => Ok(Self::Approved),
            "blocked" => Ok(Self::Blocked),
            other => Err(DomainError::Validation {
                code: "INVALID_DATA_TRANSFER_STATUS",
                message: format!("Unsupported data transfer status '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResidencyConstraint {
    NoneConfigured,
    RegionalPreference,
    StrictInRegionRequired,
}

impl ResidencyConstraint {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoneConfigured => "none_configured",
            Self::RegionalPreference => "regional_preference",
            Self::StrictInRegionRequired => "strict_in_region_required",
        }
    }
}

impl FromStr for ResidencyConstraint {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "none_configured" => Ok(Self::NoneConfigured),
            "regional_preference" => Ok(Self::RegionalPreference),
            "strict_in_region_required" => Ok(Self::StrictInRegionRequired),
            other => Err(DomainError::Validation {
                code: "INVALID_RESIDENCY_CONSTRAINT",
                message: format!("Unsupported residency constraint '{other}'"),
            }),
        }
    }
}

/// Fail-closed authorization guard preventing any data residency / cross-border transfer region
/// from being promoted to `approved` without explicit owner authorization AND specialist clearance.
pub fn validate_region_transfer_approval(
    status: DataTransferStatus,
    owner_authorization_ref: Option<&str>,
    specialist_clearance_ref: Option<&str>,
) -> Result<(), DomainError> {
    if status == DataTransferStatus::Approved {
        let has_owner = owner_authorization_ref.is_some_and(|v| !v.trim().is_empty());
        let has_specialist = specialist_clearance_ref.is_some_and(|v| !v.trim().is_empty());
        if !has_owner || !has_specialist {
            return Err(DomainError::Forbidden {
                code: "DATA_RESIDENCY_APPROVAL_NOT_AUTHORIZED",
                message: "Cannot promote a data residency or cross-border transfer policy to 'approved' without both owner_authorization_ref and specialist_clearance_ref".to_string(),
            });
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDecisionOutcome {
    Allow,
    Conditional,
    Deny,
}

#[must_use]
pub const fn evaluate_cross_border_transfer(
    status: DataTransferStatus,
) -> (TransferDecisionOutcome, &'static str) {
    match status {
        DataTransferStatus::Approved => (TransferDecisionOutcome::Allow, "TRANSFER_APPROVED"),
        DataTransferStatus::Conditional => (
            TransferDecisionOutcome::Conditional,
            "TRANSFER_CONDITIONAL_SAFEGUARDS_REQUIRED",
        ),
        DataTransferStatus::Blocked => (TransferDecisionOutcome::Deny, "TRANSFER_BLOCKED"),
        DataTransferStatus::PendingReview => (
            TransferDecisionOutcome::Deny,
            "TRANSFER_PENDING_LEGAL_REVIEW",
        ),
        DataTransferStatus::NotAssessed => (TransferDecisionOutcome::Deny, "TRANSFER_NOT_ASSESSED"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dsar_state_machine_enforces_verification_and_terminal_states() {
        let s = DsarStatus::Received;
        assert!(s.transition_to(DsarStatus::Completed).is_err());
        let s = s
            .transition_to(DsarStatus::IdentityVerificationRequired)
            .unwrap();
        assert!(s.transition_to(DsarStatus::InProgress).is_err());
        let s = s.transition_to(DsarStatus::Verified).unwrap();
        let s = s.transition_to(DsarStatus::InProgress).unwrap();
        let s = s.transition_to(DsarStatus::PartiallyCompleted).unwrap();
        let s = s.transition_to(DsarStatus::Closed).unwrap();
        assert!(s.transition_to(DsarStatus::InProgress).is_err());
    }

    #[test]
    fn retention_engine_fails_closed_for_unknown_and_respects_legal_hold_and_store_precedence() {
        let store_id = Uuid::new_v4();
        let now = Utc::now();
        let old = now - Duration::days(400);

        // No policies -> fail closed (never auto-delete)
        let res = evaluate_retention_policy(
            &[],
            store_id,
            PrivacyDataCategory::Personal,
            "checkout_sessions",
            "checkout",
            old,
            now,
            false,
        );
        assert_eq!(
            res.outcome,
            RetentionEvaluationOutcome::ConfigurationRequired
        );
        assert_eq!(res.reason_code, "RETENTION_POLICY_CONFIGURATION_REQUIRED");

        // Legal hold blocks even when an active delete policy exists
        let platform_policy = RetentionPolicyRule {
            id: Uuid::new_v4(),
            store_id: None,
            data_category: PrivacyDataCategory::Personal,
            record_type: "checkout_sessions".to_string(),
            purpose: "checkout".to_string(),
            ownership: TenantOwnership::Platform,
            policy_reference: "POL-PLAT-1".to_string(),
            start_event: "checkout_completed".to_string(),
            retention_days: Some(90),
            action: RetentionAction::Delete,
            active: true,
            policy_version: 1,
            effective_from: None,
            effective_until: None,
        };
        let store_policy = RetentionPolicyRule {
            id: Uuid::new_v4(),
            store_id: Some(store_id),
            data_category: PrivacyDataCategory::Personal,
            record_type: "checkout_sessions".to_string(),
            purpose: "checkout".to_string(),
            ownership: TenantOwnership::Merchant,
            policy_reference: "POL-STORE-1".to_string(),
            start_event: "checkout_completed".to_string(),
            retention_days: Some(180),
            action: RetentionAction::Anonymize,
            active: true,
            policy_version: 2,
            effective_from: None,
            effective_until: None,
        };

        let held = evaluate_retention_policy(
            &[platform_policy.clone(), store_policy.clone()],
            store_id,
            PrivacyDataCategory::Personal,
            "checkout_sessions",
            "checkout",
            old,
            now,
            true,
        );
        assert_eq!(held.outcome, RetentionEvaluationOutcome::BlockedLegalHold);

        // Without legal hold, store-specific policy overrides platform policy
        let eval = evaluate_retention_policy(
            &[platform_policy, store_policy.clone()],
            store_id,
            PrivacyDataCategory::Personal,
            "checkout_sessions",
            "checkout",
            old,
            now,
            false,
        );
        assert_eq!(eval.outcome, RetentionEvaluationOutcome::EligibleForAction);
        assert_eq!(eval.matched_policy_id, Some(store_policy.id));
        assert_eq!(eval.recommended_action, Some(RetentionAction::Anonymize));
    }

    #[test]
    fn consent_withdrawal_never_blocks_required_service_comms() {
        assert!(can_send_communication(
            CommunicationClass::RequiredServiceComm,
            None
        ));
        assert!(can_send_communication(
            CommunicationClass::RequiredServiceComm,
            Some(ConsentStatus::Withdrawn)
        ));
        assert!(!can_send_communication(
            CommunicationClass::OptionalMarketing,
            None
        ));
        assert!(!can_send_communication(
            CommunicationClass::OptionalMarketing,
            Some(ConsentStatus::Withdrawn)
        ));
        assert!(can_send_communication(
            CommunicationClass::OptionalMarketing,
            Some(ConsentStatus::Granted)
        ));
    }

    #[test]
    fn cross_border_approval_fails_closed_without_both_clearances() {
        assert!(
            validate_region_transfer_approval(DataTransferStatus::Approved, None, None).is_err()
        );
        assert!(validate_region_transfer_approval(
            DataTransferStatus::Approved,
            Some("OWNER-1"),
            None
        )
        .is_err());
        assert!(validate_region_transfer_approval(
            DataTransferStatus::Approved,
            Some("OWNER-1"),
            Some("LEGAL-1")
        )
        .is_ok());
        assert_eq!(
            evaluate_cross_border_transfer(DataTransferStatus::NotAssessed).0,
            TransferDecisionOutcome::Deny
        );
        assert_eq!(
            evaluate_cross_border_transfer(DataTransferStatus::Blocked).0,
            TransferDecisionOutcome::Deny
        );
    }

    #[test]
    fn data_inventory_excludes_all_auth_secrets_from_export() {
        let inventory = global_data_inventory();
        assert!(inventory.len() >= 36);
        for item in inventory {
            if item.category == PrivacyDataCategory::AuthSecuritySecret {
                assert!(
                    !item.export_eligible,
                    "Auth/security secret table {} must NEVER be export_eligible",
                    item.table_name
                );
            }
        }
        // Verify schema v16, v17, and v18 tables are explicitly classified
        for required_table in [
            "store_localization_settings",
            "catalog_translations",
            "fx_provider_configs",
            "store_fx_policies",
            "fx_rate_observations",
            "fx_quotes",
            "fx_settlement_records",
            "fx_audit_events",
            "owner_approval_records",
            "readiness_evidence_records",
            "readiness_evidence_audits",
        ] {
            assert!(
                inventory.iter().any(|i| i.table_name == required_table),
                "Missing v16/v17/v18 table '{required_table}' in GLOBAL_DATA_INVENTORY"
            );
        }
        assert!(inventory.iter().any(|i| {
            i.table_name == "fx_provider_configs"
                && i.fields.contains(&"credentials_encrypted")
                && i.category == PrivacyDataCategory::AuthSecuritySecret
                && !i.export_eligible
                && i.encrypted_at_rest
        }));
    }
}
