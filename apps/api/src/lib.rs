//! `ferqora-api` — Production Axum HTTP API Server for FERQORA Phase 2 Commerce Vertical Slice.
//!
//! Covers:
//! - P2-01: Admin Products (`POST/GET/PATCH /admin/products`) & Inventory Adjustments (`POST/GET /admin/inventory/*`).
//! - P2-02: Storefront Carts & Lines (`POST/GET/PATCH/DELETE /storefront/carts/*` with `X-Ferqora-Cart-Token`),
//!   Server-Authoritative Checkout Quote & Idempotent Confirm (`POST/GET /storefront/checkouts/*`).
//! - P2-03: Stripe Webhook (`POST /integrations/payments/stripe/webhook` with raw-bytes `Stripe-Signature`
//!   verification & out-of-order guard) + Manual Payment Confirmation (`POST /admin/orders/{id}/payments/manual-confirm`).
//! - P2-04: Order Cancellation, Fulfillment, and Provider-Reconciled Bounded Refunds.

use std::{
    collections::{HashMap, VecDeque},
    fmt,
    future::Future,
    str::FromStr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post, put},
    Extension, Json, Router,
};
use chrono::Utc;
use ferqora_cart::{AddCartLineInput, ApplyCartCouponInput, PgCartRepository, UpdateCartLineInput};
use ferqora_catalog::{
    AddProductMediaInput, AssociateCategoriesInput, CreateProductInput, PgCatalogRepository,
    ProductView, SetProductAttributesInput, StorefrontProductQuery, StorefrontProductSort,
    UpdateProductInput,
};
use ferqora_checkout::{
    CheckoutConfirmInput, CheckoutQuoteInput, PgCheckoutOrchestrator, StorefrontShippingQuoteInput,
};
use ferqora_content::{validate_and_sanitize_html, PgThemeRepository};
use ferqora_customer::PgCustomerRepository;
use ferqora_extension::{
    CreateWebhookSubscriptionInput, InstallAppInput, PgExtensionAppRepository, PgWebhookRepository,
};
use ferqora_foundation::{
    ApiErrorEnvelope, CartId, CheckoutId, CorrelationId, CurrencyCode, CustomerId, DbPoolConfig,
    DomainError, IdempotencyOutcome, MigrationRunner, Money, OrderId, PaginationLimit,
    PaymentIntentId, PgIdempotencyStore, ProductId, RequestId, StoreId, UserId, VariantId,
    LATEST_SCHEMA_VERSION,
};
use ferqora_identity::{
    sha256_token_hex, AdminLoginInput, AdminMfaVerifyInput, PermissionScope, PgIdentityRepository,
    PrincipalContext, RbacPolicyEnforcer,
};
use ferqora_inventory::{AdjustInventoryInput, PgInventoryRepository, SyncInventoryBalanceInput};
use ferqora_observability::{
    AuditActorType, NewAuditEvent, PgAuditRepository, RedactedSecret, RequestTraceContext,
};
use ferqora_orders::{CreateFulfillmentInput, PgOrderRepository};
use ferqora_payment::{
    execute_stripe_aware_refund, process_stripe_webhook_native, ManualPaymentConfirmInput,
    PgPaymentRepository, StripeRuntimeContext,
};
use ferqora_pricing::{
    CreatePriceListInput, PgPricingRepository, PricingContext, PricingEngine, PricingPreviewInput,
    UpsertPriceEntryInput,
};
use ferqora_promotion::{CreatePromotionInput, PgPromotionRepository, UpdatePromotionInput};
use ferqora_shipping::{
    CreateShippingMethodInput, CreateShippingRateInput, CreateShippingZoneInput,
    PgShippingRepository, UpdateShippingMethodInput, UpdateShippingRateInput,
    UpdateShippingZoneInput,
};
use ferqora_store::{PgMarketAccessRepository, PgStoreRepository, UpdateStoreSettingsInput};
use ferqora_tax::{
    CreateTaxExemptionInput, CreateTaxRuleInput, CreateTaxZoneInput, PgTaxRepository,
    TaxPreviewInput, UpdateTaxRuleInput, UpdateTaxZoneInput,
};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::net::TcpListener;
use uuid::Uuid;

mod admin_dashboard_handlers;
use admin_dashboard_handlers::{
    handle_admin_analytics_overview, handle_admin_auth_logout, handle_admin_auth_me,
    handle_admin_create_category, handle_admin_create_webhook_subscription,
    handle_admin_get_customer, handle_admin_list_categories, handle_admin_list_customers,
    handle_admin_list_themes, handle_admin_list_webhook_deliveries,
    handle_admin_list_webhook_subscriptions, handle_admin_publish_theme,
    handle_admin_redrive_webhook_delivery, handle_admin_rotate_webhook_secret,
    handle_admin_unpublish_theme, handle_admin_update_app_status, handle_admin_upsert_theme_draft,
};

mod inventory_handlers;
use inventory_handlers::{
    handle_admin_approve_cycle_count, handle_admin_create_cycle_count,
    handle_admin_create_fulfillment_order, handle_admin_create_inventory_location,
    handle_admin_create_order_return, handle_admin_create_return, handle_admin_create_shipment,
    handle_admin_get_fulfillment_order, handle_admin_get_return, handle_admin_inspect_return_line,
    handle_admin_list_cycle_counts, handle_admin_list_fulfillments,
    handle_admin_list_inventory_locations, handle_admin_list_reconciliation_exceptions,
    handle_admin_list_returns, handle_admin_list_stock_levels, handle_admin_list_stock_movements,
    handle_admin_reconcile_refund, handle_admin_request_return_refund,
    handle_admin_submit_cycle_count, handle_admin_update_fulfillment_order,
    handle_admin_update_inventory_location, handle_admin_update_return,
    handle_admin_update_shipment,
};

mod stripe_handlers;
use stripe_handlers::{
    handle_admin_cancel_stripe_payment, handle_admin_capture_stripe_payment,
    handle_admin_list_stripe_configs, handle_admin_revoke_stripe_config,
    handle_admin_rotate_stripe_secrets, handle_admin_upsert_stripe_config,
    handle_storefront_get_payment_config, handle_storefront_reconcile_payment_intent,
};

mod notification_handlers;
use notification_handlers::{
    handle_admin_get_email_config, handle_admin_list_email_deliveries,
    handle_admin_send_test_email, handle_admin_upsert_email_config,
};

mod onboarding_handlers;
use onboarding_handlers::{handle_admin_get_onboarding, handle_admin_update_onboarding};

mod wave2_handlers;
use wave2_handlers::{
    handle_admin_create_bulk_job, handle_admin_get_adapter_config, handle_admin_get_bulk_job,
    handle_admin_get_cohort_analytics, handle_admin_get_customer_store_credit,
    handle_admin_get_funnel_analytics, handle_admin_get_routing_policy,
    handle_admin_get_theme_layout, handle_admin_issue_gift_card, handle_admin_list_bulk_jobs,
    handle_admin_list_gift_cards, handle_admin_list_theme_layout_revisions,
    handle_admin_publish_theme_layout, handle_admin_record_customer_store_credit,
    handle_admin_redeem_gift_card, handle_admin_refresh_analytics,
    handle_admin_rollback_theme_layout, handle_admin_save_theme_layout_draft,
    handle_admin_simulate_routing_policy, handle_admin_upsert_adapter_config,
    handle_admin_upsert_routing_policy, handle_storefront_get_theme_layout,
};

mod graphql_v2;
use graphql_v2::handle_storefront_graphql_v2;

mod wave3_handlers;
use wave3_handlers::{
    handle_admin_add_b2b_member, handle_admin_close_pos_shift, handle_admin_convert_b2b_quote,
    handle_admin_create_b2b_org, handle_admin_create_b2b_quote, handle_admin_create_pos_register,
    handle_admin_execute_wasm_hook, handle_admin_export_siem_audit, handle_admin_issue_einvoice,
    handle_admin_list_b2b_orgs, handle_admin_list_bundles, handle_admin_open_pos_shift,
    handle_admin_register_wasm_hook, handle_admin_reserve_bundle, handle_admin_scim_upsert_user,
    handle_admin_sync_pos_offline, handle_admin_upsert_bundle, handle_admin_upsert_siem_sink,
    handle_admin_upsert_sso_provider,
};

mod market_access_handlers;
mod readiness_handlers;
pub mod readiness_service;
use market_access_handlers::{
    handle_admin_delete_product_restriction, handle_admin_evaluate_market_access,
    handle_admin_get_market_policy, handle_admin_list_market_audits,
    handle_admin_list_platform_readiness, handle_admin_list_product_restrictions,
    handle_admin_mutate_platform_readiness_blocked, handle_admin_upsert_market_policy,
    handle_admin_upsert_product_restriction, handle_geography_list_countries,
    handle_geography_list_subdivisions, handle_storefront_evaluate_market_access,
    handle_storefront_update_cart_destination, handle_storefront_validate_address,
};
use readiness_handlers::{
    handle_admin_get_readiness_country, handle_admin_get_readiness_overview,
    handle_admin_list_readiness_approvals, handle_admin_list_readiness_audits,
    handle_admin_list_readiness_evidence, handle_admin_list_readiness_matrix,
};

mod tax_payment_handlers;
use tax_payment_handlers::{
    handle_admin_list_payment_providers, handle_admin_list_tax_audits,
    handle_admin_list_tax_jurisdictions, handle_admin_list_tax_providers,
    handle_admin_upsert_payment_provider, handle_admin_upsert_tax_jurisdiction,
    handle_admin_upsert_tax_provider, handle_storefront_payment_capabilities,
    handle_storefront_tax_quote,
};

mod privacy_handlers;
use privacy_handlers::{
    handle_admin_create_dsar, handle_admin_create_legal_hold, handle_admin_download_privacy_export,
    handle_admin_erase_dsar, handle_admin_evaluate_retention_policy,
    handle_admin_generate_dsar_export, handle_admin_get_dsar, handle_admin_list_dsar,
    handle_admin_list_legal_holds, handle_admin_list_privacy_audits,
    handle_admin_list_privacy_regions, handle_admin_list_retention_policies,
    handle_admin_privacy_inventory, handle_admin_reapply_tombstones, handle_admin_rectify_dsar,
    handle_admin_release_legal_hold, handle_admin_upsert_privacy_region,
    handle_admin_upsert_retention_policy, handle_admin_verify_dsar, handle_storefront_create_dsar,
    handle_storefront_download_export, handle_storefront_get_dsar,
    handle_storefront_get_preferences, handle_storefront_update_preferences,
    handle_storefront_verify_dsar,
};

mod localization_handlers;
use localization_handlers::{
    handle_admin_approve_translation, handle_admin_export_translations,
    handle_admin_get_localization_settings, handle_admin_import_translations,
    handle_admin_list_translations, handle_admin_publish_translation,
    handle_admin_upsert_localization_settings, handle_admin_upsert_translation,
    handle_admin_upsert_variant_customs, handle_storefront_localization,
    overlay_published_product_translations,
};

mod fx_handlers;
use fx_handlers::{
    handle_admin_get_fx_policy, handle_admin_list_fx_audits, handle_admin_list_fx_providers,
    handle_admin_list_fx_rates, handle_admin_record_fx_rate, handle_admin_record_fx_settlement,
    handle_admin_upsert_fx_policy, handle_admin_upsert_fx_provider,
    handle_storefront_accept_fx_quote, handle_storefront_create_fx_quote,
    handle_storefront_fx_capabilities, handle_storefront_fx_display_preview,
    handle_storefront_get_fx_quote,
};

/// Modular monolith domain registry linking all 17 L0-L4 domain crates into `ferqora-api`.
pub mod domains {
    pub use ferqora_cart as cart;
    pub use ferqora_catalog as catalog;
    pub use ferqora_checkout as checkout;
    pub use ferqora_content as content;
    pub use ferqora_customer as customer;
    pub use ferqora_extension as extension;
    pub use ferqora_foundation as foundation;
    pub use ferqora_identity as identity;
    pub use ferqora_inventory as inventory;
    pub use ferqora_observability as observability;
    pub use ferqora_orders as orders;
    pub use ferqora_payment as payment;
    pub use ferqora_pricing as pricing;
    pub use ferqora_promotion as promotion;
    pub use ferqora_shipping as shipping;
    pub use ferqora_store as store;
    pub use ferqora_tax as tax;
}

// =============================================================================
// 1. TYPED APPLICATION CONFIGURATION & ENVIRONMENT VALIDATION
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppEnvironment {
    Development,
    Test,
    Staging,
    Production,
}

impl AppEnvironment {
    #[must_use]
    pub const fn is_production_like(self) -> bool {
        matches!(self, Self::Production | Self::Staging)
    }
}

impl FromStr for AppEnvironment {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "development" | "dev" => Ok(Self::Development),
            "test" => Ok(Self::Test),
            "staging" => Ok(Self::Staging),
            "production" | "prod" => Ok(Self::Production),
            other => Err(DomainError::Validation {
                code: "INVALID_FERQORA_ENV",
                message: format!(
                    "FERQORA_ENV must be one of development, test, staging, production (got '{other}')"
                ),
            }),
        }
    }
}

#[derive(Clone)]
pub struct ApiConfig {
    pub env: AppEnvironment,
    pub bind_addr: String,
    pub database_url: RedactedSecret,
    pub master_key: RedactedSecret,
    pub session_secret: RedactedSecret,
    pub stripe_webhook_secret: RedactedSecret,
    pub db_max_connections: u32,
    pub db_min_connections: u32,
    pub db_acquire_timeout_secs: u64,
    pub db_statement_timeout_ms: u64,
    pub db_lock_timeout_ms: u64,
    pub request_timeout_ms: u64,
    pub max_body_bytes: usize,
    pub cors_allowed_origins: Vec<String>,
    pub trust_proxy_headers: bool,
    pub run_migrations_on_startup: bool,
    pub otel_service_name: String,
}

impl fmt::Debug for ApiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiConfig")
            .field("env", &self.env)
            .field("bind_addr", &self.bind_addr)
            .field("database_url", &self.database_url)
            .field("master_key", &self.master_key)
            .field("session_secret", &self.session_secret)
            .field("stripe_webhook_secret", &self.stripe_webhook_secret)
            .field("db_max_connections", &self.db_max_connections)
            .field("request_timeout_ms", &self.request_timeout_ms)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("cors_allowed_origins", &self.cors_allowed_origins)
            .field("trust_proxy_headers", &self.trust_proxy_headers)
            .field("run_migrations_on_startup", &self.run_migrations_on_startup)
            .field("otel_service_name", &self.otel_service_name)
            .finish()
    }
}

fn read_secret_or_file(
    vars: &HashMap<String, String>,
    key: &str,
    code: &'static str,
) -> Result<String, DomainError> {
    if let Some(val) = vars.get(key).filter(|s| !s.trim().is_empty()) {
        return Ok(val.clone());
    }
    let file_key = format!("{key}_FILE");
    if let Some(path) = vars.get(&file_key).filter(|s| !s.trim().is_empty()) {
        let content =
            std::fs::read_to_string(path.trim()).map_err(|err| DomainError::Validation {
                code,
                message: format!("Failed to read secret file from {file_key}: {err}"),
            })?;
        let trimmed = content.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    Err(DomainError::Validation {
        code,
        message: format!("{key} (or {file_key}) environment variable is required"),
    })
}

impl ApiConfig {
    pub fn from_map(vars: &HashMap<String, String>) -> Result<Self, DomainError> {
        let env = vars
            .get("FERQORA_ENV")
            .map(|s| AppEnvironment::from_str(s))
            .transpose()?
            .unwrap_or(AppEnvironment::Development);

        let bind_addr = vars
            .get("FERQORA_BIND_ADDR")
            .cloned()
            .unwrap_or_else(|| "0.0.0.0:8080".to_string());

        let raw_db_url = read_secret_or_file(vars, "DATABASE_URL", "MISSING_DATABASE_URL")?;
        let raw_master_key = read_secret_or_file(vars, "FERQORA_MASTER_KEY", "MISSING_MASTER_KEY")?;
        let raw_session_secret =
            read_secret_or_file(vars, "FERQORA_SESSION_SECRET", "MISSING_SESSION_SECRET")?;

        if env == AppEnvironment::Production
            && (raw_db_url.contains("dev_only")
                || raw_db_url.contains("REPLACE_WITH")
                || raw_master_key.contains("dev_only")
                || raw_master_key.contains("REPLACE_WITH")
                || raw_session_secret.contains("dev_only")
                || raw_session_secret.contains("REPLACE_WITH"))
        {
            return Err(DomainError::Validation {
                code: "INSECURE_DEV_CREDENTIALS_IN_PRODUCTION",
                message: "Development/test credentials cannot be used when FERQORA_ENV=production"
                    .to_string(),
            });
        }

        let raw_stripe_wh_secret = match read_secret_or_file(
            vars,
            "FERQORA_STRIPE_WEBHOOK_SECRET",
            "MISSING_STRIPE_WEBHOOK_SECRET",
        ) {
            Ok(v) => v,
            Err(_) if env != AppEnvironment::Production => {
                "whsec_default_sandbox_secret_min_32_bytes!".to_string()
            }
            Err(e) => return Err(e),
        };

        if env == AppEnvironment::Production
            && (raw_stripe_wh_secret.contains("dev_only")
                || raw_stripe_wh_secret.contains("default_sandbox")
                || raw_stripe_wh_secret.contains("override_me")
                || raw_stripe_wh_secret.contains("REPLACE_WITH"))
        {
            return Err(DomainError::Validation {
                code: "INSECURE_DEV_CREDENTIALS_IN_PRODUCTION",
                message: "Development/test credentials cannot be used when FERQORA_ENV=production"
                    .to_string(),
            });
        }

        let database_url = RedactedSecret::new(raw_db_url.clone())?;
        let master_key = RedactedSecret::new_min_entropy(raw_master_key.clone(), 32)?;
        let session_secret = RedactedSecret::new_min_entropy(raw_session_secret.clone(), 32)?;
        let stripe_webhook_secret = RedactedSecret::new_min_entropy(raw_stripe_wh_secret, 16)?;

        let db_max_connections: u32 = vars
            .get("FERQORA_DB_MAX_CONNECTIONS")
            .map(|v| {
                v.parse().map_err(|_| DomainError::Validation {
                    code: "INVALID_DB_MAX_CONNECTIONS",
                    message: "FERQORA_DB_MAX_CONNECTIONS must be a positive integer".to_string(),
                })
            })
            .transpose()?
            .unwrap_or(20);

        let request_timeout_ms: u64 = vars
            .get("FERQORA_REQUEST_TIMEOUT_MS")
            .map(|v| {
                v.parse().map_err(|_| DomainError::Validation {
                    code: "INVALID_REQUEST_TIMEOUT_MS",
                    message: "FERQORA_REQUEST_TIMEOUT_MS must be a positive integer".to_string(),
                })
            })
            .transpose()?
            .unwrap_or(15_000);

        if !(100..=120_000).contains(&request_timeout_ms) {
            return Err(DomainError::Validation {
                code: "OUT_OF_RANGE_REQUEST_TIMEOUT",
                message: "FERQORA_REQUEST_TIMEOUT_MS must be between 100 and 120000".to_string(),
            });
        }

        let max_body_bytes: usize = vars
            .get("FERQORA_MAX_BODY_BYTES")
            .map(|v| {
                v.parse().map_err(|_| DomainError::Validation {
                    code: "INVALID_MAX_BODY_BYTES",
                    message: "FERQORA_MAX_BODY_BYTES must be a positive integer".to_string(),
                })
            })
            .transpose()?
            .unwrap_or(1024 * 1024);

        let cors_allowed_origins: Vec<String> = vars
            .get("FERQORA_CORS_ALLOWED_ORIGINS")
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        if cors_allowed_origins.iter().any(|o| o == "*") {
            return Err(DomainError::Validation {
                code: "WILDCARD_CORS_FORBIDDEN",
                message: "Wildcard '*' is forbidden in FERQORA_CORS_ALLOWED_ORIGINS".to_string(),
            });
        }

        let trust_proxy_headers = vars
            .get("FERQORA_TRUST_PROXY_HEADERS")
            .is_some_and(|v| v == "true" || v == "1");

        let run_migrations_on_startup = vars
            .get("FERQORA_RUN_MIGRATIONS_ON_STARTUP")
            .is_none_or(|v| v == "true" || v == "1");

        let otel_service_name = vars
            .get("FERQORA_OTEL_SERVICE_NAME")
            .cloned()
            .unwrap_or_else(|| "ferqora-api".to_string());

        let cfg = Self {
            env,
            bind_addr,
            database_url,
            master_key,
            session_secret,
            stripe_webhook_secret,
            db_max_connections,
            db_min_connections: 1,
            db_acquire_timeout_secs: vars
                .get("FERQORA_DB_ACQUIRE_TIMEOUT_SECS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(15),
            db_statement_timeout_ms: vars
                .get("FERQORA_DB_STATEMENT_TIMEOUT_MS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(15_000),
            db_lock_timeout_ms: vars
                .get("FERQORA_DB_LOCK_TIMEOUT_MS")
                .and_then(|v| v.parse().ok())
                .unwrap_or(10_000),
            request_timeout_ms,
            max_body_bytes,
            cors_allowed_origins,
            trust_proxy_headers,
            run_migrations_on_startup,
            otel_service_name,
        };

        cfg.db_pool_config().validate()?;
        Ok(cfg)
    }

    pub fn from_env() -> Result<Self, DomainError> {
        let vars: HashMap<String, String> = std::env::vars().collect();
        Self::from_map(&vars)
    }

    #[must_use]
    pub fn db_pool_config(&self) -> DbPoolConfig {
        DbPoolConfig {
            database_url: self.database_url.expose_secret().to_string(),
            max_connections: self.db_max_connections,
            min_connections: self.db_min_connections,
            acquire_timeout_secs: self.db_acquire_timeout_secs,
            statement_timeout_ms: self.db_statement_timeout_ms,
            lock_timeout_ms: self.db_lock_timeout_ms,
        }
    }
}

// =============================================================================
// 2. APPLICATION STATE & CENTRALIZED ERROR HANDLING
// =============================================================================

#[derive(Clone)]
pub struct ApiAppState {
    pub pool: PgPool,
    pub config: Arc<ApiConfig>,
}

impl ApiAppState {
    #[must_use]
    pub fn stripe_runtime(&self) -> StripeRuntimeContext {
        let app_env = match self.config.env {
            AppEnvironment::Development => "development",
            AppEnvironment::Test => "test",
            AppEnvironment::Staging => "staging",
            AppEnvironment::Production => "production",
        }
        .to_string();
        let test_api_base_url = if self.config.env == AppEnvironment::Production {
            None
        } else {
            std::env::var("FERQORA_STRIPE_API_BASE_URL_TEST_OVERRIDE")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        StripeRuntimeContext {
            app_env,
            master_key: self.config.master_key.clone(),
            master_key_version: 1,
            test_api_base_url,
        }
    }
}

pub struct HttpAppError {
    pub status: StatusCode,
    pub envelope: ApiErrorEnvelope,
}

impl HttpAppError {
    #[must_use]
    pub fn from_domain(err: DomainError, request_id: RequestId) -> Self {
        match err {
            DomainError::Validation { code, message } => {
                let status = if matches!(
                    code,
                    "SHIPPING_NOT_CONFIGURED_FOR_DESTINATION"
                        | "SHIPPING_UNAVAILABLE"
                        | "SHIPPING_METHOD_INELIGIBLE"
                        | "SHIPPING_WEIGHT_OVERFLOW"
                        | "SHIPPING_ADDRESS_REQUIRED"
                        | "TAX_NOT_CONFIGURED_FOR_JURISDICTION"
                        | "NEGATIVE_INVENTORY_FORBIDDEN"
                        | "VARIANT_NOT_PUBLISHED"
                        | "VARIANT_PRICE_MISSING_FOR_CURRENCY"
                ) {
                    StatusCode::UNPROCESSABLE_ENTITY
                } else {
                    StatusCode::BAD_REQUEST
                };
                Self {
                    status,
                    envelope: ApiErrorEnvelope::new(code, message, request_id),
                }
            }
            DomainError::Unauthorized { code, message } => Self {
                status: StatusCode::UNAUTHORIZED,
                envelope: ApiErrorEnvelope::new(code, message, request_id),
            },
            DomainError::Forbidden { code, message } => Self {
                status: StatusCode::FORBIDDEN,
                envelope: ApiErrorEnvelope::new(code, message, request_id),
            },
            DomainError::NotFound { code, message } => Self {
                status: StatusCode::NOT_FOUND,
                envelope: ApiErrorEnvelope::new(code, message, request_id),
            },
            DomainError::Conflict { code, message } => Self {
                status: StatusCode::CONFLICT,
                envelope: ApiErrorEnvelope::new(code, message, request_id),
            },
            DomainError::CurrencyMismatch { .. }
            | DomainError::ArithmeticOverflow
            | DomainError::InvalidAllocationWeights
            | DomainError::InvalidStateTransition { .. }
            | DomainError::OrderCancellationForbidden { .. } => Self {
                status: StatusCode::CONFLICT,
                envelope: ApiErrorEnvelope::new(
                    "DOMAIN_INVARIANT_VIOLATION",
                    err.to_string(),
                    request_id,
                ),
            },
            DomainError::WebhookTimestampExpired | DomainError::WebhookSignatureInvalid => Self {
                status: StatusCode::BAD_REQUEST,
                envelope: ApiErrorEnvelope::new(
                    "WEBHOOK_VERIFICATION_FAILED",
                    err.to_string(),
                    request_id,
                ),
            },
            DomainError::SsrfBlockedIp(_) => Self {
                status: StatusCode::BAD_REQUEST,
                envelope: ApiErrorEnvelope::new(
                    "SSRF_BLOCKED_TARGET",
                    "Target URL is not permitted",
                    request_id,
                ),
            },
            DomainError::Database(internal_msg) => {
                tracing::error!(request_id = %request_id, db_error = %internal_msg, "Internal database error");
                Self {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    envelope: ApiErrorEnvelope::new(
                        "INTERNAL_SERVER_ERROR",
                        "An unexpected internal error occurred",
                        request_id,
                    ),
                }
            }
        }
    }
}

impl IntoResponse for HttpAppError {
    fn into_response(self) -> Response {
        (self.status, Json(self.envelope)).into_response()
    }
}

// =============================================================================
// 3. SECURITY, CORS, TIMEOUT & OPENTELEMETRY TRACE MIDDLEWARE
// =============================================================================

async fn security_and_telemetry_middleware(
    State(state): State<ApiAppState>,
    mut req: Request,
    next: Next,
) -> Response {
    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| RequestId::from_str(s).ok())
        .unwrap_or_default();

    let correlation_id = req
        .headers()
        .get("x-correlation-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| CorrelationId::from_str(s).ok())
        .unwrap_or_default();

    let client_ip = if state.config.trust_proxy_headers {
        req.headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(|s| s.trim().to_string())
    } else {
        None
    };

    let method = req.method().clone();
    let path = req.uri().path().to_string();

    let origin_header = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);

    if let Some(ref origin) = origin_header {
        if !state.config.cors_allowed_origins.contains(origin) {
            let err = HttpAppError {
                status: StatusCode::FORBIDDEN,
                envelope: ApiErrorEnvelope::new(
                    "CORS_ORIGIN_DENIED",
                    "Cross-origin request from untrusted origin is forbidden",
                    request_id,
                ),
            };
            let mut resp = err.into_response();
            attach_security_headers(
                &mut resp,
                &state.config,
                request_id,
                correlation_id,
                None,
                &path,
            );
            return resp;
        }
        if method == Method::OPTIONS {
            let mut resp = StatusCode::NO_CONTENT.into_response();
            attach_security_headers(
                &mut resp,
                &state.config,
                request_id,
                correlation_id,
                Some(origin),
                &path,
            );
            return resp;
        }
    }

    req.extensions_mut().insert(RequestTraceContext::new(
        Some(request_id),
        Some(correlation_id),
        None,
    ));

    let span = tracing::info_span!(
        "http_request",
        otel.service.name = %state.config.otel_service_name,
        otel.name = %format!("{method} {path}"),
        http.method = %method,
        http.route = %path,
        request_id = %request_id,
        correlation_id = %correlation_id,
        client.ip = ?client_ip,
    );
    let _enter = span.enter();

    let timeout_dur = Duration::from_millis(state.config.request_timeout_ms);
    let mut response = match tokio::time::timeout(timeout_dur, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => HttpAppError {
            status: StatusCode::GATEWAY_TIMEOUT,
            envelope: ApiErrorEnvelope::new(
                "REQUEST_TIMEOUT",
                "Request exceeded configured server timeout",
                request_id,
            ),
        }
        .into_response(),
    };

    attach_security_headers(
        &mut response,
        &state.config,
        request_id,
        correlation_id,
        origin_header.as_deref(),
        &path,
    );
    response
}

fn attach_security_headers(
    response: &mut Response,
    config: &ApiConfig,
    request_id: RequestId,
    correlation_id: CorrelationId,
    allowed_origin: Option<&str>,
    path: &str,
) {
    let headers = response.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&request_id.to_string()) {
        headers.insert(HeaderName::from_static("x-request-id"), v);
    }
    if let Ok(v) = HeaderValue::from_str(&correlation_id.to_string()) {
        headers.insert(HeaderName::from_static("x-correlation-id"), v);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );

    if path.starts_with("/api/v1/admin") || path.starts_with("/api/v1/integrations") {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }

    if config.env.is_production_like() {
        headers.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=63072000; includeSubDomains; preload"),
        );
    }

    if let Some(origin) = allowed_origin {
        if let Ok(v) = HeaderValue::from_str(origin) {
            headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
            headers.insert(header::VARY, HeaderValue::from_static("Origin"));
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
            );
            headers.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static(
                    "Authorization, Content-Type, Idempotency-Key, If-None-Match, X-Ferqora-Publishable-Key, X-Ferqora-Cart-Token, X-Ferqora-Guest-Order-Token, X-Request-Id, X-Correlation-Id, X-Step-Up-Verified",
                ),
            );
            headers.insert(
                header::ACCESS_CONTROL_EXPOSE_HEADERS,
                HeaderValue::from_static(
                    "X-Request-Id, X-Correlation-Id, ETag, X-Ferqora-Cart-Token",
                ),
            );
        }
    }
}

// =============================================================================
// 4. ROUTER CONSTRUCTION
// =============================================================================

const MAX_ACTIVE_RATE_LIMIT_BUCKETS: usize = 4096;
type RateLimitBucketMap = HashMap<(StoreId, String), VecDeque<Instant>>;

#[derive(Clone)]
struct GuestLookupRateLimiter {
    max_per_caller: usize,
    max_per_store: usize,
    window: Duration,
    buckets: Arc<Mutex<RateLimitBucketMap>>,
}

impl GuestLookupRateLimiter {
    fn new(max_per_caller: usize, max_per_store: usize, window: Duration) -> Self {
        Self {
            max_per_caller,
            max_per_store,
            window,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn prune_queue(queue: &mut VecDeque<Instant>, now: Instant, window: Duration) {
        while let Some(&ts) = queue.front() {
            if now.duration_since(ts) >= window {
                queue.pop_front();
            } else {
                break;
            }
        }
    }

    fn check_and_record(
        &self,
        store_id: StoreId,
        order_number: &str,
        raw_token: &str,
        trusted_client_ip: Option<&str>,
    ) -> bool {
        let now = Instant::now();
        let mut guard = match self.buckets.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        let ord_norm = order_number.trim().to_ascii_uppercase();
        let ord_hash = sha256_token_hex(&ord_norm);
        let ord_key = (store_id, format!("ord:{}", &ord_hash[..16]));
        let tok_hash = sha256_token_hex(raw_token.trim());
        let tok_key = (store_id, format!("tok:{}", &tok_hash[..16]));
        let store_key = (store_id, "store_total".to_string());
        let ip_key = trusted_client_ip
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|ip| {
                let ip_hash = sha256_token_hex(ip);
                (store_id, format!("ip:{}", &ip_hash[..16]))
            });

        // Bounded capacity management: evict expired buckets before inserting if at capacity
        if guard.len() >= MAX_ACTIVE_RATE_LIMIT_BUCKETS {
            let win = self.window;
            guard.retain(|_, q| {
                Self::prune_queue(q, now, win);
                !q.is_empty()
            });
            if guard.len() >= MAX_ACTIVE_RATE_LIMIT_BUCKETS {
                if let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(now))
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest_key);
                }
            }
        }

        // Check per-order bucket (blocks brute-forcing tokens for one specific order_number)
        {
            let q = guard.entry(ord_key.clone()).or_default();
            Self::prune_queue(q, now, self.window);
            if q.len() >= self.max_per_caller {
                return false;
            }
        }

        // Check per-token bucket (blocks spraying one token across many order_numbers)
        {
            let q = guard.entry(tok_key.clone()).or_default();
            Self::prune_queue(q, now, self.window);
            if q.len() >= self.max_per_caller {
                return false;
            }
        }

        // Check per-IP bucket when trusted proxy headers are enabled
        if let Some(ref ik) = ip_key {
            let q = guard.entry(ik.clone()).or_default();
            Self::prune_queue(q, now, self.window);
            if q.len() >= self.max_per_caller {
                return false;
            }
        }

        // Check store-wide safety ceiling so one store cannot starve server resources
        {
            let q = guard.entry(store_key.clone()).or_default();
            Self::prune_queue(q, now, self.window);
            if q.len() >= self.max_per_store {
                return false;
            }
        }

        // All buckets passed; record attempt
        guard.entry(ord_key).or_default().push_back(now);
        guard.entry(tok_key).or_default().push_back(now);
        if let Some(ik) = ip_key {
            guard.entry(ik).or_default().push_back(now);
        }
        guard.entry(store_key).or_default().push_back(now);
        true
    }
}

type AuthRateLimitBucketMap = HashMap<String, VecDeque<Instant>>;

#[derive(Clone)]
struct AdminAuthRateLimiter {
    max_per_identity: usize,
    max_per_ip: usize,
    window: Duration,
    buckets: Arc<Mutex<AuthRateLimitBucketMap>>,
}

impl AdminAuthRateLimiter {
    fn new(max_per_identity: usize, max_per_ip: usize, window: Duration) -> Self {
        Self {
            max_per_identity,
            max_per_ip,
            window,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn check_and_record(&self, identity_key: &str, trusted_client_ip: Option<&str>) -> bool {
        let now = Instant::now();
        let mut guard = match self.buckets.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };

        let id_hash = sha256_token_hex(&identity_key.trim().to_ascii_lowercase());
        let id_bucket = format!("acct:{}", &id_hash[..16]);
        let ip_bucket = trusted_client_ip
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|ip| {
                let ip_hash = sha256_token_hex(ip);
                format!("ip:{}", &ip_hash[..16])
            });

        if guard.len() >= MAX_ACTIVE_RATE_LIMIT_BUCKETS {
            let win = self.window;
            guard.retain(|_, q| {
                GuestLookupRateLimiter::prune_queue(q, now, win);
                !q.is_empty()
            });
            if guard.len() >= MAX_ACTIVE_RATE_LIMIT_BUCKETS {
                if let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(now))
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest_key);
                }
            }
        }

        {
            let q = guard.entry(id_bucket.clone()).or_default();
            GuestLookupRateLimiter::prune_queue(q, now, self.window);
            if q.len() >= self.max_per_identity {
                return false;
            }
        }

        if let Some(ref ip_b) = ip_bucket {
            let q = guard.entry(ip_b.clone()).or_default();
            GuestLookupRateLimiter::prune_queue(q, now, self.window);
            if q.len() >= self.max_per_ip {
                return false;
            }
        }

        guard.entry(id_bucket).or_default().push_back(now);
        if let Some(ip_b) = ip_bucket {
            guard.entry(ip_b).or_default().push_back(now);
        }
        true
    }
}

pub fn build_api_router(state: ApiAppState) -> Router {
    let max_body = state.config.max_body_bytes;
    let guest_lookup_limiter = GuestLookupRateLimiter::new(20, 200, Duration::from_secs(60));
    let admin_auth_limiter = AdminAuthRateLimiter::new(10, 20, Duration::from_secs(60));

    Router::new()
        // Health & Readiness Probes
        .route("/healthz", get(handle_healthz))
        .route("/readyz", get(handle_readyz))
        // Storefront v1 Implemented Commerce Vertical Slice Routes
        .route(
            "/api/v1/storefront/products",
            get(handle_storefront_list_products),
        )
        .route(
            "/api/v1/storefront/products/{handle}",
            get(handle_storefront_get_product_by_handle),
        )
        .route(
            "/api/v1/storefront/themes/layouts/{page_key}",
            get(handle_storefront_get_theme_layout),
        )
        .route(
            "/api/v1/storefront/carts",
            post(handle_storefront_create_cart),
        )
        .route(
            "/api/v1/storefront/carts/{cart_id}",
            get(handle_storefront_get_cart),
        )
        .route(
            "/api/v1/storefront/carts/{cart_id}/lines",
            post(handle_storefront_add_cart_line),
        )
        .route(
            "/api/v1/storefront/carts/{cart_id}/lines/{line_id}",
            patch(handle_storefront_update_cart_line).delete(handle_storefront_remove_cart_line),
        )
        .route(
            "/api/v1/storefront/checkouts",
            post(handle_storefront_create_or_quote_checkout),
        )
        .route(
            "/api/v1/storefront/checkouts/{checkout_id}",
            get(handle_storefront_get_checkout),
        )
        .route(
            "/api/v1/storefront/checkouts/{checkout_id}/confirm",
            post(handle_storefront_confirm_checkout),
        )
        .route(
            "/api/v1/storefront/payments/config",
            get(handle_storefront_get_payment_config),
        )
        .route(
            "/api/v1/storefront/payments/{payment_intent_id}/reconcile",
            post(handle_storefront_reconcile_payment_intent),
        )
        .route(
            "/api/v1/storefront/webhooks/payments/{provider}",
            post(handle_storefront_provider_webhook),
        )
        .route(
            "/api/v1/integrations/payments/stripe/webhook",
            post(handle_stripe_integration_webhook),
        )
        // Storefront v1 Catalog, Cart Coupons, Shipping Quotes, Guest Order Lookup & Phase-4 Theme
        .route(
            "/api/v1/storefront/categories",
            get(handle_storefront_list_categories),
        )
        .route(
            "/api/v1/storefront/theme",
            get(handle_storefront_get_active_theme),
        )
        .route(
            "/api/v1/storefront/carts/{cart_id}/coupons",
            post(handle_storefront_apply_cart_coupon).delete(handle_storefront_remove_cart_coupon),
        )
        .route(
            "/api/v1/storefront/shipping/quotes",
            post(handle_storefront_quote_shipping_options),
        )
        .route(
            "/api/v1/storefront/orders/lookup",
            get(handle_storefront_lookup_guest_order),
        )
        .route(
            "/api/v1/storefront/sitemap.xml",
            get(handle_storefront_sitemap_xml),
        )
        // P5-12B Global Geography Registry & Storefront Address / Market-Access Routes
        .route(
            "/api/v1/geography/countries",
            get(handle_geography_list_countries),
        )
        .route(
            "/api/v1/geography/countries/{code}/subdivisions",
            get(handle_geography_list_subdivisions),
        )
        .route(
            "/api/v1/storefront/addresses/validate",
            post(handle_storefront_validate_address),
        )
        .route(
            "/api/v1/storefront/carts/{cart_id}/destination",
            patch(handle_storefront_update_cart_destination),
        )
        .route(
            "/api/v1/storefront/market-access/evaluate",
            post(handle_storefront_evaluate_market_access),
        )
        // P5-12B Admin Market Access, Platform Country Readiness & Product Restrictions
        .route(
            "/api/v1/admin/markets/platform-readiness",
            get(handle_admin_list_platform_readiness),
        )
        .route(
            "/api/v1/admin/markets/platform-readiness/{country_code}",
            put(handle_admin_mutate_platform_readiness_blocked),
        )
        .route(
            "/api/v1/admin/markets/policy",
            get(handle_admin_get_market_policy).put(handle_admin_upsert_market_policy),
        )
        // P5-12C Global Tax & Payment Provider Governance & Capabilities
        .route(
            "/api/v1/admin/tax/providers",
            get(handle_admin_list_tax_providers),
        )
        .route(
            "/api/v1/admin/tax/providers/{provider_id}",
            put(handle_admin_upsert_tax_provider),
        )
        .route(
            "/api/v1/admin/tax/jurisdictions",
            get(handle_admin_list_tax_jurisdictions),
        )
        .route(
            "/api/v1/admin/tax/jurisdictions/{country_code}",
            put(handle_admin_upsert_tax_jurisdiction),
        )
        .route(
            "/api/v1/admin/tax/audits",
            get(handle_admin_list_tax_audits),
        )
        .route(
            "/api/v1/storefront/tax/quote",
            post(handle_storefront_tax_quote),
        )
        .route(
            "/api/v1/admin/payments/providers",
            get(handle_admin_list_payment_providers),
        )
        .route(
            "/api/v1/admin/payments/providers/{provider_id}",
            put(handle_admin_upsert_payment_provider),
        )
        .route(
            "/api/v1/storefront/payments/capabilities",
            get(handle_storefront_payment_capabilities),
        )
        // P5-12D Global Privacy & Data Governance + Storefront Privacy Portal
        .route(
            "/api/v1/admin/privacy/inventory",
            get(handle_admin_privacy_inventory),
        )
        .route(
            "/api/v1/admin/privacy/dsar",
            get(handle_admin_list_dsar).post(handle_admin_create_dsar),
        )
        .route(
            "/api/v1/admin/privacy/dsar/{dsar_id}",
            get(handle_admin_get_dsar),
        )
        .route(
            "/api/v1/admin/privacy/dsar/{dsar_id}/verify",
            post(handle_admin_verify_dsar),
        )
        .route(
            "/api/v1/admin/privacy/dsar/{dsar_id}/export",
            post(handle_admin_generate_dsar_export),
        )
        .route(
            "/api/v1/admin/privacy/exports/{export_id}/download",
            get(handle_admin_download_privacy_export),
        )
        .route(
            "/api/v1/admin/privacy/dsar/{dsar_id}/rectify",
            post(handle_admin_rectify_dsar),
        )
        .route(
            "/api/v1/admin/privacy/dsar/{dsar_id}/erase",
            post(handle_admin_erase_dsar),
        )
        .route(
            "/api/v1/admin/privacy/tombstones/reapply",
            post(handle_admin_reapply_tombstones),
        )
        .route(
            "/api/v1/admin/privacy/retention-policies",
            get(handle_admin_list_retention_policies).put(handle_admin_upsert_retention_policy),
        )
        .route(
            "/api/v1/admin/privacy/retention-policies/evaluate",
            post(handle_admin_evaluate_retention_policy),
        )
        .route(
            "/api/v1/admin/privacy/legal-holds",
            get(handle_admin_list_legal_holds).post(handle_admin_create_legal_hold),
        )
        .route(
            "/api/v1/admin/privacy/legal-holds/{hold_id}/release",
            post(handle_admin_release_legal_hold),
        )
        .route(
            "/api/v1/admin/privacy/regions",
            get(handle_admin_list_privacy_regions),
        )
        .route(
            "/api/v1/admin/privacy/regions/{region_code}",
            put(handle_admin_upsert_privacy_region),
        )
        .route(
            "/api/v1/admin/privacy/audits",
            get(handle_admin_list_privacy_audits),
        )
        .route(
            "/api/v1/storefront/privacy/dsar",
            post(handle_storefront_create_dsar),
        )
        .route(
            "/api/v1/storefront/privacy/dsar/{dsar_id}",
            get(handle_storefront_get_dsar),
        )
        .route(
            "/api/v1/storefront/privacy/dsar/{dsar_id}/verify",
            post(handle_storefront_verify_dsar),
        )
        .route(
            "/api/v1/storefront/privacy/exports/{export_id}/download",
            get(handle_storefront_download_export),
        )
        .route(
            "/api/v1/storefront/privacy/preferences",
            get(handle_storefront_get_preferences).put(handle_storefront_update_preferences),
        )
        // P5-12E Global Merchant Experience: Localization, Translations & Customs Metadata
        .route(
            "/api/v1/admin/localization/settings",
            get(handle_admin_get_localization_settings)
                .put(handle_admin_upsert_localization_settings),
        )
        .route(
            "/api/v1/admin/localization/translations",
            get(handle_admin_list_translations).put(handle_admin_upsert_translation),
        )
        .route(
            "/api/v1/admin/localization/translations/{translation_id}/approve",
            post(handle_admin_approve_translation),
        )
        .route(
            "/api/v1/admin/localization/translations/{translation_id}/publish",
            post(handle_admin_publish_translation),
        )
        .route(
            "/api/v1/admin/localization/translations/export",
            get(handle_admin_export_translations),
        )
        .route(
            "/api/v1/admin/localization/translations/import",
            post(handle_admin_import_translations),
        )
        .route(
            "/api/v1/admin/products/variants/{variant_id}/customs",
            put(handle_admin_upsert_variant_customs),
        )
        .route(
            "/api/v1/storefront/localization",
            get(handle_storefront_localization),
        )
        .route(
            "/api/v1/admin/fx/providers",
            get(handle_admin_list_fx_providers),
        )
        .route(
            "/api/v1/admin/fx/providers/{provider_code}",
            put(handle_admin_upsert_fx_provider),
        )
        .route(
            "/api/v1/admin/fx/policy",
            get(handle_admin_get_fx_policy).put(handle_admin_upsert_fx_policy),
        )
        .route(
            "/api/v1/admin/fx/rates",
            get(handle_admin_list_fx_rates).post(handle_admin_record_fx_rate),
        )
        .route(
            "/api/v1/admin/fx/settlements",
            post(handle_admin_record_fx_settlement),
        )
        .route("/api/v1/admin/fx/audits", get(handle_admin_list_fx_audits))
        .route(
            "/api/v1/storefront/fx/capabilities",
            get(handle_storefront_fx_capabilities),
        )
        .route(
            "/api/v1/storefront/fx/display-preview",
            post(handle_storefront_fx_display_preview),
        )
        .route(
            "/api/v1/storefront/fx/quotes",
            post(handle_storefront_create_fx_quote),
        )
        // P5-12G-03 Read-Only Global Market Readiness API (ZERO mutation routes)
        .route(
            "/api/v1/admin/readiness/overview",
            get(handle_admin_get_readiness_overview),
        )
        .route(
            "/api/v1/admin/readiness/countries/{country_code}",
            get(handle_admin_get_readiness_country),
        )
        .route(
            "/api/v1/admin/readiness/matrix",
            get(handle_admin_list_readiness_matrix),
        )
        .route(
            "/api/v1/admin/readiness/evidence",
            get(handle_admin_list_readiness_evidence),
        )
        .route(
            "/api/v1/admin/readiness/approvals",
            get(handle_admin_list_readiness_approvals),
        )
        .route(
            "/api/v1/admin/readiness/audits",
            get(handle_admin_list_readiness_audits),
        )
        .route(
            "/api/v1/storefront/fx/quotes/{quote_id}",
            get(handle_storefront_get_fx_quote),
        )
        .route(
            "/api/v1/storefront/fx/quotes/{quote_id}/accept",
            post(handle_storefront_accept_fx_quote),
        )
        .route(
            "/api/v1/admin/markets/product-restrictions",
            get(handle_admin_list_product_restrictions)
                .put(handle_admin_upsert_product_restriction),
        )
        .route(
            "/api/v1/admin/markets/product-restrictions/{id}",
            delete(handle_admin_delete_product_restriction),
        )
        .route(
            "/api/v1/admin/markets/evaluate",
            post(handle_admin_evaluate_market_access),
        )
        .route(
            "/api/v1/admin/markets/audits",
            get(handle_admin_list_market_audits),
        )
        // Admin v1 Implemented Commerce Vertical Slice Routes
        .route(
            "/api/v1/admin/store",
            get(handle_admin_get_store).patch(handle_admin_update_store),
        )
        .route(
            "/api/v1/admin/products",
            get(handle_admin_list_products).post(handle_admin_create_product),
        )
        .route(
            "/api/v1/admin/products/{product_id}",
            get(handle_admin_get_product).patch(handle_admin_update_product),
        )
        .route(
            "/api/v1/admin/products/{product_id}/media",
            post(handle_admin_add_product_media),
        )
        .route(
            "/api/v1/admin/products/{product_id}/attributes",
            put(handle_admin_set_product_attributes),
        )
        .route(
            "/api/v1/admin/products/{product_id}/categories",
            post(handle_admin_associate_product_categories),
        )
        .route(
            "/api/v1/admin/inventory/locations",
            get(handle_admin_list_inventory_locations).post(handle_admin_create_inventory_location),
        )
        .route(
            "/api/v1/admin/inventory/locations/{location_id}",
            patch(handle_admin_update_inventory_location),
        )
        .route(
            "/api/v1/admin/inventory/balances",
            get(handle_admin_list_inventory_balances),
        )
        .route(
            "/api/v1/admin/inventory/stock",
            get(handle_admin_list_stock_levels),
        )
        .route(
            "/api/v1/admin/inventory/movements",
            get(handle_admin_list_stock_movements),
        )
        .route(
            "/api/v1/admin/inventory/adjustments",
            post(handle_admin_adjust_inventory),
        )
        .route(
            "/api/v1/admin/inventory/reconciliation-exceptions",
            get(handle_admin_list_reconciliation_exceptions),
        )
        .route(
            "/api/v1/admin/inventory/cycle-counts",
            get(handle_admin_list_cycle_counts).post(handle_admin_create_cycle_count),
        )
        .route(
            "/api/v1/admin/inventory/cycle-counts/{count_id}/submit",
            post(handle_admin_submit_cycle_count),
        )
        .route(
            "/api/v1/admin/inventory/cycle-counts/{count_id}/approve",
            post(handle_admin_approve_cycle_count),
        )
        .route(
            "/api/v1/admin/fulfillments",
            get(handle_admin_list_fulfillments).post(handle_admin_create_fulfillment_order),
        )
        .route(
            "/api/v1/admin/fulfillments/{fulfillment_id}",
            get(handle_admin_get_fulfillment_order).patch(handle_admin_update_fulfillment_order),
        )
        .route(
            "/api/v1/admin/fulfillments/{fulfillment_id}/shipments",
            post(handle_admin_create_shipment),
        )
        .route(
            "/api/v1/admin/fulfillments/{fulfillment_id}/shipments/{shipment_id}",
            patch(handle_admin_update_shipment),
        )
        .route(
            "/api/v1/admin/returns",
            get(handle_admin_list_returns).post(handle_admin_create_return),
        )
        .route(
            "/api/v1/admin/returns/{return_id}",
            get(handle_admin_get_return).patch(handle_admin_update_return),
        )
        .route(
            "/api/v1/admin/returns/{return_id}/inspect",
            post(handle_admin_inspect_return_line),
        )
        .route(
            "/api/v1/admin/returns/{return_id}/refund",
            post(handle_admin_request_return_refund),
        )
        .route(
            "/api/v1/admin/refunds/{refund_id}/reconcile",
            post(handle_admin_reconcile_refund),
        )
        .route("/api/v1/admin/orders", get(handle_admin_list_orders))
        .route(
            "/api/v1/admin/orders/{order_id}",
            get(handle_admin_get_order),
        )
        .route(
            "/api/v1/admin/orders/{order_id}/cancel",
            post(handle_admin_cancel_order),
        )
        .route(
            "/api/v1/admin/orders/{order_id}/fulfillments",
            post(handle_admin_create_fulfillment),
        )
        .route(
            "/api/v1/admin/orders/{order_id}/refunds",
            post(handle_admin_create_refund),
        )
        .route(
            "/api/v1/admin/orders/{order_id}/payments/manual-confirm",
            post(handle_admin_confirm_manual_payment),
        )
        .route(
            "/api/v1/admin/orders/{order_id}/payments/capture",
            post(handle_admin_capture_stripe_payment),
        )
        .route(
            "/api/v1/admin/orders/{order_id}/payments/cancel",
            post(handle_admin_cancel_stripe_payment),
        )
        .route(
            "/api/v1/admin/settings/payments/stripe",
            get(handle_admin_list_stripe_configs).put(handle_admin_upsert_stripe_config),
        )
        .route(
            "/api/v1/admin/settings/payments/stripe/rotate-secrets",
            post(handle_admin_rotate_stripe_secrets),
        )
        .route(
            "/api/v1/admin/settings/payments/stripe/{mode}",
            delete(handle_admin_revoke_stripe_config),
        )
        .route(
            "/api/v1/admin/settings/notifications/email",
            get(handle_admin_get_email_config).put(handle_admin_upsert_email_config),
        )
        .route(
            "/api/v1/admin/settings/notifications/email/test",
            post(handle_admin_send_test_email),
        )
        .route(
            "/api/v1/admin/notifications/email/deliveries",
            get(handle_admin_list_email_deliveries),
        )
        .route(
            "/api/v1/admin/onboarding",
            get(handle_admin_get_onboarding).put(handle_admin_update_onboarding),
        )
        // Wave 2: Community v1.1 (Theme Visual Editor, Inventory Routing, Gift Cards, Store Credit, Bulk Jobs, Analytics, Adapters)
        .route(
            "/api/v1/admin/themes/layouts/{page_key}",
            get(handle_admin_get_theme_layout).put(handle_admin_save_theme_layout_draft),
        )
        .route(
            "/api/v1/admin/themes/layouts/{page_key}/publish",
            post(handle_admin_publish_theme_layout),
        )
        .route(
            "/api/v1/admin/themes/layouts/{page_key}/revisions",
            get(handle_admin_list_theme_layout_revisions),
        )
        .route(
            "/api/v1/admin/themes/layouts/{page_key}/revisions/{version}/rollback",
            post(handle_admin_rollback_theme_layout),
        )
        .route(
            "/api/v1/admin/inventory/routing-policy",
            get(handle_admin_get_routing_policy).put(handle_admin_upsert_routing_policy),
        )
        .route(
            "/api/v1/admin/inventory/routing-policy/simulate",
            post(handle_admin_simulate_routing_policy),
        )
        .route(
            "/api/v1/admin/gift-cards",
            get(handle_admin_list_gift_cards).post(handle_admin_issue_gift_card),
        )
        .route(
            "/api/v1/admin/gift-cards/{gift_card_id}/redeem",
            post(handle_admin_redeem_gift_card),
        )
        .route(
            "/api/v1/admin/customers/{customer_id}/store-credit",
            get(handle_admin_get_customer_store_credit)
                .post(handle_admin_record_customer_store_credit),
        )
        .route(
            "/api/v1/admin/bulk-jobs",
            get(handle_admin_list_bulk_jobs).post(handle_admin_create_bulk_job),
        )
        .route(
            "/api/v1/admin/bulk-jobs/{job_id}",
            get(handle_admin_get_bulk_job),
        )
        .route(
            "/api/v1/admin/analytics/cohorts",
            get(handle_admin_get_cohort_analytics),
        )
        .route(
            "/api/v1/admin/analytics/funnel",
            get(handle_admin_get_funnel_analytics),
        )
        .route(
            "/api/v1/admin/analytics/refresh",
            post(handle_admin_refresh_analytics),
        )
        .route(
            "/api/v1/admin/adapters/{adapter_kind}",
            get(handle_admin_get_adapter_config).put(handle_admin_upsert_adapter_config),
        )
        // Wave 3 Enterprise v2.0 Routes (M3.1–M3.6)
        .route(
            "/api/v2/storefront/graphql",
            post(handle_storefront_graphql_v2),
        )
        .route(
            "/api/v1/admin/b2b/organizations",
            get(handle_admin_list_b2b_orgs).post(handle_admin_create_b2b_org),
        )
        .route(
            "/api/v1/admin/b2b/organizations/{organization_id}/members",
            post(handle_admin_add_b2b_member),
        )
        .route(
            "/api/v1/admin/b2b/quotes",
            post(handle_admin_create_b2b_quote),
        )
        .route(
            "/api/v1/admin/b2b/quotes/{quote_id}/convert",
            post(handle_admin_convert_b2b_quote),
        )
        .route(
            "/api/v1/admin/catalog/bundles",
            get(handle_admin_list_bundles).put(handle_admin_upsert_bundle),
        )
        .route(
            "/api/v1/admin/inventory/bundles/reserve",
            post(handle_admin_reserve_bundle),
        )
        .route(
            "/api/v1/admin/extensions/wasm-hooks",
            post(handle_admin_register_wasm_hook),
        )
        .route(
            "/api/v1/admin/extensions/wasm-hooks/{hook_id}/execute",
            post(handle_admin_execute_wasm_hook),
        )
        .route(
            "/api/v1/admin/pos/registers",
            post(handle_admin_create_pos_register),
        )
        .route(
            "/api/v1/admin/pos/shifts",
            post(handle_admin_open_pos_shift),
        )
        .route(
            "/api/v1/admin/pos/shifts/{shift_id}/offline-sync",
            post(handle_admin_sync_pos_offline),
        )
        .route(
            "/api/v1/admin/pos/shifts/{shift_id}/close",
            post(handle_admin_close_pos_shift),
        )
        .route(
            "/api/v1/admin/enterprise/sso-providers",
            put(handle_admin_upsert_sso_provider),
        )
        .route(
            "/api/v1/admin/enterprise/scim/users",
            post(handle_admin_scim_upsert_user),
        )
        .route(
            "/api/v1/admin/tax/einvoices",
            post(handle_admin_issue_einvoice),
        )
        .route(
            "/api/v1/admin/enterprise/siem/sinks/{sink_kind}",
            put(handle_admin_upsert_siem_sink),
        )
        .route(
            "/api/v1/admin/enterprise/siem/audit-export",
            get(handle_admin_export_siem_audit),
        )
        .route(
            "/api/v1/admin/customers/{customer_id}/anonymize",
            post(handle_admin_anonymize_customer),
        )
        .route(
            "/api/v1/admin/audit-events",
            get(handle_admin_list_audit_events),
        )
        // Admin v1 Authentication & MFA Routes (P4-01 + P4-03)
        .route("/api/v1/admin/auth/login", post(handle_admin_auth_login))
        .route(
            "/api/v1/admin/auth/mfa/verify",
            post(handle_admin_auth_mfa_verify),
        )
        .route("/api/v1/admin/auth/me", get(handle_admin_auth_me))
        .route("/api/v1/admin/auth/logout", post(handle_admin_auth_logout))
        // Admin v1 Analytics, Categories, Customers, Themes, Apps & Webhooks (P4-03)
        .route(
            "/api/v1/admin/analytics/overview",
            get(handle_admin_analytics_overview),
        )
        .route(
            "/api/v1/admin/categories",
            get(handle_admin_list_categories).post(handle_admin_create_category),
        )
        .route("/api/v1/admin/customers", get(handle_admin_list_customers))
        .route(
            "/api/v1/admin/customers/{customer_id}",
            get(handle_admin_get_customer),
        )
        .route(
            "/api/v1/admin/themes",
            get(handle_admin_list_themes).put(handle_admin_upsert_theme_draft),
        )
        .route(
            "/api/v1/admin/themes/{theme_id}/publish",
            post(handle_admin_publish_theme),
        )
        .route(
            "/api/v1/admin/themes/{theme_id}/unpublish",
            post(handle_admin_unpublish_theme),
        )
        .route(
            "/api/v1/admin/apps/{app_id}/status",
            patch(handle_admin_update_app_status),
        )
        .route(
            "/api/v1/admin/webhooks/subscriptions",
            get(handle_admin_list_webhook_subscriptions)
                .post(handle_admin_create_webhook_subscription),
        )
        .route(
            "/api/v1/admin/webhooks/subscriptions/{subscription_id}/rotate-secret",
            post(handle_admin_rotate_webhook_secret),
        )
        .route(
            "/api/v1/admin/webhooks/deliveries",
            get(handle_admin_list_webhook_deliveries),
        )
        .route(
            "/api/v1/admin/webhooks/deliveries/{delivery_id}/redrive",
            post(handle_admin_redrive_webhook_delivery),
        )
        .route(
            "/api/v1/admin/orders/{order_id}/returns",
            post(handle_admin_create_order_return),
        )
        .route(
            "/api/v1/admin/price-lists",
            get(handle_admin_list_price_lists).post(handle_admin_create_price_list),
        )
        .route(
            "/api/v1/admin/price-lists/{list_id}/prices",
            get(handle_admin_list_prices_for_list).post(handle_admin_upsert_price_entry),
        )
        .route(
            "/api/v1/admin/pricing/preview",
            post(handle_admin_pricing_preview),
        )
        .route(
            "/api/v1/admin/promotions",
            get(handle_admin_list_promotions).post(handle_admin_create_promotion),
        )
        .route(
            "/api/v1/admin/promotions/{promotion_id}",
            patch(handle_admin_update_promotion),
        )
        .route(
            "/api/v1/admin/shipping/zones",
            get(handle_admin_list_shipping_zones).post(handle_admin_create_shipping_zone),
        )
        .route(
            "/api/v1/admin/shipping/zones/{zone_id}",
            patch(handle_admin_update_shipping_zone),
        )
        .route(
            "/api/v1/admin/shipping/methods",
            post(handle_admin_create_shipping_method),
        )
        .route(
            "/api/v1/admin/shipping/methods/{method_id}",
            patch(handle_admin_update_shipping_method),
        )
        .route(
            "/api/v1/admin/shipping/rates",
            post(handle_admin_create_shipping_rate),
        )
        .route(
            "/api/v1/admin/shipping/rates/{rate_id}",
            patch(handle_admin_update_shipping_rate),
        )
        .route(
            "/api/v1/admin/tax/zones",
            get(handle_admin_list_tax_zones).post(handle_admin_create_tax_zone),
        )
        .route(
            "/api/v1/admin/tax/zones/{zone_id}",
            patch(handle_admin_update_tax_zone),
        )
        .route(
            "/api/v1/admin/tax/rules",
            get(handle_admin_list_tax_rules).post(handle_admin_create_tax_rule),
        )
        .route(
            "/api/v1/admin/tax/rules/{rule_id}",
            patch(handle_admin_update_tax_rule),
        )
        .route(
            "/api/v1/admin/tax/exemptions",
            post(handle_admin_create_tax_exemption),
        )
        .route("/api/v1/admin/tax/preview", post(handle_admin_preview_tax))
        .route(
            "/api/v1/admin/apps",
            get(handle_admin_list_installed_apps).post(handle_admin_install_app),
        )
        // Integrations v1 Routes
        .route(
            "/api/v1/integrations/orders",
            get(handle_integration_list_orders),
        )
        .route(
            "/api/v1/integrations/orders/{order_id}/fulfillments",
            post(handle_integration_create_fulfillment),
        )
        .route(
            "/api/v1/integrations/inventory/balances",
            put(handle_integration_sync_inventory_balance),
        )
        .route(
            "/api/v1/integrations/webhooks/subscriptions",
            get(handle_integration_list_webhook_subscriptions)
                .post(handle_integration_create_webhook_subscription),
        )
        .fallback(handle_not_found_fallback)
        .layer(Extension(guest_lookup_limiter))
        .layer(Extension(admin_auth_limiter))
        .layer(DefaultBodyLimit::max(max_body))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_and_telemetry_middleware,
        ))
        .with_state(state)
}

pub async fn serve_with_shutdown<F>(
    listener: TcpListener,
    app: Router,
    shutdown_signal: F,
) -> std::io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal)
        .await
}

async fn handle_healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "ok",
            "service": "ferqora-api",
            "version": env!("CARGO_PKG_VERSION")
        })),
    )
}

async fn handle_readyz(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
) -> Result<impl IntoResponse, HttpAppError> {
    let ping: Result<(i32,), _> = sqlx::query_as("SELECT 1").fetch_one(&state.pool).await;
    if ping.is_err() {
        return Err(HttpAppError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            envelope: ApiErrorEnvelope::new(
                "DATABASE_UNAVAILABLE",
                "PostgreSQL readiness check failed",
                trace.request_id,
            ),
        });
    }

    let current_ver = MigrationRunner::current_version(&state.pool)
        .await
        .unwrap_or(0);
    if current_ver < LATEST_SCHEMA_VERSION {
        return Err(HttpAppError {
            status: StatusCode::SERVICE_UNAVAILABLE,
            envelope: ApiErrorEnvelope::new(
                "SCHEMA_VERSION_BEHIND",
                format!(
                    "Database schema version ({current_ver}) is behind expected ({LATEST_SCHEMA_VERSION})"
                ),
                trace.request_id,
            ),
        });
    }

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "ready",
            "schema_version": current_ver
        })),
    ))
}

// =============================================================================
// 5. AUTHENTICATION & HEADER EXTRACTION HELPERS
// =============================================================================

async fn extract_storefront_principal(
    pool: &PgPool,
    headers: &HeaderMap,
) -> Result<PrincipalContext, DomainError> {
    let raw_key = headers
        .get("x-ferqora-publishable-key")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| DomainError::Unauthorized {
            code: "MISSING_PUBLISHABLE_KEY",
            message: "Missing required X-Ferqora-Publishable-Key header".to_string(),
        })?;
    PgIdentityRepository::authenticate_storefront_key(pool, raw_key).await
}

pub(crate) fn extract_cart_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-ferqora-cart-token")
        .and_then(|v| v.to_str().ok())
}

fn extract_bearer_token(headers: &HeaderMap) -> Result<&str, DomainError> {
    let auth_val = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| DomainError::Unauthorized {
            code: "MISSING_BEARER_TOKEN",
            message: "Missing Authorization: Bearer token".to_string(),
        })?;
    auth_val
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DomainError::Unauthorized {
            code: "MALFORMED_BEARER_TOKEN",
            message: "Authorization header must use 'Bearer <token>' format".to_string(),
        })
}

async fn extract_staff_principal(
    pool: &PgPool,
    headers: &HeaderMap,
) -> Result<PrincipalContext, DomainError> {
    let token = extract_bearer_token(headers)?;
    PgIdentityRepository::authenticate_staff_session(pool, token).await
}

fn staff_user_id(principal: &PrincipalContext) -> UserId {
    match principal {
        PrincipalContext::StaffSession { user_id, .. } => *user_id,
        _ => UserId::new(),
    }
}

async fn extract_integration_principal(
    pool: &PgPool,
    headers: &HeaderMap,
) -> Result<PrincipalContext, DomainError> {
    let token = extract_bearer_token(headers)?;
    PgIdentityRepository::authenticate_integration_key(pool, token).await
}

fn integration_actor_label(principal: &PrincipalContext) -> String {
    match principal {
        PrincipalContext::IntegrationApp { app_or_key_id, .. } => {
            format!("api_key:{app_or_key_id}")
        }
        _ => "api_key:unknown".to_string(),
    }
}

fn require_step_up_header(
    headers: &HeaderMap,
    request_id: RequestId,
    action_desc: &str,
) -> Result<(), HttpAppError> {
    let raw = headers
        .get("x-step-up-verified")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            HttpAppError::from_domain(
                DomainError::Forbidden {
                    code: "MISSING_STEP_UP_HEADER",
                    message: format!("{action_desc} requires X-Step-Up-Verified header"),
                },
                request_id,
            )
        })?;
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("false")
        || trimmed == "0"
        || trimmed.eq_ignore_ascii_case("no")
    {
        return Err(HttpAppError::from_domain(
            DomainError::Forbidden {
                code: "INVALID_STEP_UP_HEADER",
                message: format!("{action_desc} requires a valid X-Step-Up-Verified proof"),
            },
            request_id,
        ));
    }
    Ok(())
}

fn extract_idempotency_key(headers: &HeaderMap) -> Result<String, DomainError> {
    let raw = headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| DomainError::Validation {
            code: "MISSING_IDEMPOTENCY_KEY",
            message: "Mutating endpoint requires Idempotency-Key header".to_string(),
        })?;
    PgIdempotencyStore::validate_key(raw)?;
    Ok(raw.trim().to_string())
}

// =============================================================================
// 6. STOREFRONT HANDLERS (P2-01, P2-02, P2-03)
// =============================================================================

#[derive(Debug, Deserialize)]
struct ListQueryParams {
    limit: Option<u32>,
    status: Option<String>,
}

#[derive(Debug, Deserialize)]
struct StorefrontListProductsParams {
    limit: Option<u32>,
    q: Option<String>,
    search: Option<String>,
    category: Option<String>,
    category_handle: Option<String>,
    sort: Option<String>,
    cursor: Option<String>,
    country: Option<String>,
    subdivision: Option<String>,
    locale: Option<String>,
}

#[derive(Debug, Deserialize)]
struct StorefrontProductDetailParams {
    country: Option<String>,
    subdivision: Option<String>,
    locale: Option<String>,
}

async fn overlay_authoritative_storefront_prices(
    pool: &PgPool,
    store_id: StoreId,
    products: &mut [ProductView],
) -> Result<(), DomainError> {
    let variant_ids: Vec<VariantId> = products
        .iter()
        .flat_map(|p| p.variants.iter().map(|v| v.id))
        .collect();
    if variant_ids.is_empty() {
        return Ok(());
    }
    let store_uuid = store_id.as_uuid();
    let ctx_row: Option<(String, Option<Uuid>)> = sqlx::query_as(
        r#"
        SELECT trim(s.default_currency),
               (
                   SELECT sc.id
                     FROM sales_channels sc
                    WHERE sc.store_id = s.id AND sc.active = true
                    ORDER BY sc.created_at ASC
                    LIMIT 1
               )
          FROM stores s
         WHERE s.id = $1
        "#,
    )
    .bind(store_uuid)
    .fetch_optional(pool)
    .await?;
    let currency = ctx_row
        .as_ref()
        .and_then(|(c, _)| CurrencyCode::from_str(c).ok())
        .unwrap_or(CurrencyCode::USD);
    let channel_id = ctx_row.and_then(|(_, cid)| cid);

    let resolved = PgPricingRepository::resolve_display_prices(
        pool,
        store_uuid,
        &variant_ids,
        currency,
        channel_id,
        Utc::now(),
    )
    .await?;

    for product in products {
        for variant in &mut product.variants {
            if let Some(price) = resolved.get(&variant.id) {
                variant.price = price.unit_price;
                variant.compare_at_price = price.compare_at_price;
            }
        }
    }
    Ok(())
}

async fn handle_storefront_list_products(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<StorefrontListProductsParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let sort = match params.sort.as_deref() {
        Some(raw) => StorefrontProductSort::from_str(raw)
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
        None => StorefrontProductSort::Newest,
    };
    let query = StorefrontProductQuery {
        search: params.q.or(params.search),
        category_handle: params.category.or(params.category_handle),
        sort,
        cursor: params.cursor,
    };

    let mut page = PgCatalogRepository::list_storefront_products(
        &state.pool,
        principal.store_scope(),
        limit,
        &query,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    overlay_authoritative_storefront_prices(&state.pool, principal.store_id(), &mut page.items)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    if let Some(ref requested_locale) = params.locale {
        overlay_published_product_translations(
            &state.pool,
            principal.store_scope(),
            requested_locale,
            &mut page.items,
        )
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    }

    // Server-side product availability enforcement when destination country context is supplied
    if let Some(ref country_code) = params.country {
        let mut eligible_items = Vec::with_capacity(page.items.len());
        for prod in page.items {
            let items: Vec<ferqora_store::MarketCheckTargetItem> = if prod.variants.is_empty() {
                vec![ferqora_store::MarketCheckTargetItem {
                    product_id: prod.id.as_uuid(),
                    variant_id: None,
                    product_kind: ferqora_foundation::ProductKind::Physical,
                }]
            } else {
                prod.variants
                    .iter()
                    .map(|v| ferqora_store::MarketCheckTargetItem {
                        product_id: prod.id.as_uuid(),
                        variant_id: Some(v.id.as_uuid()),
                        product_kind: if v.requires_shipping {
                            ferqora_foundation::ProductKind::Physical
                        } else {
                            ferqora_foundation::ProductKind::Digital
                        },
                    })
                    .collect()
            };
            let decision = ferqora_store::PgMarketAccessRepository::evaluate_items(
                &state.pool,
                principal.store_scope(),
                country_code,
                params.subdivision.as_deref(),
                &items,
                &std::collections::BTreeSet::new(),
                false,
                &trace.request_id.as_uuid().to_string(),
                None,
            )
            .await
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
            if decision.outcome.is_permitted() {
                eligible_items.push(prod);
            }
        }
        page.items = eligible_items;
    }

    Ok((StatusCode::OK, Json(page)))
}

async fn handle_storefront_get_product_by_handle(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(handle): Path<String>,
    Query(params): Query<StorefrontProductDetailParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let mut product = match PgCatalogRepository::get_published_by_handle(
        &state.pool,
        principal.store_scope(),
        &handle,
    )
    .await
    {
        Ok(p) => p,
        Err(DomainError::NotFound { .. }) if params.locale.is_some() => {
            let loc = params.locale.as_deref().unwrap_or_default();
            let resolved_id =
                ferqora_catalog::PgCatalogLocalizationRepository::resolve_product_id_by_localized_slug(
                    &state.pool,
                    principal.store_scope(),
                    loc,
                    &handle,
                )
                .await
                .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
            if let Some(pid) = resolved_id {
                let canon_handle: Option<(String,)> = sqlx::query_as(
                    "SELECT handle FROM products WHERE store_id = $1 AND id = $2 AND status = 'active'",
                )
                .bind(principal.store_id().as_uuid())
                .bind(pid)
                .fetch_optional(&state.pool)
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
                match canon_handle {
                    Some((ch,)) => PgCatalogRepository::get_published_by_handle(
                        &state.pool,
                        principal.store_scope(),
                        &ch,
                    )
                    .await
                    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?,
                    None => {
                        return Err(HttpAppError::from_domain(
                            DomainError::NotFound {
                                code: "PRODUCT_NOT_FOUND",
                                message: format!("Product '{handle}' not found"),
                            },
                            trace.request_id,
                        ));
                    }
                }
            } else {
                return Err(HttpAppError::from_domain(
                    DomainError::NotFound {
                        code: "PRODUCT_NOT_FOUND",
                        message: format!("Product '{handle}' not found"),
                    },
                    trace.request_id,
                ));
            }
        }
        Err(e) => return Err(HttpAppError::from_domain(e, trace.request_id)),
    };

    overlay_authoritative_storefront_prices(
        &state.pool,
        principal.store_id(),
        std::slice::from_mut(&mut product),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    if let Some(ref requested_locale) = params.locale {
        overlay_published_product_translations(
            &state.pool,
            principal.store_scope(),
            requested_locale,
            std::slice::from_mut(&mut product),
        )
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    }

    if let Some(ref country_code) = params.country {
        let items: Vec<ferqora_store::MarketCheckTargetItem> = if product.variants.is_empty() {
            vec![ferqora_store::MarketCheckTargetItem {
                product_id: product.id.as_uuid(),
                variant_id: None,
                product_kind: ferqora_foundation::ProductKind::Physical,
            }]
        } else {
            product
                .variants
                .iter()
                .map(|v| ferqora_store::MarketCheckTargetItem {
                    product_id: product.id.as_uuid(),
                    variant_id: Some(v.id.as_uuid()),
                    product_kind: if v.requires_shipping {
                        ferqora_foundation::ProductKind::Physical
                    } else {
                        ferqora_foundation::ProductKind::Digital
                    },
                })
                .collect()
        };
        let decision = ferqora_store::PgMarketAccessRepository::evaluate_items(
            &state.pool,
            principal.store_scope(),
            country_code,
            params.subdivision.as_deref(),
            &items,
            &std::collections::BTreeSet::new(),
            false,
            &trace.request_id.as_uuid().to_string(),
            None,
        )
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
        if !decision.outcome.is_permitted() {
            return Err(HttpAppError::from_domain(
                decision.into_enforcement_error(),
                trace.request_id,
            ));
        }
    }

    Ok((StatusCode::OK, Json(product)))
}

async fn handle_storefront_list_categories(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<ListQueryParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items =
        PgCatalogRepository::list_active_categories(&state.pool, principal.store_scope(), limit)
            .await
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

#[derive(Debug, Deserialize)]
struct GuestOrderLookupParams {
    order_number: String,
    #[serde(default)]
    token: Option<String>,
}

async fn handle_storefront_lookup_guest_order(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    Extension(limiter): Extension<GuestLookupRateLimiter>,
    headers: HeaderMap,
    Query(params): Query<GuestOrderLookupParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    // Prefer `X-Ferqora-Guest-Order-Token` header so raw guest tokens stay out of URLs and access logs,
    // while retaining `?token=` query parameter fallback for backward compatibility.
    let token = headers
        .get("x-ferqora-guest-order-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            params
                .token
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| {
            HttpAppError::from_domain(
                DomainError::Validation {
                    code: "MISSING_GUEST_LOOKUP_TOKEN",
                    message: "Guest order lookup requires X-Ferqora-Guest-Order-Token header"
                        .to_string(),
                },
                trace.request_id,
            )
        })?;

    let trusted_client_ip = if state.config.trust_proxy_headers {
        headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    if !limiter.check_and_record(
        principal.store_id(),
        &params.order_number,
        token,
        trusted_client_ip,
    ) {
        return Err(HttpAppError {
            status: StatusCode::TOO_MANY_REQUESTS,
            envelope: ApiErrorEnvelope::new(
                "RATE_LIMIT_EXCEEDED",
                "Too many guest order lookup attempts; please retry later",
                trace.request_id,
            ),
        });
    }

    let order = PgOrderRepository::lookup_guest_order(
        &state.pool,
        principal.store_scope(),
        &params.order_number,
        token,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(order)))
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

async fn handle_storefront_sitemap_xml(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
) -> Result<Response, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let (products, categories) =
        PgCatalogRepository::list_storefront_sitemap_entries(&state.pool, principal.store_scope())
            .await
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let loc_settings = ferqora_store::PgStoreLocalizationRepository::get_settings(
        &state.pool,
        principal.store_scope(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let published_translations =
        ferqora_catalog::PgCatalogLocalizationRepository::list_published_sitemap_translations(
            &state.pool,
            principal.store_scope(),
        )
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\" xmlns:xhtml=\"http://www.w3.org/1999/xhtml\">\n",
    );
    xml.push_str("  <url><loc>/</loc>");
    for loc in &loc_settings.enabled_locales {
        xml.push_str("<xhtml:link rel=\"alternate\" hreflang=\"");
        xml.push_str(&xml_escape(loc));
        xml.push_str("\" href=\"/");
        xml.push_str(&xml_escape(loc));
        xml.push_str("\"/>");
    }
    xml.push_str("<xhtml:link rel=\"alternate\" hreflang=\"x-default\" href=\"/\"/></url>\n");
    xml.push_str("  <url><loc>/products</loc></url>\n");
    for cat_handle in categories {
        xml.push_str("  <url><loc>/categories/");
        xml.push_str(&xml_escape(&cat_handle));
        xml.push_str("</loc></url>\n");
    }
    for (prod_handle, updated_at) in &products {
        xml.push_str("  <url><loc>/products/");
        xml.push_str(&xml_escape(prod_handle));
        xml.push_str("</loc><lastmod>");
        xml.push_str(&updated_at.to_rfc3339());
        xml.push_str("</lastmod>");
        xml.push_str("<xhtml:link rel=\"alternate\" hreflang=\"");
        xml.push_str(&xml_escape(&loc_settings.default_locale));
        xml.push_str("\" href=\"/products/");
        xml.push_str(&xml_escape(prod_handle));
        xml.push_str("\"/>");
        for tr in published_translations
            .iter()
            .filter(|t| t.entity_type == "product" && t.canonical_handle == *prod_handle)
        {
            xml.push_str("<xhtml:link rel=\"alternate\" hreflang=\"");
            xml.push_str(&xml_escape(&tr.locale_code));
            xml.push_str("\" href=\"/");
            xml.push_str(&xml_escape(&tr.locale_code));
            xml.push_str("/products/");
            xml.push_str(&xml_escape(&tr.localized_slug));
            xml.push_str("\"/>");
        }
        xml.push_str("<xhtml:link rel=\"alternate\" hreflang=\"x-default\" href=\"/products/");
        xml.push_str(&xml_escape(prod_handle));
        xml.push_str("\"/></url>\n");
    }
    // Emit standalone localized URL entries ONLY for published translations (never drafts!)
    for tr in &published_translations {
        if tr.entity_type == "product" {
            xml.push_str("  <url><loc>/");
            xml.push_str(&xml_escape(&tr.locale_code));
            xml.push_str("/products/");
            xml.push_str(&xml_escape(&tr.localized_slug));
            xml.push_str("</loc><lastmod>");
            xml.push_str(&tr.updated_at.to_rfc3339());
            xml.push_str("</lastmod></url>\n");
        }
    }
    xml.push_str("</urlset>\n");

    let mut resp = (StatusCode::OK, xml).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300, must-revalidate"),
    );
    Ok(resp)
}

#[derive(Debug, Deserialize)]
struct CreateCartBody {
    currency: String,
    #[serde(default = "default_locale")]
    locale: String,
    #[serde(default)]
    destination_country_code: Option<String>,
    #[serde(default)]
    destination_subdivision_code: Option<String>,
}

fn default_locale() -> String {
    "en-US".to_string()
}

async fn handle_storefront_create_cart(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateCartBody>,
) -> Result<Response, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let currency = CurrencyCode::from_str(&body.currency)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let cart = PgCartRepository::create_cart_with_destination(
        &state.pool,
        principal.store_scope(),
        None,
        currency,
        &body.locale,
        body.destination_country_code.as_deref(),
        body.destination_subdivision_code.as_deref(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let token_opt = cart.cart_access_token.clone();
    let mut resp = (StatusCode::CREATED, Json(cart)).into_response();
    if let Some(tok) = token_opt {
        if let Ok(hv) = HeaderValue::from_str(&tok) {
            resp.headers_mut()
                .insert(HeaderName::from_static("x-ferqora-cart-token"), hv);
        }
    }
    Ok(resp)
}

async fn handle_storefront_get_cart(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(cart_id_str): Path<String>,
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

    let cart = PgCartRepository::get_cart(
        &state.pool,
        principal.store_scope(),
        cart_id,
        extract_cart_token(&headers),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(cart)))
}

async fn handle_storefront_add_cart_line(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(cart_id_str): Path<String>,
    Json(body): Json<AddCartLineInput>,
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

    let cart = PgCartRepository::add_or_increment_line(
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

async fn handle_storefront_update_cart_line(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path((cart_id_str, line_id_str)): Path<(String, String)>,
    Json(body): Json<UpdateCartLineInput>,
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
    let line_id = Uuid::parse_str(&line_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_LINE_ID",
                message: "line_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let cart = PgCartRepository::update_line_quantity(
        &state.pool,
        principal.store_scope(),
        cart_id,
        line_id,
        extract_cart_token(&headers),
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(cart)))
}

async fn handle_storefront_remove_cart_line(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path((cart_id_str, line_id_str)): Path<(String, String)>,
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
    let line_id = Uuid::parse_str(&line_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_LINE_ID",
                message: "line_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let cart = PgCartRepository::remove_line(
        &state.pool,
        principal.store_scope(),
        cart_id,
        line_id,
        extract_cart_token(&headers),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(cart)))
}

async fn handle_storefront_apply_cart_coupon(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(cart_id_str): Path<String>,
    Json(body): Json<ApplyCartCouponInput>,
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

    let cart = PgCartRepository::apply_coupon(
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

async fn handle_storefront_remove_cart_coupon(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(cart_id_str): Path<String>,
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

    let cart = PgCartRepository::remove_coupon(
        &state.pool,
        principal.store_scope(),
        cart_id,
        extract_cart_token(&headers),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(cart)))
}

async fn handle_storefront_create_or_quote_checkout(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CheckoutQuoteInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let session = PgCheckoutOrchestrator::create_or_quote_checkout(
        &state.pool,
        principal.store_scope(),
        extract_cart_token(&headers),
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(session)))
}

async fn handle_storefront_get_checkout(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(checkout_id_str): Path<String>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let checkout_id = CheckoutId::from_str(&checkout_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_CHECKOUT_ID",
                message: "checkout_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let session = PgCheckoutOrchestrator::get_checkout(
        &state.pool,
        principal.store_scope(),
        checkout_id,
        extract_cart_token(&headers),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(session)))
}

async fn handle_storefront_confirm_checkout(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(checkout_id_str): Path<String>,
    Json(body): Json<CheckoutConfirmInput>,
) -> Result<Response, HttpAppError> {
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let checkout_id = CheckoutId::from_str(&checkout_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_CHECKOUT_ID",
                message: "checkout_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let stripe_rt = state.stripe_runtime();
    let (status_u16, resp_body, _) = PgCheckoutOrchestrator::confirm_checkout_with_stripe_runtime(
        &state.pool,
        principal.store_scope(),
        checkout_id,
        &idem_key,
        extract_cart_token(&headers),
        &body,
        Some(&stripe_rt),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let status = StatusCode::from_u16(status_u16).unwrap_or(StatusCode::ACCEPTED);
    Ok((status, Json(resp_body)).into_response())
}

async fn handle_stripe_integration_webhook(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Result<impl IntoResponse, HttpAppError> {
    let sig_header = headers
        .get("stripe-signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            HttpAppError::from_domain(DomainError::WebhookSignatureInvalid, trace.request_id)
        })?;

    let now_secs = Utc::now().timestamp();
    let stripe_rt = state.stripe_runtime();
    let outcome = process_stripe_webhook_native(
        &state.pool,
        &stripe_rt,
        state
            .config
            .stripe_webhook_secret
            .expose_secret()
            .as_bytes(),
        now_secs,
        sig_header,
        &raw_body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(outcome)))
}

async fn handle_storefront_provider_webhook(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    Path(provider): Path<String>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> Result<Response, HttpAppError> {
    match provider.as_str() {
        "stripe_v1" => {
            let resp = handle_stripe_integration_webhook(
                State(state),
                Extension(trace),
                headers,
                raw_body,
            )
            .await?;
            Ok(resp.into_response())
        }
        "manual_v1" => Err(HttpAppError::from_domain(
            DomainError::Forbidden {
                code: "MANUAL_PAYMENT_WEBHOOK_FORBIDDEN",
                message: "Manual payments cannot be confirmed via public webhook; use authenticated admin manual-confirm endpoint".to_string(),
            },
            trace.request_id,
        )),
        _ => Err(HttpAppError {
            status: StatusCode::NOT_IMPLEMENTED,
            envelope: ApiErrorEnvelope::new(
                "PROVIDER_WEBHOOK_NOT_IMPLEMENTED",
                format!("Webhook provider '{provider}' is scheduled for Phase 4"),
                trace.request_id,
            ),
        }),
    }
}

async fn handle_admin_add_product_media(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(product_id_str): Path<String>,
    Json(body): Json<AddProductMediaInput>,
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

    let product_id = ProductId::from_str(&product_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_PRODUCT_ID",
                message: "product_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state.pool.begin().await.map_err(|e| {
        HttpAppError::from_domain(DomainError::Database(e.to_string()), trace.request_id)
    })?;

    let media_id = PgCatalogRepository::add_media_to_product(&mut tx, scope, product_id, &body)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit().await.map_err(|e| {
        HttpAppError::from_domain(DomainError::Database(e.to_string()), trace.request_id)
    })?;

    Ok((
        StatusCode::CREATED,
        Json(serde_json::json!({ "media_id": media_id })),
    ))
}

async fn handle_admin_set_product_attributes(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(product_id_str): Path<String>,
    Json(body): Json<SetProductAttributesInput>,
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

    let product_id = ProductId::from_str(&product_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_PRODUCT_ID",
                message: "product_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state.pool.begin().await.map_err(|e| {
        HttpAppError::from_domain(DomainError::Database(e.to_string()), trace.request_id)
    })?;

    PgCatalogRepository::set_product_attributes(&mut tx, scope, product_id, &body)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit().await.map_err(|e| {
        HttpAppError::from_domain(DomainError::Database(e.to_string()), trace.request_id)
    })?;

    Ok(StatusCode::NO_CONTENT)
}

async fn handle_admin_associate_product_categories(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(product_id_str): Path<String>,
    Json(body): Json<AssociateCategoriesInput>,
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

    let product_id = ProductId::from_str(&product_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_PRODUCT_ID",
                message: "product_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state.pool.begin().await.map_err(|e| {
        HttpAppError::from_domain(DomainError::Database(e.to_string()), trace.request_id)
    })?;

    PgCatalogRepository::associate_product_categories(&mut tx, scope, product_id, &body)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit().await.map_err(|e| {
        HttpAppError::from_domain(DomainError::Database(e.to_string()), trace.request_id)
    })?;

    Ok(StatusCode::NO_CONTENT)
}

async fn handle_admin_get_store(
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

    let store_view = PgStoreRepository::get_admin_view(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(store_view)))
}

async fn handle_admin_update_store(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<UpdateStoreSettingsInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    require_step_up_header(&headers, trace.request_id, "Store settings update")?;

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

    PgStoreRepository::update_store_in_tx(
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

    let updated = PgStoreRepository::get_admin_view(&state.pool, scope)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(updated)))
}

async fn handle_admin_list_products(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<ListQueryParams>,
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
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let page = PgCatalogRepository::list_admin_products(
        &state.pool,
        scope,
        limit,
        params.status.as_deref(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(page)))
}

async fn handle_admin_create_product(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(mut body): Json<CreateProductInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CatalogWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    if let Some(ref raw_html) = body.description_html {
        let clean = validate_and_sanitize_html(raw_html)
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
        body.description_html = Some(clean);
    }

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = "POST /admin/products";
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    match PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_catalog",
        route_key,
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
            tx.commit()
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
            return Ok((status, Json(response_json)).into_response());
        }
        IdempotencyOutcome::AcquiredFresh => {}
    }

    let product = PgCatalogRepository::create_product_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&product).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_catalog",
        route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(product)).into_response())
}

async fn handle_admin_get_product(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(product_id_str): Path<String>,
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
    let product_id = ProductId::from_str(&product_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_PRODUCT_ID",
                message: "product_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let product = PgCatalogRepository::get_admin_product_by_id(&state.pool, scope, product_id)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(product)))
}

async fn handle_admin_update_product(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(product_id_str): Path<String>,
    Json(mut body): Json<UpdateProductInput>,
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
    let product_id = ProductId::from_str(&product_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_PRODUCT_ID",
                message: "product_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    if let Some(ref raw_html) = body.description_html {
        let clean = validate_and_sanitize_html(raw_html)
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
        body.description_html = Some(clean);
    }

    let product = PgCatalogRepository::update_product(
        &state.pool,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        product_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(product)))
}

async fn handle_admin_list_inventory_balances(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<ListQueryParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::InventoryRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgInventoryRepository::list_stock_levels_bounded(
        &state.pool,
        scope,
        None,
        None,
        limit.get(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

async fn handle_admin_adjust_inventory(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<AdjustInventoryInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::InventoryWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = "POST /admin/inventory/adjustments";
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    match PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_inventory",
        route_key,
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
            tx.commit()
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
            return Ok((status, Json(response_json)).into_response());
        }
        IdempotencyOutcome::AcquiredFresh => {}
    }

    let balance = PgInventoryRepository::adjust_inventory_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&balance).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_inventory",
        route_key,
        &idem_key,
        200,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(balance)).into_response())
}

async fn handle_admin_list_orders(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<ListQueryParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::OrdersRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let page = PgOrderRepository::list_orders(&state.pool, scope, limit)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(page)))
}

async fn handle_admin_get_order(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(order_id_str): Path<String>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::OrdersRead,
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

    let order = PgOrderRepository::get_order_by_id(&state.pool, scope, order_id)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let mut payload = serde_json::to_value(&order).unwrap_or_default();
    if let Some(obj) = payload.as_object_mut() {
        let pi_row: Option<(Uuid, i64, String, String)> = sqlx::query_as(
            r#"
            SELECT id, captured_amount_minor, provider, status
              FROM payment_intents
             WHERE store_id = $1 AND order_id = $2
             ORDER BY created_at DESC
             LIMIT 1
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(order_id.as_uuid())
        .fetch_optional(&state.pool)
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

        type OrderRefundRow = (
            Uuid,
            Uuid,
            i64,
            String,
            String,
            String,
            chrono::DateTime<Utc>,
        );
        let refund_rows: Vec<OrderRefundRow> = sqlx::query_as(
                r#"
                SELECT id, payment_intent_id, amount_minor, TRIM(currency), status, reason, created_at
                  FROM payment_refunds
                 WHERE store_id = $1 AND order_id = $2
                 ORDER BY created_at DESC
                 LIMIT 50
                "#,
            )
            .bind(scope.store_id().as_uuid())
            .bind(order_id.as_uuid())
            .fetch_all(&state.pool)
            .await
            .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

        let refunded_total_minor: i64 = refund_rows
            .iter()
            .filter(|r| {
                matches!(
                    r.4.as_str(),
                    "requested" | "approved" | "processing" | "succeeded"
                )
            })
            .map(|r| r.2)
            .sum();

        if let Some((pi_id, pi_amt, provider_code, pi_status)) = pi_row {
            obj.insert("payment_intent_id".to_string(), serde_json::json!(pi_id));
            obj.insert(
                "payment_provider".to_string(),
                serde_json::json!(provider_code),
            );
            obj.insert(
                "payment_intent_status".to_string(),
                serde_json::json!(pi_status),
            );
            obj.insert(
                "captured_amount_minor".to_string(),
                serde_json::json!(pi_amt),
            );
        }
        obj.insert(
            "refunded_total_minor".to_string(),
            serde_json::json!(refunded_total_minor),
        );
        let refunds_json: Vec<serde_json::Value> = refund_rows
            .into_iter()
            .map(|r| {
                serde_json::json!({
                    "id": r.0,
                    "order_id": order_id,
                    "payment_intent_id": r.1,
                    "amount": { "amount_minor": r.2, "currency": r.3 },
                    "status": r.4,
                    "reason": r.5,
                    "created_at": r.6,
                })
            })
            .collect();
        obj.insert(
            "refunds".to_string(),
            serde_json::Value::Array(refunds_json),
        );
    }

    Ok((StatusCode::OK, Json(payload)))
}

#[derive(Debug, Serialize, Deserialize)]
struct CancelOrderBody {
    reason: String,
}

async fn handle_admin_cancel_order(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(order_id_str): Path<String>,
    Json(body): Json<CancelOrderBody>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::OrdersWrite,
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

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = format!("POST /admin/orders/{order_id}/cancel");
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    match PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_order_cancel",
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
            tx.commit()
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
            return Ok((status, Json(response_json)).into_response());
        }
        IdempotencyOutcome::AcquiredFresh => {}
    }

    PgOrderRepository::cancel_order_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        order_id,
        &body.reason,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let order = PgOrderRepository::get_order_by_id(&state.pool, scope, order_id)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let response_json = serde_json::to_value(&order).unwrap_or_default();

    let mut done_tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    PgIdempotencyStore::complete(
        &mut done_tx,
        scope.store_id(),
        "staff_order_cancel",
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

    Ok((StatusCode::OK, Json(order)).into_response())
}

async fn handle_admin_create_fulfillment(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(order_id_str): Path<String>,
    Json(body): Json<CreateFulfillmentInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::FulfillmentsWrite,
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

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = format!("POST /admin/orders/{order_id}/fulfillments");
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    PgMarketAccessRepository::verify_order_commercial_authorization_in_tx(
        &mut tx,
        scope,
        order_id.as_uuid(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    match PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_fulfillment",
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
            tx.commit()
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
            return Ok((status, Json(response_json)).into_response());
        }
        IdempotencyOutcome::AcquiredFresh => {}
    }

    let fulfillment = PgOrderRepository::create_fulfillment_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        order_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&fulfillment).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_fulfillment",
        &route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(fulfillment)).into_response())
}

#[derive(Debug, Serialize, Deserialize)]
struct CreateRefundBody {
    payment_intent_id: String,
    amount: Money,
    reason: String,
}

async fn handle_admin_create_refund(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(order_id_str): Path<String>,
    Json(body): Json<CreateRefundBody>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    require_step_up_header(&headers, trace.request_id, "Refund endpoint")?;

    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::RefundsApprove,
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
    let payment_intent_id = PaymentIntentId::from_str(&body.payment_intent_id).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_PAYMENT_INTENT_ID",
                message: "payment_intent_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = format!("POST /admin/orders/{order_id}/refunds");

    // Two-stage idempotent refund: acquire idempotency lock in a short Tx, execute Stripe HTTP
    // outside DB locks (`execute_stripe_aware_refund`), and record completion idempotently.
    {
        let mut tx = state
            .pool
            .begin()
            .await
            .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

        match PgIdempotencyStore::acquire_or_replay(
            &mut tx,
            scope.store_id(),
            "staff_refund",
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
                let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
                return Ok((status, Json(response_json)).into_response());
            }
            IdempotencyOutcome::AcquiredFresh => {
                tx.commit().await.map_err(|e| {
                    HttpAppError::from_domain(DomainError::from(e), trace.request_id)
                })?;
            }
        }
    }

    let stripe_rt = state.stripe_runtime();
    let refund_view = match execute_stripe_aware_refund(
        &state.pool,
        &stripe_rt,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        order_id,
        payment_intent_id,
        &idem_key,
        body.amount,
        &body.reason,
    )
    .await
    {
        Ok(view) => view,
        Err(err) => {
            // Release in-progress idempotency key on definitive pre-execution failure so callers
            // can retry cleanly (e.g., after correcting amount) without hitting stuck lock.
            let _ = sqlx::query(
                "DELETE FROM idempotency_keys WHERE store_id = $1 AND scope = 'staff_refund' AND route_key = $2 AND key = $3 AND status = 'in_progress'",
            )
            .bind(scope.store_id().as_uuid())
            .bind(&route_key)
            .bind(&idem_key)
            .execute(&state.pool)
            .await;
            return Err(HttpAppError::from_domain(err, trace.request_id));
        }
    };

    let response_json = serde_json::to_value(&refund_view).unwrap_or_default();
    let mut done_tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    PgIdempotencyStore::complete(
        &mut done_tx,
        scope.store_id(),
        "staff_refund",
        &route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    done_tx
        .commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(refund_view)).into_response())
}

async fn handle_admin_confirm_manual_payment(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(order_id_str): Path<String>,
    Json(body): Json<ManualPaymentConfirmInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    require_step_up_header(&headers, trace.request_id, "Manual payment confirmation")?;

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

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = format!("POST /admin/orders/{order_id}/payments/manual-confirm");
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    PgMarketAccessRepository::verify_order_commercial_authorization_in_tx(
        &mut tx,
        scope,
        order_id.as_uuid(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    match PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_manual_payment",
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
            tx.commit()
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
            return Ok((status, Json(response_json)).into_response());
        }
        IdempotencyOutcome::AcquiredFresh => {}
    }

    PgPaymentRepository::confirm_manual_payment_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        order_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let order = PgOrderRepository::get_order_by_id(&state.pool, scope, order_id)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let response_json = serde_json::to_value(&order).unwrap_or_default();

    let mut done_tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    PgIdempotencyStore::complete(
        &mut done_tx,
        scope.store_id(),
        "staff_manual_payment",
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

    Ok((StatusCode::OK, Json(order)).into_response())
}

async fn handle_admin_anonymize_customer(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(customer_id_str): Path<String>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CustomersManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let customer_id = CustomerId::from_str(&customer_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_CUSTOMER_ID",
                message: "customer_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let route_key = format!("POST /admin/customers/{customer_id}/anonymize");
    let payload_bytes = customer_id.to_string().into_bytes();
    let mut idem_tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    if let IdempotencyOutcome::Replay {
        status_code,
        response_json,
    } = PgIdempotencyStore::acquire_or_replay(
        &mut idem_tx,
        scope.store_id(),
        "staff_customer_anonymize",
        &route_key,
        &idem_key,
        &payload_bytes,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
    {
        idem_tx
            .commit()
            .await
            .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
        let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
        return Ok((status, Json(response_json)).into_response());
    }
    idem_tx
        .commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let result = PgCustomerRepository::anonymize_customer(&state.pool, scope, customer_id)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let _ = PgAuditRepository::record(
        &state.pool,
        &NewAuditEvent {
            store_id: Some(scope.store_id()),
            actor_type: AuditActorType::Staff,
            actor_id: staff_user_id(&principal).to_string(),
            action: "customer.anonymized".to_string(),
            target_type: "customer".to_string(),
            target_id: customer_id.to_string(),
            request_id: trace.request_id,
            ip_hash: None,
            metadata: serde_json::json!({"gdpr_erasure": true}),
        },
    )
    .await;

    let response_json = serde_json::to_value(&result).unwrap_or_default();
    let mut done_tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    PgIdempotencyStore::complete(
        &mut done_tx,
        scope.store_id(),
        "staff_customer_anonymize",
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

async fn handle_admin_list_audit_events(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<ListQueryParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::AuditRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let page = PgAuditRepository::list_for_store(&state.pool, scope.store_id(), limit)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(page)))
}

// =============================================================================
// 7B. PHASE 3 ADMIN PRICING & PROMOTIONS HANDLERS (P3-02, P3-03-04)
// =============================================================================

async fn handle_admin_list_price_lists(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<ListQueryParams>,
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
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgPricingRepository::list_price_lists(&state.pool, scope, limit)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

async fn handle_admin_create_price_list(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreatePriceListInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::PricingWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = "POST /admin/price-lists";
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    match PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_pricing",
        route_key,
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
            tx.commit()
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
            return Ok((status, Json(response_json)).into_response());
        }
        IdempotencyOutcome::AcquiredFresh => {}
    }

    let created = PgPricingRepository::create_price_list_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&created).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_pricing",
        route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(created)).into_response())
}

async fn handle_admin_list_prices_for_list(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(list_id_str): Path<String>,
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
    let list_id = Uuid::parse_str(&list_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_PRICE_LIST_ID",
                message: "list_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let items = PgPricingRepository::list_prices_for_list(&state.pool, scope, list_id)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

async fn handle_admin_upsert_price_entry(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(list_id_str): Path<String>,
    Json(body): Json<UpsertPriceEntryInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::PricingWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let list_id = Uuid::parse_str(&list_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_PRICE_LIST_ID",
                message: "list_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = format!("POST /admin/price-lists/{list_id}/prices");
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    match PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_pricing",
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
            tx.commit()
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
            return Ok((status, Json(response_json)).into_response());
        }
        IdempotencyOutcome::AcquiredFresh => {}
    }

    let entry = PgPricingRepository::upsert_price_entry_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        list_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&entry).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_pricing",
        &route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(entry)).into_response())
}

async fn handle_admin_pricing_preview(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<PricingPreviewInput>,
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
    let currency = CurrencyCode::from_str(&body.currency)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let ctx = PricingContext {
        store_id: scope.store_id().as_uuid(),
        variant_id: body.variant_id,
        currency,
        sales_channel_id: body.sales_channel_id,
        customer_group_id: body.customer_group_id,
        quantity: body.quantity,
        at: body.at.unwrap_or_else(Utc::now),
    };

    let resolved = PricingEngine::resolve_detailed(&state.pool, &ctx)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(resolved)))
}

async fn handle_admin_list_promotions(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<ListQueryParams>,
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
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgPromotionRepository::list_promotions(&state.pool, scope, limit)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

async fn handle_admin_create_promotion(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreatePromotionInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::PromotionsWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = "POST /admin/promotions";
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    match PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_promotions",
        route_key,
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
            tx.commit()
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
            return Ok((status, Json(response_json)).into_response());
        }
        IdempotencyOutcome::AcquiredFresh => {}
    }

    let created = PgPromotionRepository::create_promotion_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&created).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_promotions",
        route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(created)).into_response())
}

async fn handle_admin_update_promotion(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(promotion_id_str): Path<String>,
    Json(body): Json<UpdatePromotionInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::PromotionsWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let promotion_id = Uuid::parse_str(&promotion_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_PROMOTION_ID",
                message: "promotion_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let updated = PgPromotionRepository::update_promotion_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        promotion_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(updated)))
}

// =============================================================================
// 7C. PHASE 3-04 SHIPPING ENGINE HANDLERS (P3-04-05 & P3-04-06)
// =============================================================================

async fn handle_storefront_quote_shipping_options(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<StorefrontShippingQuoteInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let quotes_view = PgCheckoutOrchestrator::quote_shipping_options(
        &state.pool,
        principal.store_scope(),
        extract_cart_token(&headers),
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(quotes_view)))
}

async fn handle_admin_list_shipping_zones(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<ListQueryParams>,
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
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgShippingRepository::list_zones_admin(&state.pool, scope, limit)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

async fn handle_admin_create_shipping_zone(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateShippingZoneInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CatalogWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = "POST /admin/shipping/zones";
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    match PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_shipping",
        route_key,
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
            tx.commit()
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
            return Ok((status, Json(response_json)).into_response());
        }
        IdempotencyOutcome::AcquiredFresh => {}
    }

    let created = PgShippingRepository::create_zone_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&created).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_shipping",
        route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(created)).into_response())
}

async fn handle_admin_update_shipping_zone(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(zone_id_str): Path<String>,
    Json(body): Json<UpdateShippingZoneInput>,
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
    let zone_id = Uuid::parse_str(&zone_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_SHIPPING_ZONE_ID",
                message: "zone_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let updated = PgShippingRepository::update_zone_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        zone_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(updated)))
}

async fn handle_admin_create_shipping_method(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateShippingMethodInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CatalogWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = "POST /admin/shipping/methods";
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    match PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_shipping",
        route_key,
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
            tx.commit()
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
            return Ok((status, Json(response_json)).into_response());
        }
        IdempotencyOutcome::AcquiredFresh => {}
    }

    let created = PgShippingRepository::create_method_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&created).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_shipping",
        route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(created)).into_response())
}

async fn handle_admin_update_shipping_method(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(method_id_str): Path<String>,
    Json(body): Json<UpdateShippingMethodInput>,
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
    let method_id = Uuid::parse_str(&method_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_SHIPPING_METHOD_ID",
                message: "method_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let updated = PgShippingRepository::update_method_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        method_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(updated)))
}

async fn handle_admin_create_shipping_rate(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateShippingRateInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CatalogWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = "POST /admin/shipping/rates";
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    match PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_shipping",
        route_key,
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
            tx.commit()
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
            return Ok((status, Json(response_json)).into_response());
        }
        IdempotencyOutcome::AcquiredFresh => {}
    }

    let created = PgShippingRepository::create_rate_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&created).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_shipping",
        route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(created)).into_response())
}

async fn handle_admin_update_shipping_rate(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(rate_id_str): Path<String>,
    Json(body): Json<UpdateShippingRateInput>,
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
    let rate_id = Uuid::parse_str(&rate_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_SHIPPING_RATE_ID",
                message: "rate_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let updated = PgShippingRepository::update_rate_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        rate_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(updated)))
}

async fn handle_integration_list_orders(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<ListQueryParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_integration_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_integration(
        &principal,
        principal.store_id(),
        PermissionScope::OrdersRead,
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let page = PgOrderRepository::list_orders(&state.pool, scope, limit)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(page)))
}

async fn handle_integration_create_fulfillment(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(order_id_str): Path<String>,
    Json(body): Json<CreateFulfillmentInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_integration_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_integration(
        &principal,
        principal.store_id(),
        PermissionScope::FulfillmentsWrite,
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

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = format!("POST /integrations/orders/{order_id}/fulfillments");
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    if let IdempotencyOutcome::Replay {
        status_code,
        response_json,
    } = PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "integration_fulfillment",
        &route_key,
        &idem_key,
        &payload_bytes,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
    {
        tx.commit()
            .await
            .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
        let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
        return Ok((status, Json(response_json)).into_response());
    }

    let actor_label = integration_actor_label(&principal);
    let fulfillment = PgOrderRepository::create_integration_fulfillment_in_tx(
        &mut tx,
        scope,
        &actor_label,
        trace.request_id,
        order_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&fulfillment).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "integration_fulfillment",
        &route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(fulfillment)).into_response())
}

async fn handle_integration_sync_inventory_balance(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<SyncInventoryBalanceInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_integration_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_integration(
        &principal,
        principal.store_id(),
        PermissionScope::InventoryWrite,
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = "PUT /integrations/inventory/balances";
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    if let IdempotencyOutcome::Replay {
        status_code,
        response_json,
    } = PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "integration_inventory_sync",
        route_key,
        &idem_key,
        &payload_bytes,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
    {
        tx.commit()
            .await
            .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
        let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::OK);
        return Ok((status, Json(response_json)).into_response());
    }

    let actor_label = integration_actor_label(&principal);
    let balance = PgInventoryRepository::sync_stock_level_in_tx(
        &mut tx,
        scope,
        &actor_label,
        trace.request_id,
        Some(&idem_key),
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&balance).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "integration_inventory_sync",
        route_key,
        &idem_key,
        200,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(balance)).into_response())
}

// =============================================================================
// 8. EXPLICIT 501 PHASE-4 CONTRACT & STRUCTURED 404 FALLBACK
// =============================================================================

async fn handle_not_found_fallback(
    Extension(trace): Extension<RequestTraceContext>,
    req: Request<Body>,
) -> HttpAppError {
    HttpAppError {
        status: StatusCode::NOT_FOUND,
        envelope: ApiErrorEnvelope::new(
            "ROUTE_NOT_FOUND",
            format!(
                "Route '{} {}' does not exist",
                req.method(),
                req.uri().path()
            ),
            trace.request_id,
        ),
    }
}

// =============================================================================
// P4-02 — STOREFRONT THEME, ADMIN EXTENSION APPS & INTEGRATION WEBHOOK HANDLERS
// =============================================================================

#[derive(Debug, Deserialize)]
struct StorefrontThemeQuery {
    locale: Option<String>,
}

async fn handle_storefront_get_active_theme(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<StorefrontThemeQuery>,
) -> Result<Response, HttpAppError> {
    let principal = extract_storefront_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let theme = PgThemeRepository::resolve_storefront_published_theme(
        &state.pool,
        principal.store_scope(),
        params.locale.as_deref(),
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let quoted_etag = format!("\"{}\"", theme.etag);
    if let Some(inm) = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
    {
        let matched = inm
            .split(',')
            .map(str::trim)
            .any(|tag| tag == quoted_etag || tag == format!("W/{quoted_etag}"));
        if matched {
            let mut resp = StatusCode::NOT_MODIFIED.into_response();
            if let Ok(hv) = HeaderValue::from_str(&quoted_etag) {
                resp.headers_mut().insert(header::ETAG, hv);
            }
            resp.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=60, must-revalidate"),
            );
            return Ok(resp);
        }
    }

    let mut resp = (StatusCode::OK, Json(theme)).into_response();
    if let Ok(hv) = HeaderValue::from_str(&quoted_etag) {
        resp.headers_mut().insert(header::ETAG, hv);
    }
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60, must-revalidate"),
    );
    Ok(resp)
}

async fn handle_admin_list_installed_apps(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<ListQueryParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    // Listing installed apps requires an MFA-verified staff session with `apps.manage` role permission
    // (read-only listing does not require a fresh 15-minute step-up header, unlike mutations).
    match &principal {
        PrincipalContext::StaffSession {
            mfa_verified,
            permissions,
            ..
        } => {
            if !mfa_verified {
                return Err(HttpAppError::from_domain(
                    DomainError::Forbidden {
                        code: "MFA_VERIFICATION_REQUIRED",
                        message: "Admin session requires completed TOTP MFA verification"
                            .to_string(),
                    },
                    trace.request_id,
                ));
            }
            if !permissions.contains(&PermissionScope::AppsManage) {
                return Err(HttpAppError::from_domain(
                    DomainError::Forbidden {
                        code: "INSUFFICIENT_PERMISSION_SCOPE",
                        message: "Missing required permission: apps.manage".to_string(),
                    },
                    trace.request_id,
                ));
            }
        }
        _ => {
            return Err(HttpAppError::from_domain(
                DomainError::Forbidden {
                    code: "STAFF_SESSION_REQUIRED",
                    message: "Endpoint requires an authenticated staff session".to_string(),
                },
                trace.request_id,
            ));
        }
    }

    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let items =
        PgExtensionAppRepository::list_installed_apps(&state.pool, principal.store_scope(), limit)
            .await
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

async fn handle_admin_install_app(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<InstallAppInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(&headers, trace.request_id, "Extension app installation")?;

    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::AppsManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = "POST /admin/apps";
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    match PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_apps",
        route_key,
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
            tx.commit()
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
            return Ok((status, Json(response_json)).into_response());
        }
        IdempotencyOutcome::AcquiredFresh => {}
    }

    let installed = PgExtensionAppRepository::install_app_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        state.config.master_key.expose_secret().as_bytes(),
        1,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    // Never persist one-time credentials in idempotency_keys.result_json; scrub before storing replay payload
    let mut sanitized_for_replay = installed.clone();
    sanitized_for_replay.api_key = None;
    sanitized_for_replay.webhook_signing_secret = None;
    let replay_json = serde_json::to_value(&sanitized_for_replay).unwrap_or_default();

    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_apps",
        route_key,
        &idem_key,
        201,
        &replay_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(installed)).into_response())
}

async fn handle_integration_list_webhook_subscriptions(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<ListQueryParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_integration_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_integration(
        &principal,
        principal.store_id(),
        PermissionScope::WebhooksRead,
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    let app_id = PgWebhookRepository::resolve_or_bind_app_in_tx(
        &mut tx,
        &principal,
        state.config.master_key.expose_secret().as_bytes(),
        1,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let items = PgWebhookRepository::list_subscriptions_for_app(&state.pool, scope, app_id, limit)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

async fn handle_integration_create_webhook_subscription(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateWebhookSubscriptionInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_integration_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_integration(
        &principal,
        principal.store_id(),
        PermissionScope::WebhooksWrite,
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = "POST /integrations/webhooks/subscriptions";
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let app_id = PgWebhookRepository::resolve_or_bind_app_in_tx(
        &mut tx,
        &principal,
        state.config.master_key.expose_secret().as_bytes(),
        1,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let principal_scope = format!("integration_webhooks:{app_id}");
    match PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        &principal_scope,
        route_key,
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
            tx.commit()
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
            return Ok((status, Json(response_json)).into_response());
        }
        IdempotencyOutcome::AcquiredFresh => {}
    }

    let created = PgWebhookRepository::create_subscription_in_tx(
        &mut tx,
        scope,
        app_id,
        &integration_actor_label(&principal),
        trace.request_id,
        state.config.master_key.expose_secret().as_bytes(),
        1,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    // Display signing_secret & verification_challenge ONLY ONCE; scrub from idempotency_keys replay record!
    let mut sanitized_for_replay = created.clone();
    sanitized_for_replay.signing_secret = None;
    sanitized_for_replay.verification_challenge = None;
    let replay_json = serde_json::to_value(&sanitized_for_replay).unwrap_or_default();

    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        &principal_scope,
        route_key,
        &idem_key,
        201,
        &replay_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(created)).into_response())
}

// =============================================================================
// P4-01 — STAFF AUTHENTICATION & TOTP MFA HANDLERS
// =============================================================================

async fn handle_admin_auth_login(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    Extension(limiter): Extension<AdminAuthRateLimiter>,
    headers: HeaderMap,
    Json(mut body): Json<AdminLoginInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let trusted_client_ip = if state.config.trust_proxy_headers {
        headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    if !limiter.check_and_record(&body.email, trusted_client_ip) {
        let email_hash = sha256_token_hex(&body.email.trim().to_ascii_lowercase());
        let _ = PgAuditRepository::record(
            &state.pool,
            &NewAuditEvent {
                store_id: body.store_id,
                actor_type: AuditActorType::System,
                actor_id: "rate_limited".to_string(),
                action: "auth.rate_limit_exceeded".to_string(),
                target_type: "admin_auth_login".to_string(),
                target_id: email_hash[..16].to_string(),
                request_id: trace.request_id,
                ip_hash: trusted_client_ip.map(|ip| sha256_token_hex(ip)[..16].to_string()),
                metadata: serde_json::json!({ "endpoint": "POST /api/v1/admin/auth/login" }),
            },
        )
        .await;
        return Err(HttpAppError {
            status: StatusCode::TOO_MANY_REQUESTS,
            envelope: ApiErrorEnvelope::new(
                "AUTH_RATE_LIMIT_EXCEEDED",
                "Too many authentication attempts; please retry later",
                trace.request_id,
            ),
        });
    }

    body.ip_hash = trusted_client_ip.map(|ip| sha256_token_hex(ip)[..16].to_string());
    body.user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(256).collect());

    let challenge = PgIdentityRepository::login_staff(&state.pool, trace.request_id, &body)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(challenge)))
}

async fn handle_admin_auth_mfa_verify(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    Extension(limiter): Extension<AdminAuthRateLimiter>,
    headers: HeaderMap,
    Json(body): Json<AdminMfaVerifyInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let raw_bearer = extract_bearer_token(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let trusted_client_ip = if state.config.trust_proxy_headers {
        headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    if !limiter.check_and_record(raw_bearer, trusted_client_ip) {
        let token_hash = sha256_token_hex(raw_bearer);
        let _ = PgAuditRepository::record(
            &state.pool,
            &NewAuditEvent {
                store_id: None,
                actor_type: AuditActorType::System,
                actor_id: "rate_limited".to_string(),
                action: "auth.rate_limit_exceeded".to_string(),
                target_type: "admin_auth_mfa_verify".to_string(),
                target_id: token_hash[..16].to_string(),
                request_id: trace.request_id,
                ip_hash: trusted_client_ip.map(|ip| sha256_token_hex(ip)[..16].to_string()),
                metadata: serde_json::json!({ "endpoint": "POST /api/v1/admin/auth/mfa/verify" }),
            },
        )
        .await;
        return Err(HttpAppError {
            status: StatusCode::TOO_MANY_REQUESTS,
            envelope: ApiErrorEnvelope::new(
                "AUTH_RATE_LIMIT_EXCEEDED",
                "Too many MFA verification attempts; please retry later",
                trace.request_id,
            ),
        });
    }

    let outcome = PgIdentityRepository::verify_mfa_or_step_up(
        &state.pool,
        state.config.master_key.expose_secret().as_bytes(),
        1,
        raw_bearer,
        trace.request_id,
        None,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(outcome)))
}

// =============================================================================
// P3-05-08 — ADMIN TAX API HANDLERS
// =============================================================================

async fn handle_admin_list_tax_zones(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<ListQueryParams>,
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
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgTaxRepository::list_zones(&state.pool, scope, limit)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

async fn handle_admin_create_tax_zone(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateTaxZoneInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CatalogWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = "POST /admin/tax/zones";
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    match PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_tax",
        route_key,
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
            tx.commit()
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
            return Ok((status, Json(response_json)).into_response());
        }
        IdempotencyOutcome::AcquiredFresh => {}
    }

    let created = PgTaxRepository::create_zone_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&created).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_tax",
        route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(created)).into_response())
}

async fn handle_admin_update_tax_zone(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(zone_id_str): Path<String>,
    Json(body): Json<UpdateTaxZoneInput>,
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
    let zone_id = Uuid::parse_str(&zone_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_TAX_ZONE_ID",
                message: "zone_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let updated = PgTaxRepository::update_zone_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        zone_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(updated)))
}

async fn handle_admin_list_tax_rules(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<ListQueryParams>,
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
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgTaxRepository::list_rules(&state.pool, scope, limit)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

async fn handle_admin_create_tax_rule(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateTaxRuleInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CatalogWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = "POST /admin/tax/rules";
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    match PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_tax",
        route_key,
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
            tx.commit()
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
            return Ok((status, Json(response_json)).into_response());
        }
        IdempotencyOutcome::AcquiredFresh => {}
    }

    let created = PgTaxRepository::create_rule_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&created).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_tax",
        route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(created)).into_response())
}

async fn handle_admin_update_tax_rule(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(rule_id_str): Path<String>,
    Json(body): Json<UpdateTaxRuleInput>,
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
    let rule_id = Uuid::parse_str(&rule_id_str).map_err(|_| {
        HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_TAX_RULE_ID",
                message: "rule_id must be a valid UUID".to_string(),
            },
            trace.request_id,
        )
    })?;

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let updated = PgTaxRepository::update_rule_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        rule_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::OK, Json(updated)))
}

async fn handle_admin_create_tax_exemption(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateTaxExemptionInput>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CatalogWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&body).unwrap_or_default();
    let route_key = "POST /admin/tax/exemptions";
    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    match PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_tax",
        route_key,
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
            tx.commit()
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
            return Ok((status, Json(response_json)).into_response());
        }
        IdempotencyOutcome::AcquiredFresh => {}
    }

    let created = PgTaxRepository::create_exemption_in_tx(
        &mut tx,
        scope,
        staff_user_id(&principal),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let response_json = serde_json::to_value(&created).unwrap_or_default();
    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_tax",
        route_key,
        &idem_key,
        201,
        &response_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(created)).into_response())
}

async fn handle_admin_preview_tax(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<TaxPreviewInput>,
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

    let result = PgTaxRepository::preview_tax(&state.pool, scope, &body)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(result)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_base_env() -> HashMap<String, String> {
        let mut m = HashMap::new();
        m.insert("FERQORA_ENV".to_string(), "test".to_string());
        m.insert(
            "DATABASE_URL".to_string(),
            "postgres://ferqora:ferqora_dev_only@localhost:55432/ferqora_test".to_string(),
        );
        m.insert(
            "FERQORA_MASTER_KEY".to_string(),
            "master_key_with_at_least_32_characters_entropy_ok!".to_string(),
        );
        m.insert(
            "FERQORA_SESSION_SECRET".to_string(),
            "session_secret_with_at_least_32_characters_ok!".to_string(),
        );
        m
    }

    #[test]
    fn api_config_validates_secrets_cors_and_production_guards() {
        let env = valid_base_env();
        let cfg = ApiConfig::from_map(&env).unwrap();
        let debug_str = format!("{cfg:?}");
        assert!(!debug_str.contains("ferqora_dev_only"));
        assert!(!debug_str.contains("master_key_with_at_least"));
        assert!(debug_str.contains("[REDACTED]"));

        let mut prod_bad = env.clone();
        prod_bad.insert("FERQORA_ENV".to_string(), "production".to_string());
        assert!(matches!(
            ApiConfig::from_map(&prod_bad),
            Err(DomainError::Validation {
                code: "INSECURE_DEV_CREDENTIALS_IN_PRODUCTION",
                ..
            })
        ));

        let mut prod_missing_wh = prod_bad.clone();
        prod_missing_wh.insert(
            "DATABASE_URL".to_string(),
            "postgres://ferqora:strong_prod_pass_999@postgres:5432/ferqora".to_string(),
        );
        assert!(matches!(
            ApiConfig::from_map(&prod_missing_wh),
            Err(DomainError::Validation {
                code: "MISSING_STRIPE_WEBHOOK_SECRET",
                ..
            })
        ));

        let mut wildcard_cors = env;
        wildcard_cors.insert("FERQORA_CORS_ALLOWED_ORIGINS".to_string(), "*".to_string());
        assert!(matches!(
            ApiConfig::from_map(&wildcard_cors),
            Err(DomainError::Validation {
                code: "WILDCARD_CORS_FORBIDDEN",
                ..
            })
        ));
    }
}
