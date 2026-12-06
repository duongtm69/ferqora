//! Typed, hardened outbound Stripe REST API client (`crates/ferqora-payment/src/stripe_client.rs`).
//!
//! Security & Reliability Guarantees:
//! - Production client hardcodes `https://api.stripe.com` (HTTPS-only; untrusted input can never
//!   override the base URL).
//! - Local test-server override is gated to explicit loopback addresses (`127.0.0.1` / `localhost`)
//!   and rejected outright in `production` environment.
//! - Uses `reqwest` with `rustls-tls-webpki-roots` (zero OpenSSL OS dependency, `#![forbid(unsafe_code)]`).
//! - Enforces connect timeout (5s), total timeout (15s), no HTTP redirects, and bounded response
//!   body reading (`<= 512 KiB`).
//! - Never logs or exposes `Authorization` headers, secret keys, or PaymentIntent `client_secret`s.

use std::time::Duration;

use ferqora_foundation::DomainError;
use ferqora_observability::RedactedSecret;
use reqwest::{header, redirect::Policy, Client, StatusCode};
use serde::{Deserialize, Serialize};

pub const OFFICIAL_STRIPE_API_BASE_URL: &str = "https://api.stripe.com";
pub const DEFAULT_STRIPE_API_VERSION: &str = "2025-02-24.acacia";
const MAX_STRIPE_RESPONSE_BYTES: usize = 512 * 1024;
const CONNECT_TIMEOUT_SECS: u64 = 5;
const REQUEST_TIMEOUT_SECS: u64 = 15;

#[derive(Debug, Clone)]
pub struct StripeHttpClient {
    http: Client,
    base_url: String,
    api_version: String,
    is_test_override: bool,
}

#[derive(Debug, Clone)]
pub struct CreateStripePaymentIntentRequest {
    pub amount_minor: i64,
    pub currency: String,
    pub capture_method: String,
    pub store_id: String,
    pub order_id: String,
    pub order_number: String,
    pub payment_intent_id: String,
    pub customer_email: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CreateStripeRefundRequest {
    pub provider_payment_intent_id: String,
    pub amount_minor: i64,
    pub reason: Option<String>,
    pub store_id: String,
    pub order_id: String,
    pub ferqora_refund_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StripeNextAction {
    #[serde(rename = "type")]
    pub action_type: Option<String>,
    pub redirect_to_url: Option<StripeRedirectToUrl>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StripeRedirectToUrl {
    pub url: Option<String>,
    pub return_url: Option<String>,
}

#[derive(Clone, Deserialize)]
pub struct StripePaymentIntentResponse {
    pub id: String,
    pub status: String,
    pub amount: i64,
    #[serde(default)]
    pub amount_received: i64,
    #[serde(default)]
    pub amount_capturable: i64,
    pub currency: String,
    pub client_secret: Option<String>,
    #[serde(default)]
    pub livemode: bool,
    pub latest_charge: Option<String>,
    pub next_action: Option<StripeNextAction>,
    #[serde(default)]
    pub metadata: std::collections::HashMap<String, String>,
    #[serde(skip)]
    pub stripe_request_id: Option<String>,
}

impl std::fmt::Debug for StripePaymentIntentResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StripePaymentIntentResponse")
            .field("id", &self.id)
            .field("status", &self.status)
            .field("amount", &self.amount)
            .field("amount_received", &self.amount_received)
            .field("amount_capturable", &self.amount_capturable)
            .field("currency", &self.currency)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .field("livemode", &self.livemode)
            .field("latest_charge", &self.latest_charge)
            .field("next_action", &self.next_action)
            .field("metadata", &self.metadata)
            .field("stripe_request_id", &self.stripe_request_id)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct StripeRefundResponse {
    pub id: String,
    pub status: Option<String>,
    pub amount: i64,
    pub currency: String,
    pub payment_intent: Option<String>,
    pub charge: Option<String>,
    pub failure_reason: Option<String>,
    #[serde(skip)]
    pub stripe_request_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct StripeErrorEnvelope {
    error: StripeErrorBody,
}

#[derive(Debug, Deserialize)]
struct StripeErrorBody {
    #[serde(rename = "type")]
    error_type: Option<String>,
    code: Option<String>,
    decline_code: Option<String>,
    message: Option<String>,
}

#[derive(Debug, Clone)]
pub enum StripeClientError {
    InvalidRequest {
        code: String,
        message: String,
        request_id: Option<String>,
    },
    AuthenticationFailed {
        message: String,
        request_id: Option<String>,
    },
    PermissionDenied {
        message: String,
        request_id: Option<String>,
    },
    CardDeclined {
        code: String,
        message: String,
        request_id: Option<String>,
    },
    IdempotencyConflict {
        message: String,
        request_id: Option<String>,
    },
    RateLimited {
        retry_after_secs: Option<u64>,
        request_id: Option<String>,
    },
    ProviderUnavailable {
        status: u16,
        message: String,
        request_id: Option<String>,
    },
    Timeout {
        message: String,
    },
    NetworkFailure {
        message: String,
    },
    MalformedResponse {
        message: String,
        request_id: Option<String>,
    },
}

impl StripeClientError {
    /// Returns `true` when Stripe may have executed the operation despite an uncertain transport
    /// or 5xx outcome. Callers MUST enter a reconciliation path and MUST NEVER generate a new
    /// idempotency key or falsely mark the payment/refund permanently failed.
    #[must_use]
    pub const fn is_unknown_outcome(&self) -> bool {
        matches!(
            self,
            Self::Timeout { .. }
                | Self::NetworkFailure { .. }
                | Self::ProviderUnavailable { .. }
                | Self::RateLimited { .. }
        )
    }

    #[must_use]
    pub fn stripe_error_code(&self) -> &str {
        match self {
            Self::InvalidRequest { code, .. } => code.as_str(),
            Self::AuthenticationFailed { .. } => "stripe_auth_failed",
            Self::PermissionDenied { .. } => "stripe_permission_denied",
            Self::CardDeclined { code, .. } => code.as_str(),
            Self::IdempotencyConflict { .. } => "stripe_idempotency_conflict",
            Self::RateLimited { .. } => "stripe_rate_limited",
            Self::ProviderUnavailable { .. } => "stripe_provider_unavailable",
            Self::Timeout { .. } => "stripe_timeout",
            Self::NetworkFailure { .. } => "stripe_network_failure",
            Self::MalformedResponse { .. } => "stripe_malformed_response",
        }
    }

    #[must_use]
    pub fn to_domain_error(&self) -> DomainError {
        match self {
            Self::InvalidRequest { message, .. } => DomainError::Validation {
                code: "STRIPE_INVALID_REQUEST",
                message: message.clone(),
            },
            Self::AuthenticationFailed { .. } => DomainError::Unauthorized {
                code: "STRIPE_AUTHENTICATION_FAILED",
                message: "Merchant Stripe credentials were rejected by Stripe".to_string(),
            },
            Self::PermissionDenied { .. } => DomainError::Forbidden {
                code: "STRIPE_PERMISSION_DENIED",
                message: "Merchant Stripe restricted API key lacks required endpoint permissions"
                    .to_string(),
            },
            Self::CardDeclined { message, .. } => DomainError::Validation {
                code: "STRIPE_PAYMENT_DECLINED",
                message: message.clone(),
            },
            Self::IdempotencyConflict { message, .. } => DomainError::Conflict {
                code: "STRIPE_IDEMPOTENCY_CONFLICT",
                message: message.clone(),
            },
            Self::RateLimited { .. } => DomainError::Conflict {
                code: "STRIPE_RATE_LIMITED",
                message:
                    "Stripe API rate limit exceeded; retry safely with the same idempotency key"
                        .to_string(),
            },
            Self::ProviderUnavailable { status, .. } => DomainError::Conflict {
                code: "STRIPE_PROVIDER_UNAVAILABLE",
                message: format!(
                    "Stripe API temporarily unavailable (HTTP {status}); reconciliation required"
                ),
            },
            Self::Timeout { .. } => DomainError::Conflict {
                code: "STRIPE_REQUEST_TIMEOUT",
                message:
                    "Stripe API request timed out; outcome unknown and queued for reconciliation"
                        .to_string(),
            },
            Self::NetworkFailure { .. } => DomainError::Conflict {
                code: "STRIPE_NETWORK_FAILURE",
                message:
                    "Stripe API network failure; outcome unknown and queued for reconciliation"
                        .to_string(),
            },
            Self::MalformedResponse { message, .. } => {
                DomainError::Database(format!("Unexpected Stripe API response: {message}"))
            }
        }
    }
}

impl StripeHttpClient {
    /// Constructs a production-hardened Stripe REST client pinned strictly to
    /// `https://api.stripe.com`.
    pub fn new_production(api_version: impl Into<String>) -> Result<Self, DomainError> {
        let http = build_hardened_reqwest_client()?;
        let ver = api_version.into();
        let api_version = if ver.trim().is_empty() {
            DEFAULT_STRIPE_API_VERSION.to_string()
        } else {
            ver.trim().to_string()
        };
        Ok(Self {
            http,
            base_url: OFFICIAL_STRIPE_API_BASE_URL.to_string(),
            api_version,
            is_test_override: false,
        })
    }

    /// Constructs an isolated loopback test client for local Stripe-compatible HTTP mock servers.
    /// Strictly refuses non-loopback targets and refuses `production` environments.
    pub fn new_for_local_test(
        app_env: &str,
        base_url: impl Into<String>,
        api_version: impl Into<String>,
    ) -> Result<Self, DomainError> {
        if app_env.eq_ignore_ascii_case("production") {
            return Err(DomainError::Forbidden {
                code: "STRIPE_BASE_URL_OVERRIDE_FORBIDDEN",
                message: "Custom Stripe API base URL is strictly forbidden in production"
                    .to_string(),
            });
        }
        let raw = base_url.into().trim().trim_end_matches('/').to_string();
        let parsed = reqwest::Url::parse(&raw).map_err(|_| DomainError::Validation {
            code: "STRIPE_TEST_BASE_URL_NOT_LOOPBACK",
            message: "Local test Stripe base URL must be a valid http://127.0.0.1:<port> or http://localhost:<port> URL".to_string(),
        })?;
        let is_strict_loopback = parsed.scheme() == "http"
            && parsed.username().is_empty()
            && parsed.password().is_none()
            && matches!(parsed.host_str(), Some("127.0.0.1") | Some("localhost"))
            && (parsed.path().is_empty() || parsed.path() == "/")
            && parsed.query().is_none()
            && parsed.fragment().is_none();
        if !is_strict_loopback {
            return Err(DomainError::Validation {
                code: "STRIPE_TEST_BASE_URL_NOT_LOOPBACK",
                message: "Local test Stripe base URL must be http://127.0.0.1:<port> or http://localhost:<port> with no credentials, path, or query".to_string(),
            });
        }
        let http = build_hardened_reqwest_client()?;
        Ok(Self {
            http,
            base_url: raw,
            api_version: api_version.into(),
            is_test_override: true,
        })
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    #[must_use]
    pub const fn is_test_override(&self) -> bool {
        self.is_test_override
    }

    /// `POST /v1/payment_intents`
    pub async fn create_payment_intent(
        &self,
        secret_key: &RedactedSecret,
        idempotency_key: &str,
        req: &CreateStripePaymentIntentRequest,
    ) -> Result<StripePaymentIntentResponse, StripeClientError> {
        let currency_lower = req.currency.trim().to_ascii_lowercase();
        let mut form: Vec<(String, String)> = vec![
            ("amount".to_string(), req.amount_minor.to_string()),
            ("currency".to_string(), currency_lower),
            ("capture_method".to_string(), req.capture_method.clone()),
            (
                "automatic_payment_methods[enabled]".to_string(),
                "true".to_string(),
            ),
            ("metadata[store_id]".to_string(), req.store_id.clone()),
            ("metadata[order_id]".to_string(), req.order_id.clone()),
            (
                "metadata[order_number]".to_string(),
                req.order_number.clone(),
            ),
            (
                "metadata[payment_intent_id]".to_string(),
                req.payment_intent_id.clone(),
            ),
        ];
        if let Some(ref email) = req.customer_email {
            if !email.trim().is_empty() {
                form.push(("receipt_email".to_string(), email.trim().to_string()));
            }
        }
        if let Some(ref desc) = req.description {
            if !desc.trim().is_empty() {
                form.push(("description".to_string(), desc.trim().to_string()));
            }
        }

        let (mut parsed, req_id): (StripePaymentIntentResponse, Option<String>) = self
            .post_form(
                "/v1/payment_intents",
                secret_key,
                Some(idempotency_key),
                &form,
            )
            .await?;
        parsed.stripe_request_id = req_id;
        Ok(parsed)
    }

    /// `GET /v1/payment_intents/{id}`
    pub async fn retrieve_payment_intent(
        &self,
        secret_key: &RedactedSecret,
        provider_intent_ref: &str,
    ) -> Result<StripePaymentIntentResponse, StripeClientError> {
        validate_stripe_object_id(provider_intent_ref, "pi_")?;
        let path = format!("/v1/payment_intents/{provider_intent_ref}");
        let (mut parsed, req_id): (StripePaymentIntentResponse, Option<String>) =
            self.get_json(&path, secret_key).await?;
        parsed.stripe_request_id = req_id;
        Ok(parsed)
    }

    /// `POST /v1/payment_intents/{id}/capture`
    pub async fn capture_payment_intent(
        &self,
        secret_key: &RedactedSecret,
        idempotency_key: &str,
        provider_intent_ref: &str,
        amount_to_capture_minor: Option<i64>,
    ) -> Result<StripePaymentIntentResponse, StripeClientError> {
        validate_stripe_object_id(provider_intent_ref, "pi_")?;
        let path = format!("/v1/payment_intents/{provider_intent_ref}/capture");
        let mut form: Vec<(String, String)> = Vec::new();
        if let Some(amt) = amount_to_capture_minor {
            form.push(("amount_to_capture".to_string(), amt.to_string()));
        }
        let (mut parsed, req_id): (StripePaymentIntentResponse, Option<String>) = self
            .post_form(&path, secret_key, Some(idempotency_key), &form)
            .await?;
        parsed.stripe_request_id = req_id;
        Ok(parsed)
    }

    /// `POST /v1/payment_intents/{id}/cancel`
    pub async fn cancel_payment_intent(
        &self,
        secret_key: &RedactedSecret,
        idempotency_key: &str,
        provider_intent_ref: &str,
        cancellation_reason: Option<&str>,
    ) -> Result<StripePaymentIntentResponse, StripeClientError> {
        validate_stripe_object_id(provider_intent_ref, "pi_")?;
        let path = format!("/v1/payment_intents/{provider_intent_ref}/cancel");
        let mut form: Vec<(String, String)> = Vec::new();
        if let Some(reason) = cancellation_reason {
            let mapped = map_stripe_cancel_reason(reason);
            form.push(("cancellation_reason".to_string(), mapped.to_string()));
        }
        let (mut parsed, req_id): (StripePaymentIntentResponse, Option<String>) = self
            .post_form(&path, secret_key, Some(idempotency_key), &form)
            .await?;
        parsed.stripe_request_id = req_id;
        Ok(parsed)
    }

    /// `POST /v1/payment_intents/{id}/confirm` — Strictly restricted to official Stripe Test Mode
    /// PaymentMethod tokens (`pm_card_*`) and Test Mode secret keys (`rk_test_*` / `sk_test_*`)
    /// for authorized Test Mode verification (`STRIPE-TEST-01`). Fails closed on any Live Mode
    /// key prefix or `livemode == true` response (`P5-10C-SEC-01`).
    pub async fn confirm_payment_intent_with_test_method(
        &self,
        secret_key: &RedactedSecret,
        provider_intent_ref: &str,
        test_payment_method: &str,
        return_url: &str,
    ) -> Result<StripePaymentIntentResponse, StripeClientError> {
        validate_stripe_object_id(provider_intent_ref, "pi_")?;
        let sk_raw = secret_key.expose_secret().trim();
        if !(sk_raw.starts_with("rk_test_") || sk_raw.starts_with("sk_test_")) {
            return Err(StripeClientError::PermissionDenied {
                message:
                    "confirm_payment_intent_with_test_method strictly forbids non-test secret keys"
                        .to_string(),
                request_id: None,
            });
        }
        if !test_payment_method.starts_with("pm_card_") {
            return Err(StripeClientError::InvalidRequest {
                code: "non_test_payment_method_forbidden".to_string(),
                message:
                    "Server-side confirm helper only accepts official Stripe pm_card_* test tokens"
                        .to_string(),
                request_id: None,
            });
        }
        let path = format!("/v1/payment_intents/{provider_intent_ref}/confirm");
        let form = vec![
            (
                "payment_method".to_string(),
                test_payment_method.to_string(),
            ),
            ("return_url".to_string(), return_url.to_string()),
        ];
        let (mut parsed, req_id): (StripePaymentIntentResponse, Option<String>) =
            self.post_form(&path, secret_key, None, &form).await?;
        parsed.stripe_request_id = req_id.clone();
        if parsed.livemode {
            return Err(StripeClientError::PermissionDenied {
                message: "SECURITY INCIDENT: confirm_payment_intent_with_test_method received livemode=true response".to_string(),
                request_id: req_id,
            });
        }
        Ok(parsed)
    }

    /// `POST /v1/refunds`
    pub async fn create_refund(
        &self,
        secret_key: &RedactedSecret,
        idempotency_key: &str,
        req: &CreateStripeRefundRequest,
    ) -> Result<StripeRefundResponse, StripeClientError> {
        validate_stripe_object_id(&req.provider_payment_intent_id, "pi_")?;
        let mut form: Vec<(String, String)> = vec![
            (
                "payment_intent".to_string(),
                req.provider_payment_intent_id.clone(),
            ),
            ("amount".to_string(), req.amount_minor.to_string()),
            ("metadata[store_id]".to_string(), req.store_id.clone()),
            ("metadata[order_id]".to_string(), req.order_id.clone()),
            (
                "metadata[ferqora_refund_id]".to_string(),
                req.ferqora_refund_id.clone(),
            ),
        ];
        if let Some(ref reason) = req.reason {
            form.push((
                "reason".to_string(),
                map_stripe_refund_reason(reason).to_string(),
            ));
        }
        let (mut parsed, req_id): (StripeRefundResponse, Option<String>) = self
            .post_form("/v1/refunds", secret_key, Some(idempotency_key), &form)
            .await?;
        parsed.stripe_request_id = req_id;
        Ok(parsed)
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        secret_key: &RedactedSecret,
    ) -> Result<(T, Option<String>), StripeClientError> {
        let url = format!("{}{}", self.base_url, path);
        let req = self
            .http
            .get(&url)
            .bearer_auth(secret_key.expose_secret())
            .header("Stripe-Version", &self.api_version);

        let resp = req.send().await.map_err(map_transport_error)?;
        parse_bounded_stripe_response(resp).await
    }

    async fn post_form<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
        secret_key: &RedactedSecret,
        idempotency_key: Option<&str>,
        form: &[(String, String)],
    ) -> Result<(T, Option<String>), StripeClientError> {
        let url = format!("{}{}", self.base_url, path);
        let mut req = self
            .http
            .post(&url)
            .bearer_auth(secret_key.expose_secret())
            .header("Stripe-Version", &self.api_version)
            .form(form);

        if let Some(idem) = idempotency_key {
            req = req.header("Idempotency-Key", idem);
        }

        let resp = req.send().await.map_err(map_transport_error)?;
        parse_bounded_stripe_response(resp).await
    }
}

fn build_hardened_reqwest_client() -> Result<Client, DomainError> {
    Client::builder()
        .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
        .timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS))
        .redirect(Policy::none())
        .user_agent("ferqora-commerce/0.5 (merchant-direct-stripe)")
        .build()
        .map_err(|e| DomainError::Database(format!("Failed to initialize Stripe HTTP client: {e}")))
}

fn validate_stripe_object_id(id: &str, required_prefix: &str) -> Result<(), StripeClientError> {
    let valid = id.starts_with(required_prefix)
        && id.len() > required_prefix.len()
        && id.len() <= 128
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid {
        return Err(StripeClientError::InvalidRequest {
            code: "invalid_stripe_object_id".to_string(),
            message: format!(
                "Invalid Stripe object identifier (expected prefix '{required_prefix}')"
            ),
            request_id: None,
        });
    }
    Ok(())
}

/// Maps free-form FERQORA refund reasons to Stripe's strict enum (`duplicate`, `fraudulent`,
/// `requested_by_customer`).
#[must_use]
pub fn map_stripe_refund_reason(reason: &str) -> &'static str {
    let lower = reason.to_ascii_lowercase();
    if lower.contains("duplicate") {
        "duplicate"
    } else if lower.contains("fraud") {
        "fraudulent"
    } else {
        "requested_by_customer"
    }
}

/// Maps free-form FERQORA cancel reasons to Stripe's strict cancellation_reason enum.
#[must_use]
pub fn map_stripe_cancel_reason(reason: &str) -> &'static str {
    let lower = reason.to_ascii_lowercase();
    if lower.contains("duplicate") {
        "duplicate"
    } else if lower.contains("fraud") {
        "fraudulent"
    } else if lower.contains("abandon") || lower.contains("expir") {
        "abandoned"
    } else {
        "requested_by_customer"
    }
}

fn map_transport_error(err: reqwest::Error) -> StripeClientError {
    if err.is_timeout() {
        StripeClientError::Timeout {
            message: "Stripe API request timed out".to_string(),
        }
    } else {
        // Deliberately avoid printing full URL query/auth details
        StripeClientError::NetworkFailure {
            message: format!("Stripe API transport error: {}", err.without_url()),
        }
    }
}

async fn parse_bounded_stripe_response<T: for<'de> Deserialize<'de>>(
    mut resp: reqwest::Response,
) -> Result<(T, Option<String>), StripeClientError> {
    let status = resp.status();
    let request_id = resp
        .headers()
        .get("request-id")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let retry_after_secs = resp
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());

    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(map_transport_error)? {
        if body.len().saturating_add(chunk.len()) > MAX_STRIPE_RESPONSE_BYTES {
            return Err(StripeClientError::MalformedResponse {
                message: "Stripe response exceeded 512 KiB safety bound".to_string(),
                request_id,
            });
        }
        body.extend_from_slice(&chunk);
    }

    if status.is_success() {
        let parsed: T =
            serde_json::from_slice(&body).map_err(|e| StripeClientError::MalformedResponse {
                message: format!("Invalid JSON from Stripe API: {e}"),
                request_id: request_id.clone(),
            })?;
        return Ok((parsed, request_id));
    }

    let stripe_err = serde_json::from_slice::<StripeErrorEnvelope>(&body)
        .ok()
        .map(|env| env.error);
    let err_type = stripe_err
        .as_ref()
        .and_then(|e| e.error_type.clone())
        .unwrap_or_default();
    let err_code = stripe_err
        .as_ref()
        .and_then(|e| e.decline_code.clone().or_else(|| e.code.clone()))
        .unwrap_or_else(|| format!("http_{}", status.as_u16()));
    let err_msg = stripe_err
        .as_ref()
        .and_then(|e| e.message.clone())
        .unwrap_or_else(|| format!("Stripe API returned HTTP {}", status.as_u16()));

    Err(match status {
        StatusCode::UNAUTHORIZED => StripeClientError::AuthenticationFailed {
            message: err_msg,
            request_id,
        },
        StatusCode::FORBIDDEN => StripeClientError::PermissionDenied {
            message: err_msg,
            request_id,
        },
        StatusCode::PAYMENT_REQUIRED => StripeClientError::CardDeclined {
            code: err_code,
            message: err_msg,
            request_id,
        },
        StatusCode::CONFLICT => StripeClientError::IdempotencyConflict {
            message: err_msg,
            request_id,
        },
        StatusCode::TOO_MANY_REQUESTS => StripeClientError::RateLimited {
            retry_after_secs,
            request_id,
        },
        s if s.is_server_error() => StripeClientError::ProviderUnavailable {
            status: s.as_u16(),
            message: err_msg,
            request_id,
        },
        _ if err_type == "card_error" => StripeClientError::CardDeclined {
            code: err_code,
            message: err_msg,
            request_id,
        },
        _ if err_type == "idempotency_error" => StripeClientError::IdempotencyConflict {
            message: err_msg,
            request_id,
        },
        _ => StripeClientError::InvalidRequest {
            code: err_code,
            message: err_msg,
            request_id,
        },
    })
}
