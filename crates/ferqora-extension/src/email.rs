//! SSRF-safe, AEAD-encrypted transactional email notification engine for FERQORA.
//!
//! Security & Privacy Guarantees:
//! - Provider credentials (`smtp` / `resend_https`) are encrypted at rest via `FQMF2`
//!   ChaCha20-Poly1305 (`ferqora_identity::encrypt_secret_aead_fqmf2`) bound to
//!   `(store_id, config_id)` AAD and NEVER returned in plaintext by any API.
//! - Recipient email addresses are normalized, SHA-256 indexed for DSAR erasure matching,
//!   and AEAD-encrypted while queued; once a delivery reaches a terminal state (`sent`,
//!   `dead_lettered`, or `suppressed_tombstone`), `recipient_email_ciphertext` is wiped
//!   to `''::bytea` (zero PII retention in queue history).
//! - CRLF / NUL header injection is strictly rejected before storage or wire encoding.
//! - `smtp_tls_mode = "none_local_test"` is rejected fail-closed in staging/production.
//! - Production SMTP & HTTPS egress destinations resolve DNS and validate every IP via
//!   `validate_public_egress_ip` (SSRF protection).

use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use chrono::{DateTime, Duration, Utc};
use ferqora_foundation::{
    escape_html_interpolation, validate_public_egress_ip, DomainError, PaginationLimit, RequestId,
    StoreId, UserId,
};
use ferqora_identity::{
    decrypt_secret_aead_fqmf2, encrypt_secret_aead_fqmf2, sha256_token_hex, SecretAeadContext,
};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
};
use tokio_rustls::{
    rustls::{ClientConfig, RootCertStore},
    TlsConnector,
};
use url::{Host, Url};
use uuid::Uuid;

use crate::{compute_webhook_retry_backoff_secs, OutboxEventRecord, DEFAULT_DNS_TIMEOUT_MS};

pub const DEFAULT_EMAIL_TIMEOUT_MS: u64 = 10_000;
const EMAIL_CREDENTIAL_AAD_PURPOSE: &str = "email_provider_credential";
const EMAIL_RECIPIENT_AAD_PURPOSE: &str = "email_recipient";

// =============================================================================
// 1. TYPED CONFIGURATION & DELIVERY CONTRACTS
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailProviderKind {
    Disabled,
    ConsoleSink,
    Smtp,
    ResendHttps,
}

impl EmailProviderKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::ConsoleSink => "console_sink",
            Self::Smtp => "smtp",
            Self::ResendHttps => "resend_https",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, DomainError> {
        match raw.trim() {
            "disabled" => Ok(Self::Disabled),
            "console_sink" => Ok(Self::ConsoleSink),
            "smtp" => Ok(Self::Smtp),
            "resend_https" => Ok(Self::ResendHttps),
            other => Err(DomainError::Validation {
                code: "INVALID_EMAIL_PROVIDER_KIND",
                message: format!("Unsupported email provider_kind '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTlsMode {
    Starttls,
    ImplicitTls,
    NoneLocalTest,
}

impl SmtpTlsMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Starttls => "starttls",
            Self::ImplicitTls => "implicit_tls",
            Self::NoneLocalTest => "none_local_test",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, DomainError> {
        match raw.trim() {
            "starttls" => Ok(Self::Starttls),
            "implicit_tls" => Ok(Self::ImplicitTls),
            "none_local_test" => Ok(Self::NoneLocalTest),
            other => Err(DomainError::Validation {
                code: "INVALID_SMTP_TLS_MODE",
                message: format!("Unsupported smtp_tls_mode '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailTemplateKey {
    OrderConfirmed,
    FulfillmentShipped,
    RefundSucceeded,
    StaffInvite,
    PasswordReset,
    AdminTest,
}

impl EmailTemplateKey {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OrderConfirmed => "order_confirmed",
            Self::FulfillmentShipped => "fulfillment_shipped",
            Self::RefundSucceeded => "refund_succeeded",
            Self::StaffInvite => "staff_invite",
            Self::PasswordReset => "password_reset",
            Self::AdminTest => "admin_test",
        }
    }

    pub fn parse_str(raw: &str) -> Result<Self, DomainError> {
        match raw.trim() {
            "order_confirmed" => Ok(Self::OrderConfirmed),
            "fulfillment_shipped" => Ok(Self::FulfillmentShipped),
            "refund_succeeded" => Ok(Self::RefundSucceeded),
            "staff_invite" => Ok(Self::StaffInvite),
            "password_reset" => Ok(Self::PasswordReset),
            "admin_test" => Ok(Self::AdminTest),
            other => Err(DomainError::Validation {
                code: "INVALID_EMAIL_TEMPLATE_KEY",
                message: format!("Unsupported email template_key '{other}'"),
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminEmailConfigView {
    pub store_id: StoreId,
    pub provider_kind: EmailProviderKind,
    pub enabled: bool,
    pub from_name: String,
    pub from_email: String,
    pub reply_to_email: Option<String>,
    pub smtp_host: Option<String>,
    pub smtp_port: Option<i32>,
    pub smtp_tls_mode: SmtpTlsMode,
    pub smtp_username: Option<String>,
    pub has_credential: bool,
    pub credential_hint: Option<String>,
    pub api_endpoint_url: Option<String>,
    pub notify_order_confirmed: bool,
    pub notify_fulfillment_shipped: bool,
    pub notify_refund_succeeded: bool,
    pub last_tested_at: Option<DateTime<Utc>>,
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertEmailConfigInput {
    pub provider_kind: EmailProviderKind,
    pub enabled: bool,
    pub from_name: String,
    pub from_email: String,
    pub reply_to_email: Option<String>,
    pub smtp_host: Option<String>,
    pub smtp_port: Option<i32>,
    pub smtp_tls_mode: Option<SmtpTlsMode>,
    pub smtp_username: Option<String>,
    pub credential: Option<String>,
    pub api_endpoint_url: Option<String>,
    pub notify_order_confirmed: Option<bool>,
    pub notify_fulfillment_shipped: Option<bool>,
    pub notify_refund_succeeded: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminEmailDeliveryView {
    pub id: Uuid,
    pub store_id: StoreId,
    pub outbox_event_id: Option<Uuid>,
    pub template_key: String,
    pub locale: String,
    pub recipient_email_sha256: String,
    pub subject: String,
    pub status: String,
    pub attempts: i32,
    pub max_attempts: i32,
    pub next_attempt_at: DateTime<Utc>,
    pub provider_message_id: Option<String>,
    pub last_error_sanitized: Option<String>,
    pub sent_at: Option<DateTime<Utc>>,
    pub dead_lettered_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EmailDispatchMetrics {
    pub claimed: usize,
    pub sent: usize,
    pub retried: usize,
    pub dead_lettered: usize,
    pub suppressed_tombstone: usize,
}

// =============================================================================
// 2. VALIDATION, INJECTION GUARDS, REDACTION & AEAD CRYPTO
// =============================================================================

pub fn reject_email_header_injection(field: &str, value: &str) -> Result<(), DomainError> {
    if value.contains('\r') || value.contains('\n') || value.contains('\0') {
        return Err(DomainError::Validation {
            code: "EMAIL_HEADER_INJECTION_REJECTED",
            message: format!("Field '{field}' contains forbidden CR/LF/NUL control characters"),
        });
    }
    Ok(())
}

pub fn normalize_and_validate_email(field: &str, raw: &str) -> Result<String, DomainError> {
    reject_email_header_injection(field, raw)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 254 {
        return Err(DomainError::Validation {
            code: "INVALID_EMAIL_ADDRESS",
            message: format!("Field '{field}' must be between 1 and 254 characters"),
        });
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(DomainError::Validation {
            code: "INVALID_EMAIL_ADDRESS",
            message: format!("Field '{field}' must not contain whitespace"),
        });
    }
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err(DomainError::Validation {
            code: "INVALID_EMAIL_ADDRESS",
            message: format!("Field '{field}' must be a valid email address"),
        });
    };
    if local.is_empty() || domain.is_empty() || !domain.contains('.') || domain.contains('@') {
        return Err(DomainError::Validation {
            code: "INVALID_EMAIL_ADDRESS",
            message: format!("Field '{field}' must include a valid local-part and domain"),
        });
    }
    Ok(trimmed.to_ascii_lowercase())
}

#[must_use]
pub fn redact_credential_hint(secret: &str) -> String {
    let trimmed = secret.trim();
    let char_count = trimmed.chars().count();
    if char_count >= 8 {
        let suffix: String = trimmed
            .chars()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("****{suffix}")
    } else {
        "********".to_string()
    }
}

fn sanitize_delivery_error(raw: &str, secrets: &[&str]) -> String {
    let mut sanitized = raw.replace(['\r', '\n', '\0'], " ");
    for sec in secrets {
        if !sec.is_empty() {
            sanitized = sanitized.replace(sec, "[REDACTED]");
        }
    }
    sanitized.chars().take(400).collect()
}

fn validate_resend_endpoint_url(raw: &str, is_production_like: bool) -> Result<Url, DomainError> {
    reject_email_header_injection("api_endpoint_url", raw)?;
    let parsed = Url::parse(raw.trim()).map_err(|_| DomainError::Validation {
        code: "INVALID_EMAIL_ENDPOINT_URL",
        message: "api_endpoint_url must be a valid URL".to_string(),
    })?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DomainError::Validation {
            code: "INVALID_EMAIL_ENDPOINT_URL",
            message: "api_endpoint_url must not contain embedded credentials".to_string(),
        });
    }
    if parsed.scheme() != "https" && (is_production_like || parsed.scheme() != "http") {
        return Err(DomainError::Validation {
            code: "INSECURE_EMAIL_ENDPOINT_URL",
            message: "api_endpoint_url must use https:// in production/staging".to_string(),
        });
    }
    let host = parsed.host().ok_or(DomainError::Validation {
        code: "INVALID_EMAIL_ENDPOINT_URL",
        message: "api_endpoint_url must include a valid host".to_string(),
    })?;
    if is_production_like {
        match host {
            Host::Domain(dom) => {
                let d = dom.to_ascii_lowercase();
                if d == "localhost"
                    || d.ends_with(".localhost")
                    || d.ends_with(".internal")
                    || d.ends_with(".local")
                {
                    return Err(DomainError::Validation {
                        code: "SSRF_BLOCKED_HOST",
                        message: format!("SSRF protection blocked private or local host '{d}'"),
                    });
                }
            }
            Host::Ipv4(v4) => validate_public_egress_ip(std::net::IpAddr::V4(v4))?,
            Host::Ipv6(v6) => validate_public_egress_ip(std::net::IpAddr::V6(v6))?,
        }
    }
    Ok(parsed)
}

// =============================================================================
// 3. BILINGUAL TRANSACTIONAL EMAIL TEMPLATE ENGINE
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedEmailContent {
    pub subject: String,
    pub html_body: String,
    pub text_body: String,
}

fn var_str(vars: &serde_json::Value, key: &str, fallback: &str) -> String {
    vars.get(key)
        .and_then(|v| match v {
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| fallback.to_string())
}

#[must_use]
pub fn render_transactional_email(
    template_key: EmailTemplateKey,
    locale: &str,
    store_name: &str,
    vars: &serde_json::Value,
) -> RenderedEmailContent {
    let is_vi = locale.trim().to_ascii_lowercase().starts_with("vi");
    let safe_store = escape_html_interpolation(store_name);
    let order_number = var_str(vars, "order_number", "FQ-ORDER");
    let total_display = var_str(vars, "total_display", "0");
    let currency = var_str(vars, "currency", "USD");
    let tracking_number = var_str(vars, "tracking_number", "N/A");
    let reset_url = var_str(vars, "action_url", "https://example.invalid");

    let safe_order = escape_html_interpolation(&order_number);
    let safe_total = escape_html_interpolation(&total_display);
    let safe_currency = escape_html_interpolation(&currency);
    let safe_tracking = escape_html_interpolation(&tracking_number);
    let safe_url = escape_html_interpolation(&reset_url);

    let (subject, title, body_html, body_text) = match (template_key, is_vi) {
        (EmailTemplateKey::OrderConfirmed, true) => (
            format!("[{store_name}] Xac nhan don hang {order_number}"),
            format!("Cam on ban da dat hang tai {safe_store}"),
            format!(
                "<p>Don hang <strong>{safe_order}</strong> da duoc xac nhan.</p><p>Tong thanh toan: <strong>{safe_total} {safe_currency}</strong>.</p>"
            ),
            format!(
                "Don hang {order_number} tai {store_name} da duoc xac nhan. Tong thanh toan: {total_display} {currency}."
            ),
        ),
        (EmailTemplateKey::OrderConfirmed, false) => (
            format!("[{store_name}] Order confirmed: {order_number}"),
            format!("Thank you for your order with {safe_store}"),
            format!(
                "<p>Your order <strong>{safe_order}</strong> is confirmed.</p><p>Order total: <strong>{safe_total} {safe_currency}</strong>.</p>"
            ),
            format!(
                "Your order {order_number} with {store_name} is confirmed. Order total: {total_display} {currency}."
            ),
        ),
        (EmailTemplateKey::FulfillmentShipped, true) => (
            format!("[{store_name}] Don hang {order_number} da duoc giao van chuyen"),
            format!("Don hang {safe_order} dang tren duong giao"),
            format!(
                "<p>Don hang <strong>{safe_order}</strong> da duoc ban giao cho don vi van chuyen.</p><p>Ma van don: <code>{safe_tracking}</code>.</p>"
            ),
            format!(
                "Don hang {order_number} tai {store_name} da duoc giao van chuyen. Ma van don: {tracking_number}."
            ),
        ),
        (EmailTemplateKey::FulfillmentShipped, false) => (
            format!("[{store_name}] Your order {order_number} has shipped"),
            format!("Shipment update from {safe_store}"),
            format!(
                "<p>Your order <strong>{safe_order}</strong> has been handed off for delivery.</p><p>Tracking code: <code>{safe_tracking}</code>.</p>"
            ),
            format!(
                "Your order {order_number} from {store_name} has shipped. Tracking code: {tracking_number}."
            ),
        ),
        (EmailTemplateKey::RefundSucceeded, true) => (
            format!("[{store_name}] Hoan tien thanh cong cho don {order_number}"),
            format!("Thong bao hoan tien tu {safe_store}"),
            format!(
                "<p>Giao dich hoan tien cho don hang <strong>{safe_order}</strong> ({safe_total} {safe_currency}) da hoan tat.</p>"
            ),
            format!(
                "Giao dich hoan tien cho don hang {order_number} ({total_display} {currency}) tai {store_name} da hoan tat."
            ),
        ),
        (EmailTemplateKey::RefundSucceeded, false) => (
            format!("[{store_name}] Refund processed for order {order_number}"),
            format!("Refund confirmation from {safe_store}"),
            format!(
                "<p>Your refund for order <strong>{safe_order}</strong> ({safe_total} {safe_currency}) has been processed.</p>"
            ),
            format!(
                "Your refund for order {order_number} ({total_display} {currency}) from {store_name} has been processed."
            ),
        ),
        (EmailTemplateKey::StaffInvite, true) => (
            format!("[{store_name}] Loi moi tham gia quan tri cua hang"),
            format!("Loi moi quan tri vien {safe_store}"),
            format!("<p>Ban da duoc moi truy cap trang quan tri. Lien ket kich hoat: <a href=\"{safe_url}\">{safe_url}</a></p>"),
            format!("Ban duoc moi tham gia quan tri {store_name}. Kich hoat tai: {reset_url}"),
        ),
        (EmailTemplateKey::StaffInvite, false) => (
            format!("[{store_name}] Staff invitation to Merchant Admin"),
            format!("You have been invited to {safe_store}"),
            format!("<p>Accept your staff invitation here: <a href=\"{safe_url}\">{safe_url}</a></p>"),
            format!("You have been invited to {store_name} Merchant Admin: {reset_url}"),
        ),
        (EmailTemplateKey::PasswordReset, true) => (
            format!("[{store_name}] Yeu cau dat lai mat khau"),
            format!("Dat lai mat khau tai khoan {safe_store}"),
            format!("<p>Su dung lien ket sau de dat lai mat khau: <a href=\"{safe_url}\">{safe_url}</a></p>"),
            format!("Dat lai mat khau tai khoan {store_name}: {reset_url}"),
        ),
        (EmailTemplateKey::PasswordReset, false) => (
            format!("[{store_name}] Password reset request"),
            format!("Reset your password for {safe_store}"),
            format!("<p>Use the following link to reset your password: <a href=\"{safe_url}\">{safe_url}</a></p>"),
            format!("Reset your password for {store_name}: {reset_url}"),
        ),
        (EmailTemplateKey::AdminTest, true) => (
            format!("[{store_name}] Kiem tra gui email giao dich FERQORA"),
            format!("Cau hinh email giao dich {safe_store} hoat dong binh thuong"),
            "<p>Day la email kiem tra tu he thong thong bao giao dich FERQORA.</p>".to_string(),
            format!("Day la email kiem tra tu {store_name} tren he thong FERQORA."),
        ),
        (EmailTemplateKey::AdminTest, false) => (
            format!("[{store_name}] FERQORA transactional email test"),
            format!("{safe_store} email delivery check succeeded"),
            "<p>This is a verification message from your FERQORA transactional email configuration.</p>".to_string(),
            format!("This is a verification message from {store_name} on FERQORA."),
        ),
    };

    let clean_subject: String = subject
        .replace(['\r', '\n', '\0'], " ")
        .chars()
        .take(250)
        .collect();
    let html_body = format!(
        "<!doctype html><html><body style=\"font-family:system-ui,-apple-system,sans-serif;color:#0f172a;line-height:1.5\">\
         <div style=\"max-width:600px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:8px\">\
         <h1 style=\"font-size:18px;margin-top:0\">{title}</h1>{body_html}\
         <hr style=\"border:none;border-top:1px solid #e2e8f0;margin:20px 0\" />\
         <p style=\"font-size:12px;color:#64748b;margin:0\">Sent by {safe_store} via FERQORA</p>\
         </div></body></html>"
    );

    RenderedEmailContent {
        subject: clean_subject,
        html_body,
        text_body: body_text,
    }
}

// =============================================================================
// 4. EMAIL TRANSPORT PORT + CONSOLE SINK, SMTP/TLS & RESEND HTTPS ADAPTERS
// =============================================================================

#[derive(Debug, Clone)]
pub struct OutboundEmailMessage {
    pub delivery_id: Uuid,
    pub store_id: StoreId,
    pub provider_kind: EmailProviderKind,
    pub from_name: String,
    pub from_email: String,
    pub reply_to_email: Option<String>,
    pub recipient_email: String,
    pub subject: String,
    pub html_body: String,
    pub text_body: String,
    pub smtp_host: Option<String>,
    pub smtp_port: Option<u16>,
    pub smtp_tls_mode: SmtpTlsMode,
    pub smtp_username: Option<String>,
    pub credential: Option<String>,
    pub api_endpoint_url: Option<String>,
}

pub trait EmailTransportPort: Send + Sync {
    fn send<'a>(
        &'a self,
        msg: &'a OutboundEmailMessage,
    ) -> Pin<Box<dyn Future<Output = Result<String, DomainError>> + Send + 'a>>;
}

pub struct ConsoleSinkEmailTransport;

impl EmailTransportPort for ConsoleSinkEmailTransport {
    fn send<'a>(
        &'a self,
        msg: &'a OutboundEmailMessage,
    ) -> Pin<Box<dyn Future<Output = Result<String, DomainError>> + Send + 'a>> {
        Box::pin(async move {
            tracing::info!(
                delivery_id = %msg.delivery_id,
                store_id = %msg.store_id,
                subject = %msg.subject,
                "ConsoleSink dispatched redacted transactional email"
            );
            Ok(format!("console-{}", msg.delivery_id))
        })
    }
}

#[derive(Debug, Clone)]
pub struct RecordedEmailDelivery {
    pub delivery_id: Uuid,
    pub store_id: StoreId,
    pub from_email: String,
    pub recipient_email: String,
    pub subject: String,
    pub html_body: String,
    pub text_body: String,
}

#[derive(Default)]
pub struct RecordingEmailTransport {
    pub sent: Mutex<Vec<RecordedEmailDelivery>>,
}

impl EmailTransportPort for RecordingEmailTransport {
    fn send<'a>(
        &'a self,
        msg: &'a OutboundEmailMessage,
    ) -> Pin<Box<dyn Future<Output = Result<String, DomainError>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.sent.lock().map_err(|_| DomainError::Validation {
                code: "EMAIL_RECORDER_LOCK_POISONED",
                message: "In-memory email recorder lock poisoned".to_string(),
            })?;
            guard.push(RecordedEmailDelivery {
                delivery_id: msg.delivery_id,
                store_id: msg.store_id,
                from_email: msg.from_email.clone(),
                recipient_email: msg.recipient_email.clone(),
                subject: msg.subject.clone(),
                html_body: msg.html_body.clone(),
                text_body: msg.text_body.clone(),
            });
            Ok(format!("recorded-{}", msg.delivery_id))
        })
    }
}

pub struct ProductionEmailTransportRouter {
    is_production_like: bool,
    http_client: reqwest::Client,
}

impl ProductionEmailTransportRouter {
    #[must_use]
    pub fn new(is_production_like: bool) -> Self {
        let http_client = reqwest::Client::builder()
            .timeout(StdDuration::from_millis(DEFAULT_EMAIL_TIMEOUT_MS))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            is_production_like,
            http_client,
        }
    }

    async fn send_smtp(&self, msg: &OutboundEmailMessage) -> Result<String, DomainError> {
        let host = msg
            .smtp_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(DomainError::Validation {
                code: "MISSING_SMTP_HOST",
                message: "smtp_host is required for SMTP email delivery".to_string(),
            })?;
        let port = msg.smtp_port.ok_or(DomainError::Validation {
            code: "MISSING_SMTP_PORT",
            message: "smtp_port is required for SMTP email delivery".to_string(),
        })?;
        if self.is_production_like && msg.smtp_tls_mode == SmtpTlsMode::NoneLocalTest {
            return Err(DomainError::Validation {
                code: "INSECURE_SMTP_TLS_FORBIDDEN_IN_PRODUCTION",
                message: "smtp_tls_mode='none_local_test' is forbidden in production/staging"
                    .to_string(),
            });
        }

        let target_addr = resolve_smtp_target(host, port, self.is_production_like).await?;
        let stream = tokio::time::timeout(
            StdDuration::from_millis(DEFAULT_EMAIL_TIMEOUT_MS),
            TcpStream::connect(target_addr),
        )
        .await
        .map_err(|_| DomainError::Validation {
            code: "SMTP_CONNECT_TIMEOUT",
            message: format!("Timed out connecting to SMTP server {host}:{port}"),
        })?
        .map_err(|err| DomainError::Validation {
            code: "SMTP_CONNECT_FAILED",
            message: format!("Failed connecting to SMTP server {host}:{port}: {err}"),
        })?;

        match msg.smtp_tls_mode {
            SmtpTlsMode::ImplicitTls => {
                let tls_stream = upgrade_smtp_tls(stream, host).await?;
                execute_smtp_dialogue(tls_stream, msg, false, host).await
            }
            SmtpTlsMode::Starttls => {
                let upgraded = execute_smtp_starttls_handshake(stream, host).await?;
                execute_smtp_dialogue(upgraded, msg, true, host).await
            }
            SmtpTlsMode::NoneLocalTest => execute_smtp_dialogue(stream, msg, false, host).await,
        }
    }

    async fn send_resend_https(&self, msg: &OutboundEmailMessage) -> Result<String, DomainError> {
        let endpoint = msg
            .api_endpoint_url
            .as_deref()
            .unwrap_or("https://api.resend.com/emails");
        let url = validate_resend_endpoint_url(endpoint, self.is_production_like)?;
        let api_key = msg
            .credential
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or(DomainError::Validation {
                code: "MISSING_EMAIL_PROVIDER_CREDENTIAL",
                message: "Resend API credential is required".to_string(),
            })?;

        if let Some(host_str) = url.host_str() {
            let port = url.port_or_known_default().unwrap_or(443);
            let _ = resolve_smtp_target(host_str, port, self.is_production_like).await?;
        }

        let mut payload = serde_json::json!({
            "from": format!("{} <{}>", msg.from_name, msg.from_email),
            "to": [msg.recipient_email],
            "subject": msg.subject,
            "html": msg.html_body,
            "text": msg.text_body,
        });
        if let Some(ref reply_to) = msg.reply_to_email {
            payload["reply_to"] = serde_json::Value::String(reply_to.clone());
        }

        let resp = self
            .http_client
            .post(url)
            .bearer_auth(api_key)
            .json(&payload)
            .send()
            .await
            .map_err(|err| DomainError::Validation {
                code: "EMAIL_HTTP_TRANSPORT_FAILED",
                message: format!("HTTP email request failed: {err}"),
            })?;

        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(DomainError::Validation {
                code: "EMAIL_PROVIDER_REJECTED",
                message: format!("Resend HTTPS returned HTTP {}: {text}", status.as_u16()),
            });
        }
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
        Ok(parsed
            .get("id")
            .and_then(|v| v.as_str())
            .map_or_else(|| format!("resend-{}", msg.delivery_id), str::to_string))
    }
}

impl EmailTransportPort for ProductionEmailTransportRouter {
    fn send<'a>(
        &'a self,
        msg: &'a OutboundEmailMessage,
    ) -> Pin<Box<dyn Future<Output = Result<String, DomainError>> + Send + 'a>> {
        Box::pin(async move {
            match msg.provider_kind {
                EmailProviderKind::Disabled => Err(DomainError::Validation {
                    code: "EMAIL_PROVIDER_DISABLED",
                    message: "Store email provider is disabled".to_string(),
                }),
                EmailProviderKind::ConsoleSink => ConsoleSinkEmailTransport.send(msg).await,
                EmailProviderKind::Smtp => self.send_smtp(msg).await,
                EmailProviderKind::ResendHttps => self.send_resend_https(msg).await,
            }
        })
    }
}

async fn resolve_smtp_target(
    host: &str,
    port: u16,
    is_production_like: bool,
) -> Result<SocketAddr, DomainError> {
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        StdDuration::from_millis(DEFAULT_DNS_TIMEOUT_MS),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| DomainError::Validation {
        code: "EMAIL_DNS_TIMEOUT",
        message: format!("DNS lookup timed out for {host}:{port}"),
    })?
    .map_err(|err| DomainError::Validation {
        code: "EMAIL_DNS_FAILED",
        message: format!("DNS lookup failed for {host}:{port}: {err}"),
    })?
    .collect();

    if addrs.is_empty() {
        return Err(DomainError::Validation {
            code: "EMAIL_DNS_EMPTY",
            message: format!("DNS lookup returned no addresses for {host}:{port}"),
        });
    }
    if is_production_like {
        for addr in &addrs {
            validate_public_egress_ip(addr.ip())?;
        }
    }
    Ok(addrs[0])
}

async fn upgrade_smtp_tls(
    stream: TcpStream,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, DomainError> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let server_name =
        ServerName::try_from(host.to_string()).map_err(|_| DomainError::Validation {
            code: "INVALID_SMTP_TLS_HOSTNAME",
            message: format!("SMTP host '{host}' is not a valid TLS server name"),
        })?;
    connector
        .connect(server_name, stream)
        .await
        .map_err(|err| DomainError::Validation {
            code: "SMTP_TLS_HANDSHAKE_FAILED",
            message: format!("SMTP TLS handshake failed for '{host}': {err}"),
        })
}

async fn read_smtp_response<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
) -> Result<(u16, String), DomainError> {
    let mut full = String::new();
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(
            StdDuration::from_millis(DEFAULT_EMAIL_TIMEOUT_MS),
            reader.read_line(&mut line),
        )
        .await
        .map_err(|_| DomainError::Validation {
            code: "SMTP_READ_TIMEOUT",
            message: "Timed out waiting for SMTP server response".to_string(),
        })?
        .map_err(|err| DomainError::Validation {
            code: "SMTP_READ_FAILED",
            message: format!("Failed reading SMTP server response: {err}"),
        })?;
        if n == 0 {
            return Err(DomainError::Validation {
                code: "SMTP_EOF",
                message: "SMTP server closed connection unexpectedly".to_string(),
            });
        }
        full.push_str(&line);
        let bytes = line.as_bytes();
        if bytes.len() >= 3 && bytes[0..3].iter().all(u8::is_ascii_digit) {
            let code = line[0..3].parse::<u16>().unwrap_or(500);
            if bytes.len() == 3 || bytes[3] == b' ' {
                return Ok((code, full));
            }
        }
        if full.len() > 16_384 {
            return Err(DomainError::Validation {
                code: "SMTP_RESPONSE_TOO_LARGE",
                message: "SMTP server multiline response exceeded 16 KiB limit".to_string(),
            });
        }
    }
}

fn expect_smtp_code(
    code: u16,
    expected_prefix: u16,
    resp: &str,
    step: &str,
) -> Result<(), DomainError> {
    if code / 100 != expected_prefix {
        return Err(DomainError::Validation {
            code: "SMTP_PROTOCOL_ERROR",
            message: format!(
                "SMTP step '{step}' failed with code {code}: {}",
                resp.trim()
            ),
        });
    }
    Ok(())
}

async fn write_smtp_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    line: &str,
) -> Result<(), DomainError> {
    writer
        .write_all(line.as_bytes())
        .await
        .map_err(|err| DomainError::Validation {
            code: "SMTP_WRITE_FAILED",
            message: format!("Failed writing SMTP command: {err}"),
        })?;
    writer
        .write_all(b"\r\n")
        .await
        .map_err(|err| DomainError::Validation {
            code: "SMTP_WRITE_FAILED",
            message: format!("Failed flushing SMTP CRLF: {err}"),
        })?;
    writer.flush().await.map_err(|err| DomainError::Validation {
        code: "SMTP_WRITE_FAILED",
        message: format!("Failed flushing SMTP stream: {err}"),
    })
}

async fn execute_smtp_starttls_handshake(
    stream: TcpStream,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, DomainError> {
    let mut reader = BufReader::new(stream);
    let (greeting_code, greeting_resp) = read_smtp_response(&mut reader).await?;
    expect_smtp_code(greeting_code, 2, &greeting_resp, "greeting")?;

    write_smtp_line(reader.get_mut(), "EHLO ferqora.local").await?;
    let (ehlo_code, ehlo_resp) = read_smtp_response(&mut reader).await?;
    expect_smtp_code(ehlo_code, 2, &ehlo_resp, "EHLO")?;

    write_smtp_line(reader.get_mut(), "STARTTLS").await?;
    let (tls_code, tls_resp) = read_smtp_response(&mut reader).await?;
    expect_smtp_code(tls_code, 2, &tls_resp, "STARTTLS")?;

    let raw_stream = reader.into_inner();
    upgrade_smtp_tls(raw_stream, host).await
}

async fn execute_smtp_dialogue<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    msg: &OutboundEmailMessage,
    already_greeted_before_tls: bool,
    _host: &str,
) -> Result<String, DomainError> {
    let mut reader = BufReader::new(stream);
    if !already_greeted_before_tls {
        let (greeting_code, greeting_resp) = read_smtp_response(&mut reader).await?;
        expect_smtp_code(greeting_code, 2, &greeting_resp, "greeting")?;
    }

    write_smtp_line(reader.get_mut(), "EHLO ferqora.local").await?;
    let (ehlo_code, ehlo_resp) = read_smtp_response(&mut reader).await?;
    expect_smtp_code(ehlo_code, 2, &ehlo_resp, "EHLO")?;

    if let (Some(username), Some(password)) = (
        msg.smtp_username.as_deref().filter(|s| !s.is_empty()),
        msg.credential.as_deref().filter(|s| !s.is_empty()),
    ) {
        reject_email_header_injection("smtp_username", username)?;
        reject_email_header_injection("smtp_password", password)?;
        let auth_raw = format!("\0{username}\0{password}");
        let auth_b64 = BASE64_STANDARD.encode(auth_raw.as_bytes());
        write_smtp_line(reader.get_mut(), &format!("AUTH PLAIN {auth_b64}")).await?;
        let (auth_code, auth_resp) = read_smtp_response(&mut reader).await?;
        expect_smtp_code(auth_code, 2, &auth_resp, "AUTH PLAIN")?;
    }

    reject_email_header_injection("from_email", &msg.from_email)?;
    reject_email_header_injection("recipient_email", &msg.recipient_email)?;
    reject_email_header_injection("subject", &msg.subject)?;
    reject_email_header_injection("from_name", &msg.from_name)?;

    write_smtp_line(reader.get_mut(), &format!("MAIL FROM:<{}>", msg.from_email)).await?;
    let (mail_code, mail_resp) = read_smtp_response(&mut reader).await?;
    expect_smtp_code(mail_code, 2, &mail_resp, "MAIL FROM")?;

    write_smtp_line(
        reader.get_mut(),
        &format!("RCPT TO:<{}>", msg.recipient_email),
    )
    .await?;
    let (rcpt_code, rcpt_resp) = read_smtp_response(&mut reader).await?;
    expect_smtp_code(rcpt_code, 2, &rcpt_resp, "RCPT TO")?;

    write_smtp_line(reader.get_mut(), "DATA").await?;
    let (data_code, data_resp) = read_smtp_response(&mut reader).await?;
    expect_smtp_code(data_code, 3, &data_resp, "DATA")?;

    let mime_message = build_rfc5322_multipart_message(msg);
    let stuffed = dot_stuff_rfc5321(&mime_message);
    reader
        .get_mut()
        .write_all(stuffed.as_bytes())
        .await
        .map_err(|err| DomainError::Validation {
            code: "SMTP_DATA_WRITE_FAILED",
            message: format!("Failed writing SMTP DATA payload: {err}"),
        })?;
    reader
        .get_mut()
        .write_all(b"\r\n.\r\n")
        .await
        .map_err(|err| DomainError::Validation {
            code: "SMTP_DATA_WRITE_FAILED",
            message: format!("Failed writing SMTP DATA terminator: {err}"),
        })?;
    reader
        .get_mut()
        .flush()
        .await
        .map_err(|err| DomainError::Validation {
            code: "SMTP_DATA_WRITE_FAILED",
            message: format!("Failed flushing SMTP DATA payload: {err}"),
        })?;

    let (end_code, end_resp) = read_smtp_response(&mut reader).await?;
    expect_smtp_code(end_code, 2, &end_resp, "DATA completion")?;

    let _ = write_smtp_line(reader.get_mut(), "QUIT").await;
    Ok(format!("smtp-{}", msg.delivery_id))
}

fn dot_stuff_rfc5321(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 32);
    for line in raw.split("\r\n") {
        if line.starts_with('.') {
            out.push('.');
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out
}

fn build_rfc5322_multipart_message(msg: &OutboundEmailMessage) -> String {
    let boundary = format!("ferqora-{}", msg.delivery_id.simple());
    let mut out = String::new();
    out.push_str(&format!(
        "From: \"{}\" <{}>\r\n",
        msg.from_name.replace('"', ""),
        msg.from_email
    ));
    out.push_str(&format!("To: <{}>\r\n", msg.recipient_email));
    if let Some(ref reply_to) = msg.reply_to_email {
        out.push_str(&format!("Reply-To: <{reply_to}>\r\n"));
    }
    out.push_str(&format!("Subject: {}\r\n", msg.subject));
    out.push_str(&format!(
        "Message-ID: <{}@ferqora.local>\r\n",
        msg.delivery_id
    ));
    out.push_str("MIME-Version: 1.0\r\n");
    out.push_str(&format!(
        "Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\r\n"
    ));

    out.push_str(&format!("--{boundary}\r\n"));
    out.push_str("Content-Type: text/plain; charset=utf-8\r\n");
    out.push_str("Content-Transfer-Encoding: 8bit\r\n\r\n");
    out.push_str(&msg.text_body.replace("\r\n", "\n").replace('\n', "\r\n"));
    out.push_str("\r\n");

    out.push_str(&format!("--{boundary}\r\n"));
    out.push_str("Content-Type: text/html; charset=utf-8\r\n");
    out.push_str("Content-Transfer-Encoding: 8bit\r\n\r\n");
    out.push_str(&msg.html_body.replace("\r\n", "\n").replace('\n', "\r\n"));
    out.push_str("\r\n");

    out.push_str(&format!("--{boundary}--\r\n"));
    out
}

// =============================================================================
// 5. POSTGRES REPOSITORY & DURABLE SKIP-LOCKED DELIVERY ENGINE
// =============================================================================

struct StoreEmailConfigRow {
    provider_kind: String,
    enabled: bool,
    from_name: String,
    from_email: String,
    reply_to_email: Option<String>,
    smtp_host: Option<String>,
    smtp_port: Option<i32>,
    smtp_tls_mode: String,
    smtp_username: Option<String>,
    has_credential: bool,
    credential_hint: Option<String>,
    api_endpoint_url: Option<String>,
    notify_order_confirmed: bool,
    notify_fulfillment_shipped: bool,
    notify_refund_succeeded: bool,
    last_tested_at: Option<DateTime<Utc>>,
    updated_at: DateTime<Utc>,
}

impl<'r> sqlx::FromRow<'r, sqlx::postgres::PgRow> for StoreEmailConfigRow {
    fn from_row(row: &'r sqlx::postgres::PgRow) -> Result<Self, sqlx::Error> {
        use sqlx::Row;
        Ok(Self {
            provider_kind: row.try_get("provider_kind")?,
            enabled: row.try_get("enabled")?,
            from_name: row.try_get("from_name")?,
            from_email: row.try_get("from_email")?,
            reply_to_email: row.try_get("reply_to_email")?,
            smtp_host: row.try_get("smtp_host")?,
            smtp_port: row.try_get("smtp_port")?,
            smtp_tls_mode: row.try_get("smtp_tls_mode")?,
            smtp_username: row.try_get("smtp_username")?,
            has_credential: row.try_get("has_credential")?,
            credential_hint: row.try_get("credential_hint")?,
            api_endpoint_url: row.try_get("api_endpoint_url")?,
            notify_order_confirmed: row.try_get("notify_order_confirmed")?,
            notify_fulfillment_shipped: row.try_get("notify_fulfillment_shipped")?,
            notify_refund_succeeded: row.try_get("notify_refund_succeeded")?,
            last_tested_at: row.try_get("last_tested_at")?,
            updated_at: row.try_get("updated_at")?,
        })
    }
}

pub struct PgEmailNotificationRepository;

impl PgEmailNotificationRepository {
    pub async fn get_admin_config_view(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<AdminEmailConfigView, DomainError> {
        let row: Option<StoreEmailConfigRow> = sqlx::query_as(
            r#"
            SELECT provider_kind, enabled, from_name, from_email, reply_to_email,
                   smtp_host, smtp_port, smtp_tls_mode, smtp_username,
                   (credential_ciphertext IS NOT NULL) AS has_credential,
                   credential_hint, api_endpoint_url,
                   notify_order_confirmed, notify_fulfillment_shipped, notify_refund_succeeded,
                   last_tested_at, updated_at
              FROM store_email_configs
             WHERE store_id = $1
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .fetch_optional(pool)
        .await?;

        if let Some(r) = row {
            return Ok(AdminEmailConfigView {
                store_id: scope.store_id(),
                provider_kind: EmailProviderKind::parse_str(&r.provider_kind)?,
                enabled: r.enabled,
                from_name: r.from_name,
                from_email: r.from_email,
                reply_to_email: r.reply_to_email,
                smtp_host: r.smtp_host,
                smtp_port: r.smtp_port,
                smtp_tls_mode: SmtpTlsMode::parse_str(&r.smtp_tls_mode)?,
                smtp_username: r.smtp_username,
                has_credential: r.has_credential,
                credential_hint: r.credential_hint,
                api_endpoint_url: r.api_endpoint_url,
                notify_order_confirmed: r.notify_order_confirmed,
                notify_fulfillment_shipped: r.notify_fulfillment_shipped,
                notify_refund_succeeded: r.notify_refund_succeeded,
                last_tested_at: r.last_tested_at,
                updated_at: Some(r.updated_at),
            });
        }

        let store_row: (String,) = sqlx::query_as("SELECT name FROM stores WHERE id = $1")
            .bind(scope.store_id().as_uuid())
            .fetch_one(pool)
            .await?;

        Ok(AdminEmailConfigView {
            store_id: scope.store_id(),
            provider_kind: EmailProviderKind::Disabled,
            enabled: false,
            from_name: store_row.0,
            from_email: "noreply@example.com".to_string(),
            reply_to_email: None,
            smtp_host: None,
            smtp_port: None,
            smtp_tls_mode: SmtpTlsMode::Starttls,
            smtp_username: None,
            has_credential: false,
            credential_hint: None,
            api_endpoint_url: None,
            notify_order_confirmed: true,
            notify_fulfillment_shipped: true,
            notify_refund_succeeded: true,
            last_tested_at: None,
            updated_at: None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_config_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_user_id: UserId,
        request_id: RequestId,
        master_key: &[u8],
        key_version: u16,
        is_production_like: bool,
        input: &UpsertEmailConfigInput,
    ) -> Result<AdminEmailConfigView, DomainError> {
        let from_name = input.from_name.trim().to_string();
        reject_email_header_injection("from_name", &from_name)?;
        if from_name.is_empty() || from_name.len() > 120 {
            return Err(DomainError::Validation {
                code: "INVALID_EMAIL_FROM_NAME",
                message: "from_name must be between 1 and 120 characters".to_string(),
            });
        }
        let from_email = normalize_and_validate_email("from_email", &input.from_email)?;
        let reply_to_email = input
            .reply_to_email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|v| normalize_and_validate_email("reply_to_email", v))
            .transpose()?;

        let tls_mode = input.smtp_tls_mode.unwrap_or(SmtpTlsMode::Starttls);
        if is_production_like && tls_mode == SmtpTlsMode::NoneLocalTest {
            return Err(DomainError::Validation {
                code: "INSECURE_SMTP_TLS_FORBIDDEN_IN_PRODUCTION",
                message: "smtp_tls_mode='none_local_test' is forbidden in production/staging"
                    .to_string(),
            });
        }

        let smtp_host = input
            .smtp_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|h| {
                reject_email_header_injection("smtp_host", h)?;
                Ok::<String, DomainError>(h.to_string())
            })
            .transpose()?;
        let smtp_username = input
            .smtp_username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|u| {
                reject_email_header_injection("smtp_username", u)?;
                Ok::<String, DomainError>(u.to_string())
            })
            .transpose()?;
        if let Some(port) = input.smtp_port {
            if !(1..=65535).contains(&port) {
                return Err(DomainError::Validation {
                    code: "INVALID_SMTP_PORT",
                    message: "smtp_port must be between 1 and 65535".to_string(),
                });
            }
        }
        let api_endpoint_url = input
            .api_endpoint_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|u| {
                let parsed = validate_resend_endpoint_url(u, is_production_like)?;
                Ok::<String, DomainError>(parsed.to_string())
            })
            .transpose()?;

        type ExistingConfigTuple = (Uuid, Option<Vec<u8>>, Option<String>, i16);
        let existing: Option<ExistingConfigTuple> = sqlx::query_as(
            "SELECT id, credential_ciphertext, credential_hint, key_version FROM store_email_configs WHERE store_id = $1 FOR UPDATE",
        )
        .bind(scope.store_id().as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let config_id = existing.as_ref().map_or_else(Uuid::new_v4, |r| r.0);

        let (cred_ciphertext, cred_hint, effective_kv) = if let Some(raw_cred) = input
            .credential
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            reject_email_header_injection("credential", raw_cred)?;
            let encrypted = encrypt_secret_aead_fqmf2(
                master_key,
                SecretAeadContext {
                    purpose: EMAIL_CREDENTIAL_AAD_PURPOSE,
                    key_version,
                    owner_id: scope.store_id().as_uuid(),
                    subject_id: config_id,
                },
                raw_cred.as_bytes(),
            )?;
            let hint = redact_credential_hint(raw_cred);
            (
                Some(encrypted),
                Some(hint),
                i16::try_from(key_version).unwrap_or(1),
            )
        } else if let Some((_, existing_ct, existing_hint, existing_kv)) = existing {
            (existing_ct, existing_hint, existing_kv)
        } else {
            (None, None, i16::try_from(key_version).unwrap_or(1))
        };

        if input.enabled {
            match input.provider_kind {
                EmailProviderKind::Disabled => {
                    return Err(DomainError::Validation {
                        code: "EMAIL_PROVIDER_REQUIRED_WHEN_ENABLED",
                        message: "Cannot enable email delivery while provider_kind is 'disabled'"
                            .to_string(),
                    });
                }
                EmailProviderKind::Smtp => {
                    if smtp_host.is_none() || input.smtp_port.is_none() {
                        return Err(DomainError::Validation {
                            code: "MISSING_SMTP_SETTINGS",
                            message: "smtp_host and smtp_port are required when enabling SMTP"
                                .to_string(),
                        });
                    }
                    if cred_ciphertext.is_none() {
                        return Err(DomainError::Validation {
                            code: "MISSING_EMAIL_PROVIDER_CREDENTIAL",
                            message: "credential is required when enabling SMTP".to_string(),
                        });
                    }
                }
                EmailProviderKind::ResendHttps => {
                    if cred_ciphertext.is_none() {
                        return Err(DomainError::Validation {
                            code: "MISSING_EMAIL_PROVIDER_CREDENTIAL",
                            message: "credential is required when enabling Resend HTTPS"
                                .to_string(),
                        });
                    }
                }
                EmailProviderKind::ConsoleSink => {}
            }
        }

        let notify_order_confirmed = input.notify_order_confirmed.unwrap_or(true);
        let notify_fulfillment_shipped = input.notify_fulfillment_shipped.unwrap_or(true);
        let notify_refund_succeeded = input.notify_refund_succeeded.unwrap_or(true);

        let updated_at: (DateTime<Utc>,) = sqlx::query_as(
            r#"
            INSERT INTO store_email_configs (
                id, store_id, provider_kind, enabled, from_name, from_email, reply_to_email,
                smtp_host, smtp_port, smtp_tls_mode, smtp_username, credential_ciphertext,
                credential_hint, key_version, api_endpoint_url,
                notify_order_confirmed, notify_fulfillment_shipped, notify_refund_succeeded
            ) VALUES (
                $1, $2, $3, $4, $5, $6, $7,
                $8, $9, $10, $11, $12,
                $13, $14, $15,
                $16, $17, $18
            )
            ON CONFLICT (store_id) DO UPDATE SET
                provider_kind = EXCLUDED.provider_kind,
                enabled = EXCLUDED.enabled,
                from_name = EXCLUDED.from_name,
                from_email = EXCLUDED.from_email,
                reply_to_email = EXCLUDED.reply_to_email,
                smtp_host = EXCLUDED.smtp_host,
                smtp_port = EXCLUDED.smtp_port,
                smtp_tls_mode = EXCLUDED.smtp_tls_mode,
                smtp_username = EXCLUDED.smtp_username,
                credential_ciphertext = COALESCE(EXCLUDED.credential_ciphertext, store_email_configs.credential_ciphertext),
                credential_hint = COALESCE(EXCLUDED.credential_hint, store_email_configs.credential_hint),
                key_version = EXCLUDED.key_version,
                api_endpoint_url = EXCLUDED.api_endpoint_url,
                notify_order_confirmed = EXCLUDED.notify_order_confirmed,
                notify_fulfillment_shipped = EXCLUDED.notify_fulfillment_shipped,
                notify_refund_succeeded = EXCLUDED.notify_refund_succeeded,
                updated_at = now()
            RETURNING updated_at
            "#,
        )
        .bind(config_id)
        .bind(scope.store_id().as_uuid())
        .bind(input.provider_kind.as_str())
        .bind(input.enabled)
        .bind(&from_name)
        .bind(&from_email)
        .bind(&reply_to_email)
        .bind(&smtp_host)
        .bind(input.smtp_port)
        .bind(tls_mode.as_str())
        .bind(&smtp_username)
        .bind(&cred_ciphertext)
        .bind(&cred_hint)
        .bind(effective_kv)
        .bind(&api_endpoint_url)
        .bind(notify_order_confirmed)
        .bind(notify_fulfillment_shipped)
        .bind(notify_refund_succeeded)
        .fetch_one(&mut **tx)
        .await?;

        let last_tested: (Option<DateTime<Utc>>,) =
            sqlx::query_as("SELECT last_tested_at FROM store_email_configs WHERE store_id = $1")
                .bind(scope.store_id().as_uuid())
                .fetch_one(&mut **tx)
                .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_user_id.to_string(),
                action: "settings.email.updated".to_string(),
                target_type: "store_email_config".to_string(),
                target_id: config_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "provider_kind": input.provider_kind.as_str(),
                    "enabled": input.enabled,
                    "smtp_tls_mode": tls_mode.as_str(),
                    "has_credential": cred_ciphertext.is_some(),
                }),
            },
        )
        .await?;

        Ok(AdminEmailConfigView {
            store_id: scope.store_id(),
            provider_kind: input.provider_kind,
            enabled: input.enabled,
            from_name,
            from_email,
            reply_to_email,
            smtp_host,
            smtp_port: input.smtp_port,
            smtp_tls_mode: tls_mode,
            smtp_username,
            has_credential: cred_ciphertext.is_some(),
            credential_hint: cred_hint,
            api_endpoint_url,
            notify_order_confirmed,
            notify_fulfillment_shipped,
            notify_refund_succeeded,
            last_tested_at: last_tested.0,
            updated_at: Some(updated_at.0),
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn enqueue_test_email_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_user_id: UserId,
        request_id: RequestId,
        master_key: &[u8],
        key_version: u16,
        recipient_email: &str,
        locale: Option<&str>,
    ) -> Result<AdminEmailDeliveryView, DomainError> {
        let normalized_recipient =
            normalize_and_validate_email("recipient_email", recipient_email)?;
        let recipient_sha = sha256_token_hex(&normalized_recipient);

        let tombstoned: (bool,) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM privacy_erasure_tombstones WHERE store_id = $1 AND subject_email_sha256 = $2)",
        )
        .bind(scope.store_id().as_uuid())
        .bind(&recipient_sha)
        .fetch_one(&mut **tx)
        .await?;
        if tombstoned.0 {
            return Err(DomainError::Forbidden {
                code: "EMAIL_RECIPIENT_ERASURE_TOMBSTONED",
                message: "Cannot send email to an erased privacy tombstone subject".to_string(),
            });
        }

        let cfg: Option<(String, bool, String, String)> = sqlx::query_as(
            r#"
            SELECT c.provider_kind, c.enabled, s.name, s.default_locale
              FROM store_email_configs c
              JOIN stores s ON s.id = c.store_id
             WHERE c.store_id = $1
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let Some((provider_kind, enabled, store_name, store_locale)) = cfg else {
            return Err(DomainError::Validation {
                code: "EMAIL_PROVIDER_NOT_CONFIGURED",
                message: "Configure and save an email provider before sending a test email"
                    .to_string(),
            });
        };
        if !enabled || provider_kind == "disabled" {
            return Err(DomainError::Validation {
                code: "EMAIL_PROVIDER_DISABLED",
                message: "Enable transactional email delivery before sending a test email"
                    .to_string(),
            });
        }

        let chosen_locale = locale
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&store_locale)
            .to_string();
        let vars = serde_json::json!({ "store_name": store_name });
        let rendered = render_transactional_email(
            EmailTemplateKey::AdminTest,
            &chosen_locale,
            &store_name,
            &vars,
        );

        let delivery_id = Uuid::new_v4();
        let recipient_ct = encrypt_secret_aead_fqmf2(
            master_key,
            SecretAeadContext {
                purpose: EMAIL_RECIPIENT_AAD_PURPOSE,
                key_version,
                owner_id: scope.store_id().as_uuid(),
                subject_id: delivery_id,
            },
            normalized_recipient.as_bytes(),
        )?;

        sqlx::query(
            r#"
            INSERT INTO email_deliveries (
                id, store_id, outbox_event_id, template_key, locale,
                recipient_email_sha256, recipient_email_ciphertext,
                subject, template_vars_json, status, max_attempts
            ) VALUES ($1, $2, NULL, 'admin_test', $3, $4, $5, $6, $7, 'queued', 6)
            "#,
        )
        .bind(delivery_id)
        .bind(scope.store_id().as_uuid())
        .bind(&chosen_locale)
        .bind(&recipient_sha)
        .bind(&recipient_ct)
        .bind(&rendered.subject)
        .bind(&vars)
        .execute(&mut **tx)
        .await?;

        sqlx::query("UPDATE store_email_configs SET last_tested_at = now() WHERE store_id = $1")
            .bind(scope.store_id().as_uuid())
            .execute(&mut **tx)
            .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_user_id.to_string(),
                action: "settings.email.test_enqueued".to_string(),
                target_type: "email_delivery".to_string(),
                target_id: delivery_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "template_key": "admin_test",
                    "recipient_email_sha256": recipient_sha,
                }),
            },
        )
        .await?;

        Self::fetch_delivery_in_tx(tx, delivery_id).await
    }

    async fn fetch_delivery_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        delivery_id: Uuid,
    ) -> Result<AdminEmailDeliveryView, DomainError> {
        type DeliveryTuple = (
            Uuid,
            Uuid,
            Option<Uuid>,
            String,
            String,
            String,
            String,
            String,
            i32,
            i32,
            DateTime<Utc>,
            Option<String>,
            Option<String>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            DateTime<Utc>,
        );
        let r: DeliveryTuple = sqlx::query_as(
            r#"
            SELECT id, store_id, outbox_event_id, template_key, locale,
                   recipient_email_sha256, subject, status, attempts, max_attempts,
                   next_attempt_at, provider_message_id, last_error_sanitized,
                   sent_at, dead_lettered_at, created_at
              FROM email_deliveries
             WHERE id = $1
            "#,
        )
        .bind(delivery_id)
        .fetch_one(&mut **tx)
        .await?;

        Ok(AdminEmailDeliveryView {
            id: r.0,
            store_id: StoreId::from_uuid(r.1),
            outbox_event_id: r.2,
            template_key: r.3,
            locale: r.4,
            recipient_email_sha256: r.5,
            subject: r.6,
            status: r.7,
            attempts: r.8,
            max_attempts: r.9,
            next_attempt_at: r.10,
            provider_message_id: r.11,
            last_error_sanitized: r.12,
            sent_at: r.13,
            dead_lettered_at: r.14,
            created_at: r.15,
        })
    }

    pub async fn list_deliveries(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: PaginationLimit,
    ) -> Result<Vec<AdminEmailDeliveryView>, DomainError> {
        type DeliveryTuple = (
            Uuid,
            Uuid,
            Option<Uuid>,
            String,
            String,
            String,
            String,
            String,
            i32,
            i32,
            DateTime<Utc>,
            Option<String>,
            Option<String>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            DateTime<Utc>,
        );
        let rows: Vec<DeliveryTuple> = sqlx::query_as(
            r#"
            SELECT id, store_id, outbox_event_id, template_key, locale,
                   recipient_email_sha256, subject, status, attempts, max_attempts,
                   next_attempt_at, provider_message_id, last_error_sanitized,
                   sent_at, dead_lettered_at, created_at
              FROM email_deliveries
             WHERE store_id = $1
             ORDER BY created_at DESC, id DESC
             LIMIT $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(limit.get())
        .fetch_all(pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| AdminEmailDeliveryView {
                id: r.0,
                store_id: StoreId::from_uuid(r.1),
                outbox_event_id: r.2,
                template_key: r.3,
                locale: r.4,
                recipient_email_sha256: r.5,
                subject: r.6,
                status: r.7,
                attempts: r.8,
                max_attempts: r.9,
                next_attempt_at: r.10,
                provider_message_id: r.11,
                last_error_sanitized: r.12,
                sent_at: r.13,
                dead_lettered_at: r.14,
                created_at: r.15,
            })
            .collect())
    }

    /// Fans out eligible outbox domain events into durable `email_deliveries` idempotently.
    pub async fn fanout_outbox_event_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        event: &OutboxEventRecord,
        master_key: &[u8],
        key_version: u16,
    ) -> Result<usize, DomainError> {
        let template_key = match event.event_type.as_str() {
            "order.placed.v1" | "order.confirmed.v1" => EmailTemplateKey::OrderConfirmed,
            "fulfillment.created.v1" => EmailTemplateKey::FulfillmentShipped,
            "refund.succeeded.v1" => EmailTemplateKey::RefundSucceeded,
            _ => return Ok(0),
        };

        let cfg: Option<(String, bool, bool, bool, bool, String, String)> = sqlx::query_as(
            r#"
            SELECT c.provider_kind, c.enabled,
                   c.notify_order_confirmed, c.notify_fulfillment_shipped, c.notify_refund_succeeded,
                   s.name, s.default_locale
              FROM store_email_configs c
              JOIN stores s ON s.id = c.store_id
             WHERE c.store_id = $1
            "#,
        )
        .bind(event.store_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let Some((
            provider_kind,
            enabled,
            on_order,
            on_fulfill,
            on_refund,
            store_name,
            store_locale,
        )) = cfg
        else {
            return Ok(0);
        };
        if !enabled || provider_kind == "disabled" {
            return Ok(0);
        }
        let template_enabled = match template_key {
            EmailTemplateKey::OrderConfirmed => on_order,
            EmailTemplateKey::FulfillmentShipped => on_fulfill,
            EmailTemplateKey::RefundSucceeded => on_refund,
            EmailTemplateKey::StaffInvite
            | EmailTemplateKey::PasswordReset
            | EmailTemplateKey::AdminTest => true,
        };
        if !template_enabled {
            return Ok(0);
        }

        let order_uuid = event
            .payload
            .get("order_id")
            .and_then(|v| v.as_str())
            .and_then(|s| Uuid::parse_str(s).ok())
            .or_else(|| (event.aggregate_type == "order").then_some(event.aggregate_id));

        let Some(order_id) = order_uuid else {
            return Ok(0);
        };

        let order_row: Option<(String, String, String, i64)> = sqlx::query_as(
            r#"
            SELECT customer_email, order_number, trim(currency), total_minor
              FROM orders
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(event.store_id.as_uuid())
        .bind(order_id)
        .fetch_optional(&mut **tx)
        .await?;

        let Some((customer_email, order_number, currency, total_minor)) = order_row else {
            return Ok(0);
        };
        let Ok(normalized_email) = normalize_and_validate_email("customer_email", &customer_email)
        else {
            return Ok(0);
        };
        let recipient_sha = sha256_token_hex(&normalized_email);

        let tombstoned: (bool,) = sqlx::query_as(
            "SELECT EXISTS (SELECT 1 FROM privacy_erasure_tombstones WHERE store_id = $1 AND subject_email_sha256 = $2)",
        )
        .bind(event.store_id.as_uuid())
        .bind(&recipient_sha)
        .fetch_one(&mut **tx)
        .await?;
        if tombstoned.0 {
            return Ok(0);
        }

        let locale = event
            .payload
            .get("locale")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&store_locale)
            .to_string();

        let tracking_number = event
            .payload
            .get("tracking_number")
            .and_then(|v| v.as_str())
            .unwrap_or("N/A");
        let vars = serde_json::json!({
            "order_id": order_id,
            "order_number": order_number,
            "currency": currency,
            "total_display": total_minor.to_string(),
            "tracking_number": tracking_number,
        });
        let rendered = render_transactional_email(template_key, &locale, &store_name, &vars);

        let delivery_id = Uuid::new_v4();
        let recipient_ct = encrypt_secret_aead_fqmf2(
            master_key,
            SecretAeadContext {
                purpose: EMAIL_RECIPIENT_AAD_PURPOSE,
                key_version,
                owner_id: event.store_id.as_uuid(),
                subject_id: delivery_id,
            },
            normalized_email.as_bytes(),
        )?;

        let affected = sqlx::query(
            r#"
            INSERT INTO email_deliveries (
                id, store_id, outbox_event_id, template_key, locale,
                recipient_email_sha256, recipient_email_ciphertext,
                subject, template_vars_json, status, max_attempts
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'queued', 6)
            ON CONFLICT (store_id, outbox_event_id, template_key)
                WHERE outbox_event_id IS NOT NULL DO NOTHING
            "#,
        )
        .bind(delivery_id)
        .bind(event.store_id.as_uuid())
        .bind(event.id.as_uuid())
        .bind(template_key.as_str())
        .bind(&locale)
        .bind(&recipient_sha)
        .bind(&recipient_ct)
        .bind(&rendered.subject)
        .bind(&vars)
        .execute(&mut **tx)
        .await?
        .rows_affected();

        Ok(usize::try_from(affected).unwrap_or(0))
    }
}

#[allow(dead_code)]
fn _outbox_id_check(event: &OutboxEventRecord) -> Uuid {
    event.id.as_uuid()
}

pub struct EmailDeliveryEngine {
    pool: PgPool,
    master_key: Vec<u8>,
    key_version: u16,
    transport: Arc<dyn EmailTransportPort>,
}

impl EmailDeliveryEngine {
    #[must_use]
    pub fn new(
        pool: PgPool,
        master_key: Vec<u8>,
        key_version: u16,
        transport: Arc<dyn EmailTransportPort>,
    ) -> Self {
        Self {
            pool,
            master_key,
            key_version,
            transport,
        }
    }

    #[must_use]
    pub fn master_key_and_version(&self) -> (&[u8], u16) {
        (&self.master_key, self.key_version)
    }

    pub async fn process_due_deliveries(
        &self,
        batch_size: u32,
    ) -> Result<EmailDispatchMetrics, DomainError> {
        let mut metrics = EmailDispatchMetrics::default();
        let mut tx = self.pool.begin().await?;

        type ClaimedRow = (
            Uuid,
            Uuid,
            String,
            String,
            String,
            Vec<u8>,
            String,
            serde_json::Value,
            i32,
            i32,
        );
        let claimed: Vec<ClaimedRow> = sqlx::query_as(
            r#"
            SELECT id, store_id, template_key, locale, recipient_email_sha256,
                   recipient_email_ciphertext, subject, template_vars_json, attempts, max_attempts
              FROM email_deliveries
             WHERE status IN ('queued', 'retry_scheduled')
               AND next_attempt_at <= now()
             ORDER BY next_attempt_at ASC, created_at ASC
             LIMIT $1
             FOR UPDATE SKIP LOCKED
            "#,
        )
        .bind(i64::from(batch_size))
        .fetch_all(&mut *tx)
        .await?;

        metrics.claimed = claimed.len();
        if claimed.is_empty() {
            tx.commit().await?;
            return Ok(metrics);
        }

        // Release claim transaction quickly? Keep claim short by building work items & resolving outside only if needed;
        // or mark attempt within an explicit per-row transaction.
        // Better: lock-claim via updating next_attempt_at lease inside tx, then commit tx before network IO!
        let lease_until = Utc::now() + Duration::seconds(60);
        let ids: Vec<Uuid> = claimed.iter().map(|r| r.0).collect();
        sqlx::query(
            "UPDATE email_deliveries SET next_attempt_at = $1, updated_at = now() WHERE id = ANY($2)",
        )
        .bind(lease_until)
        .bind(&ids)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        for (
            delivery_id,
            store_uuid,
            template_key_str,
            locale,
            recipient_sha,
            recipient_ct,
            _stored_subject,
            vars,
            attempts,
            max_attempts,
        ) in claimed
        {
            let store_id = StoreId::from_uuid(store_uuid);

            // Re-verify DSAR erasure tombstone immediately before network dispatch
            let tombstoned: (bool,) = sqlx::query_as(
                "SELECT EXISTS (SELECT 1 FROM privacy_erasure_tombstones WHERE store_id = $1 AND subject_email_sha256 = $2)",
            )
            .bind(store_uuid)
            .bind(&recipient_sha)
            .fetch_one(&self.pool)
            .await?;
            if tombstoned.0 {
                sqlx::query(
                    r#"
                    UPDATE email_deliveries
                       SET status = 'suppressed_tombstone',
                           recipient_email_ciphertext = ''::bytea,
                           last_error_sanitized = 'Suppressed by privacy erasure tombstone',
                           updated_at = now()
                     WHERE id = $1
                    "#,
                )
                .bind(delivery_id)
                .execute(&self.pool)
                .await?;
                metrics.suppressed_tombstone += 1;
                continue;
            }

            type StoreMailRow = (
                Uuid,
                String,
                bool,
                String,
                String,
                Option<String>,
                Option<String>,
                Option<i32>,
                String,
                Option<String>,
                Option<Vec<u8>>,
                i16,
                Option<String>,
                String,
            );
            let cfg_row: Option<StoreMailRow> = sqlx::query_as(
                r#"
                SELECT c.id, c.provider_kind, c.enabled, c.from_name, c.from_email, c.reply_to_email,
                       c.smtp_host, c.smtp_port, c.smtp_tls_mode, c.smtp_username,
                       c.credential_ciphertext, c.key_version, c.api_endpoint_url, s.name
                  FROM store_email_configs c
                  JOIN stores s ON s.id = c.store_id
                 WHERE c.store_id = $1
                "#,
            )
            .bind(store_uuid)
            .fetch_optional(&self.pool)
            .await?;

            let Some((
                cfg_id,
                provider_str,
                enabled,
                from_name,
                from_email,
                reply_to_email,
                smtp_host,
                smtp_port,
                smtp_tls_str,
                smtp_username,
                cred_ct,
                cred_kv,
                api_endpoint_url,
                store_name,
            )) = cfg_row
            else {
                self.record_failure(
                    delivery_id,
                    attempts,
                    max_attempts,
                    true,
                    "Store email config missing",
                    &[],
                    &mut metrics,
                )
                .await?;
                continue;
            };

            let provider_kind = EmailProviderKind::parse_str(&provider_str)?;
            if !enabled || provider_kind == EmailProviderKind::Disabled {
                self.record_failure(
                    delivery_id,
                    attempts,
                    max_attempts,
                    true,
                    "Store email delivery disabled",
                    &[],
                    &mut metrics,
                )
                .await?;
                continue;
            }

            let recipient_plain_bytes = match decrypt_secret_aead_fqmf2(
                &self.master_key,
                SecretAeadContext {
                    purpose: EMAIL_RECIPIENT_AAD_PURPOSE,
                    key_version: self.key_version,
                    owner_id: store_uuid,
                    subject_id: delivery_id,
                },
                &recipient_ct,
            ) {
                Ok(b) => b,
                Err(err) => {
                    self.record_failure(
                        delivery_id,
                        attempts,
                        max_attempts,
                        true,
                        &format!("Recipient decryption error: {err}"),
                        &[],
                        &mut metrics,
                    )
                    .await?;
                    continue;
                }
            };
            let recipient_email =
                String::from_utf8(recipient_plain_bytes).map_err(|_| DomainError::Validation {
                    code: "INVALID_DECRYPTED_EMAIL",
                    message: "Decrypted recipient address is not valid UTF-8".to_string(),
                })?;

            let cred_plain = match cred_ct {
                Some(ct) => {
                    let kv = u16::try_from(cred_kv.max(1)).unwrap_or(1);
                    let plain_bytes = decrypt_secret_aead_fqmf2(
                        &self.master_key,
                        SecretAeadContext {
                            purpose: EMAIL_CREDENTIAL_AAD_PURPOSE,
                            key_version: kv,
                            owner_id: store_uuid,
                            subject_id: cfg_id,
                        },
                        &ct,
                    )?;
                    Some(
                        String::from_utf8(plain_bytes).map_err(|_| DomainError::Validation {
                            code: "INVALID_DECRYPTED_CREDENTIAL",
                            message: "Decrypted provider credential is not valid UTF-8".to_string(),
                        })?,
                    )
                }
                None => None,
            };

            let template_key = EmailTemplateKey::parse_str(&template_key_str)?;
            let rendered = render_transactional_email(template_key, &locale, &store_name, &vars);
            let smtp_port_u16 = smtp_port.and_then(|p| u16::try_from(p).ok());
            let smtp_tls_mode = SmtpTlsMode::parse_str(&smtp_tls_str)?;

            let msg = OutboundEmailMessage {
                delivery_id,
                store_id,
                provider_kind,
                from_name,
                from_email,
                reply_to_email,
                recipient_email: recipient_email.clone(),
                subject: rendered.subject,
                html_body: rendered.html_body,
                text_body: rendered.text_body,
                smtp_host,
                smtp_port: smtp_port_u16,
                smtp_tls_mode,
                smtp_username,
                credential: cred_plain.clone(),
                api_endpoint_url,
            };

            match self.transport.send(&msg).await {
                Ok(message_id) => {
                    sqlx::query(
                        r#"
                        UPDATE email_deliveries
                           SET status = 'sent',
                               attempts = attempts + 1,
                               provider_message_id = $1,
                               last_error_sanitized = NULL,
                               recipient_email_ciphertext = ''::bytea,
                               sent_at = now(),
                               updated_at = now()
                         WHERE id = $2
                        "#,
                    )
                    .bind(&message_id)
                    .bind(delivery_id)
                    .execute(&self.pool)
                    .await?;
                    metrics.sent += 1;
                }
                Err(err) => {
                    let secret_refs: Vec<&str> = cred_plain
                        .as_deref()
                        .into_iter()
                        .chain(std::iter::once(recipient_email.as_str()))
                        .collect();
                    let poison = matches!(
                        err,
                        DomainError::SsrfBlockedIp(_)
                            | DomainError::Forbidden { .. }
                            | DomainError::Validation {
                                code: "SSRF_BLOCKED_HOST"
                                    | "INSECURE_SMTP_TLS_FORBIDDEN_IN_PRODUCTION"
                                    | "EMAIL_HEADER_INJECTION_REJECTED"
                                    | "INVALID_EMAIL_ADDRESS",
                                ..
                            }
                    );
                    self.record_failure(
                        delivery_id,
                        attempts,
                        max_attempts,
                        poison,
                        &err.to_string(),
                        &secret_refs,
                        &mut metrics,
                    )
                    .await?;
                }
            }
        }

        Ok(metrics)
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_failure(
        &self,
        delivery_id: Uuid,
        prior_attempts: i32,
        max_attempts: i32,
        poison: bool,
        raw_error: &str,
        secrets: &[&str],
        metrics: &mut EmailDispatchMetrics,
    ) -> Result<(), DomainError> {
        let next_attempt_num = prior_attempts + 1;
        let sanitized = sanitize_delivery_error(raw_error, secrets);
        let dead_letter = poison || next_attempt_num >= max_attempts;
        if dead_letter {
            sqlx::query(
                r#"
                UPDATE email_deliveries
                   SET status = 'dead_lettered',
                       attempts = $1,
                       last_error_sanitized = $2,
                       recipient_email_ciphertext = ''::bytea,
                       dead_lettered_at = now(),
                       updated_at = now()
                 WHERE id = $3
                "#,
            )
            .bind(next_attempt_num)
            .bind(&sanitized)
            .bind(delivery_id)
            .execute(&self.pool)
            .await?;
            metrics.dead_lettered += 1;
        } else {
            let backoff = compute_webhook_retry_backoff_secs(next_attempt_num, delivery_id);
            let next_at = Utc::now() + Duration::seconds(backoff);
            sqlx::query(
                r#"
                UPDATE email_deliveries
                   SET status = 'retry_scheduled',
                       attempts = $1,
                       last_error_sanitized = $2,
                       next_attempt_at = $3,
                       updated_at = now()
                 WHERE id = $4
                "#,
            )
            .bind(next_attempt_num)
            .bind(&sanitized)
            .bind(next_at)
            .bind(delivery_id)
            .execute(&self.pool)
            .await?;
            metrics.retried += 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_crlf_and_nul_header_injection() {
        assert!(normalize_and_validate_email("recipient", "buyer@example.com").is_ok());
        assert!(normalize_and_validate_email(
            "recipient",
            "buyer@example.com\r\nBcc: evil@attacker.test"
        )
        .is_err());
        assert!(reject_email_header_injection("subject", "Hello\nX-Evil: 1").is_err());
        assert!(reject_email_header_injection("from_name", "Store\0Name").is_err());
    }

    #[test]
    fn bilingual_template_escapes_html_injection() {
        let vars = serde_json::json!({
            "order_number": "FQ-<script>alert(1)</script>",
            "total_display": "199000",
            "currency": "VND"
        });
        let rendered = render_transactional_email(
            EmailTemplateKey::OrderConfirmed,
            "vi-VN",
            "Shop <b>Test</b>",
            &vars,
        );
        assert!(rendered.subject.contains("Xac nhan don hang"));
        assert!(!rendered.html_body.contains("<script>"));
        assert!(rendered.html_body.contains("&lt;script&gt;"));
        assert!(rendered.html_body.contains("Shop &lt;b&gt;Test&lt;/b&gt;"));
    }

    #[test]
    fn credential_hint_never_leaks_secret_prefix() {
        assert_eq!(redact_credential_hint("re_live_1234567890abcd"), "****abcd");
        assert_eq!(redact_credential_hint("short"), "********");
    }

    #[test]
    fn endpoint_validator_blocks_http_and_local_in_production() {
        assert!(validate_resend_endpoint_url("https://api.resend.com/emails", true).is_ok());
        assert!(validate_resend_endpoint_url("http://api.resend.com/emails", true).is_err());
        assert!(validate_resend_endpoint_url("https://127.0.0.1/emails", true).is_err());
        assert!(validate_resend_endpoint_url("http://127.0.0.1:8025/emails", false).is_ok());
    }
}
