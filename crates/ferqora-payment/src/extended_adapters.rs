//! Wave 2 M2.4: Extended Payment & Tax Adapter Parity (`VNPay`, `PayPal`, `Stripe Tax`).

use ferqora_foundation::{CurrencyCode, DomainError};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Sha256, Sha512};

type HmacSha512 = Hmac<Sha512>;
type HmacSha256 = Hmac<Sha256>;

/// Deterministic `VNPay` HMAC-SHA512 checksum generator over sorted canonical `k=v` pairs.
pub fn compute_vnpay_hmac_sha512(
    secret: &str,
    params: &[(&str, &str)],
) -> Result<String, DomainError> {
    if secret.trim().is_empty() {
        return Err(DomainError::Validation {
            code: "MISSING_VNPAY_SECRET",
            message: "VNPay hash secret must not be empty".to_string(),
        });
    }
    let mut sorted: Vec<(&str, &str)> = params
        .iter()
        .copied()
        .filter(|(k, _)| *k != "vnp_SecureHash" && *k != "vnp_SecureHashType")
        .collect();
    sorted.sort_by_key(|(k, _)| *k);
    let hash_data = sorted
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let mut mac =
        HmacSha512::new_from_slice(secret.as_bytes()).map_err(|_| DomainError::Validation {
            code: "INVALID_VNPAY_HMAC_KEY",
            message: "Invalid HMAC-SHA512 key".to_string(),
        })?;
    mac.update(hash_data.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

pub fn verify_vnpay_hmac_sha512(
    secret: &str,
    params: &[(&str, &str)],
    provided_hex: &str,
) -> Result<bool, DomainError> {
    let expected = compute_vnpay_hmac_sha512(secret, params)?;
    let provided = provided_hex.trim().to_ascii_lowercase();
    if expected.len() != provided.len() {
        return Ok(false);
    }
    let diff = expected
        .as_bytes()
        .iter()
        .zip(provided.as_bytes())
        .fold(0_u8, |acc, (a, b)| acc | (a ^ b));
    Ok(diff == 0)
}

/// Converts FERQORA zero-decimal `VND` integer amount into VNPay's `amount * 100` wire field.
pub fn encode_vnpay_amount(amount_minor: i64, currency: CurrencyCode) -> Result<i64, DomainError> {
    if currency != CurrencyCode::VND || amount_minor <= 0 {
        return Err(DomainError::Validation {
            code: "INVALID_VNPAY_AMOUNT_OR_CURRENCY",
            message: "VNPay requires positive VND minor-unit amount".to_string(),
        });
    }
    amount_minor
        .checked_mul(100)
        .ok_or(DomainError::ArithmeticOverflow)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StripeTaxLineResult {
    pub reference: String,
    pub amount_minor: i64,
    pub tax_amount_minor: i64,
    pub rate_bps: i32,
}

/// Deterministic `Stripe Tax` minor-unit parity evaluator matching half-up bps rounding.
pub fn evaluate_stripe_tax_line_parity(
    reference: &str,
    amount_minor: i64,
    rate_bps: i32,
    tax_inclusive: bool,
) -> Result<StripeTaxLineResult, DomainError> {
    if amount_minor < 0 || !(0..=10_000).contains(&rate_bps) {
        return Err(DomainError::Validation {
            code: "INVALID_STRIPE_TAX_INPUT",
            message: "amount_minor >= 0 and rate_bps in 0..=10000 required".to_string(),
        });
    }
    let amt = i128::from(amount_minor);
    let bps = i128::from(rate_bps);
    let tax_128 = if tax_inclusive {
        (amt * bps + (10_000 + bps) / 2) / (10_000 + bps)
    } else {
        (amt * bps + 5_000) / 10_000
    };
    let tax_amount_minor = i64::try_from(tax_128).map_err(|_| DomainError::ArithmeticOverflow)?;
    Ok(StripeTaxLineResult {
        reference: reference.to_string(),
        amount_minor,
        tax_amount_minor,
        rate_bps,
    })
}

/// Deterministic PayPal webhook MAC verifier (`transmission_id|timestamp|webhook_id|crc_hex`).
pub fn compute_paypal_webhook_hmac(
    secret: &str,
    transmission_id: &str,
    timestamp: &str,
    webhook_id: &str,
    payload_sha256_hex: &str,
) -> Result<String, DomainError> {
    let msg = format!("{transmission_id}|{timestamp}|{webhook_id}|{payload_sha256_hex}");
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).map_err(|_| DomainError::Validation {
            code: "INVALID_PAYPAL_HMAC_KEY",
            message: "Invalid HMAC-SHA256 key".to_string(),
        })?;
    mac.update(msg.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}
