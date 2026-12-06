//! Wave 3 M3.6: Statutory E-Invoicing Schema Generator & Validator (`vn_decree_70` & `eu_peppol_ubl_2_1`).

use chrono::{DateTime, Utc};
use ferqora_foundation::{CurrencyCode, DomainError, OrderId, RequestId, StoreId, UserId};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EInvoiceSubmissionView {
    pub id: Uuid,
    pub store_id: StoreId,
    pub order_id: OrderId,
    pub standard: String,
    pub invoice_number: String,
    pub currency: CurrencyCode,
    pub total_minor: i64,
    pub tax_minor: i64,
    pub payload_sha256: String,
    pub payload_xml: String,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct IssueEInvoiceInput {
    pub order_id: OrderId,
    pub standard: String,
    pub seller_tax_id: String,
    pub buyer_tax_id: Option<String>,
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[derive(Debug, Clone)]
pub struct StatutoryEInvoiceRenderParams<'a> {
    pub standard: &'a str,
    pub invoice_number: &'a str,
    pub seller_tax_id: &'a str,
    pub buyer_tax_id: Option<&'a str>,
    pub currency: CurrencyCode,
    pub subtotal_minor: i64,
    pub tax_minor: i64,
    pub total_minor: i64,
}

pub fn render_statutory_einvoice_xml(
    params: &StatutoryEInvoiceRenderParams<'_>,
) -> Result<String, DomainError> {
    let standard = params.standard;
    let invoice_number = params.invoice_number;
    let seller_tax_id = params.seller_tax_id;
    let buyer_tax_id = params.buyer_tax_id;
    let currency = params.currency;
    let subtotal_minor = params.subtotal_minor;
    let tax_minor = params.tax_minor;
    let total_minor = params.total_minor;
    if seller_tax_id.trim().len() < 4 {
        return Err(DomainError::Validation {
            code: "INVALID_SELLER_TAX_ID",
            message: "seller_tax_id is required for statutory e-invoicing".to_string(),
        });
    }
    match standard {
        "vn_decree_70" => {
            if currency != CurrencyCode::VND && currency != CurrencyCode::USD {
                return Err(DomainError::Validation {
                    code: "UNSUPPORTED_VN_INVOICE_CURRENCY",
                    message: "VN Decree 70 invoice requires VND or USD".to_string(),
                });
            }
            Ok(format!(
                "<HDon><DLHDon><TTChung><SHDon>{}</SHDon><DVTTe>{}</DVTTe></TTChung><NDHDon><NBan><MST>{}</MST></NBan><NMua><MST>{}</MST></NMua><TToan><TgTCThue>{}</TgTCThue><TgTThue>{}</TgTThue><TgTTTBSo>{}</TgTTTBSo></TToan></NDHDon></DLHDon></HDon>",
                escape_xml(invoice_number),
                currency.as_str(),
                escape_xml(seller_tax_id.trim()),
                escape_xml(buyer_tax_id.unwrap_or("KLE").trim()),
                subtotal_minor,
                tax_minor,
                total_minor
            ))
        }
        "eu_peppol_ubl_2_1" => Ok(format!(
            "<Invoice xmlns=\"urn:oasis:names:specification:ubl:schema:xsd:Invoice-2\"><cbc:CustomizationID>urn:cen.eu:en16931:2017#compliant#urn:fdc:peppol.eu:2017:poacc:billing:3.0</cbc:CustomizationID><cbc:ID>{}</cbc:ID><cbc:DocumentCurrencyCode>{}</cbc:DocumentCurrencyCode><cac:AccountingSupplierParty><cbc:CompanyID>{}</cbc:CompanyID></cac:AccountingSupplierParty><cac:TaxTotal><cbc:TaxAmount>{}</cbc:TaxAmount></cac:TaxTotal><cac:LegalMonetaryTotal><cbc:TaxExclusiveAmount>{}</cbc:TaxExclusiveAmount><cbc:PayableAmount>{}</cbc:PayableAmount></cac:LegalMonetaryTotal></Invoice>",
            escape_xml(invoice_number),
            currency.as_str(),
            escape_xml(seller_tax_id.trim()),
            tax_minor,
            subtotal_minor,
            total_minor
        )),
        other => Err(DomainError::Validation {
            code: "UNSUPPORTED_EINVOICE_STANDARD",
            message: format!("Unsupported e-invoice standard '{other}'"),
        }),
    }
}

pub struct PgEInvoiceRepository;

impl PgEInvoiceRepository {
    pub async fn issue_for_order(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &IssueEInvoiceInput,
    ) -> Result<EInvoiceSubmissionView, DomainError> {
        let std_name = input.standard.trim().to_ascii_lowercase();
        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;

        let order_row: Option<(String, String, i64, i64, i64)> = sqlx::query_as(
            "SELECT order_number, trim(currency), subtotal_minor, tax_minor, total_minor FROM orders WHERE store_id = $1 AND id = $2",
        )
        .bind(store_uuid)
        .bind(input.order_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;
        let (ord_num, ccy_str, sub, tax, total) =
            order_row.ok_or_else(|| DomainError::NotFound {
                code: "ORDER_NOT_FOUND",
                message: format!("Order {} not found", input.order_id),
            })?;
        let currency: CurrencyCode = ccy_str.parse()?;
        let inv_num = format!(
            "EINV-{}-{}",
            if std_name == "vn_decree_70" {
                "VN70"
            } else {
                "PEP"
            },
            ord_num
        );
        let xml = render_statutory_einvoice_xml(&StatutoryEInvoiceRenderParams {
            standard: &std_name,
            invoice_number: &inv_num,
            seller_tax_id: &input.seller_tax_id,
            buyer_tax_id: input.buyer_tax_id.as_deref(),
            currency,
            subtotal_minor: sub,
            tax_minor: tax,
            total_minor: total,
        })?;
        let sha = hex::encode(Sha256::digest(xml.as_bytes()));
        let sub_id = Uuid::new_v4();

        let created_at: DateTime<Utc> = sqlx::query_scalar(
            r#"
            INSERT INTO einvoice_submissions (
                id, store_id, order_id, standard, invoice_number, currency,
                total_minor, tax_minor, payload_xml, payload_sha256, status
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'validated')
            RETURNING created_at
            "#,
        )
        .bind(sub_id)
        .bind(store_uuid)
        .bind(input.order_id.as_uuid())
        .bind(&std_name)
        .bind(&inv_num)
        .bind(currency.as_str())
        .bind(total)
        .bind(tax)
        .bind(&xml)
        .bind(&sha)
        .fetch_one(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "tax.einvoice.validated".to_string(),
                target_type: "einvoice_submission".to_string(),
                target_id: sub_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "standard": std_name,
                    "invoice_number": inv_num,
                    "payload_sha256": sha,
                }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(EInvoiceSubmissionView {
            id: sub_id,
            store_id: scope.store_id(),
            order_id: input.order_id,
            standard: std_name,
            invoice_number: inv_num,
            currency,
            total_minor: total,
            tax_minor: tax,
            payload_sha256: sha,
            payload_xml: xml,
            status: "validated".to_string(),
            created_at,
        })
    }
}
