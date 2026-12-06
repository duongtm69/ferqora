//! `ferqora-catalog` — Layer 2 (`L2`) products, variants, options, categories, pricing seed, and media validation.
//!
//! Ownership (`docs/02-architecture.md`):
//! - Tables: `products`, `product_variants`, `product_options`, `variant_option_values`, `categories`, `product_categories`, `product_media`, `attribute_definitions`, `attribute_values`
//! - Allowed internal crate dependencies: `L0`, `ferqora-store`

pub mod bundles;
pub mod localization_repo;
pub use bundles::*;
pub use localization_repo::{
    CatalogTranslationRecord, ImportCatalogTranslationsResult, PgCatalogLocalizationRepository,
    PublishedLocalizedSlugEntry, UpsertCatalogTranslationInput, UpsertVariantCustomsMetadataInput,
    VariantCustomsMetadataView,
};

use std::{collections::HashMap, net::IpAddr};

use chrono::{DateTime, Utc};
use ferqora_foundation::{
    validate_public_egress_ip, CurrencyCode, CursorPage, DomainError, Money, OutboxEventId,
    PaginationLimit, ProductId, RequestId, StoreId, UserId, VariantId,
};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

pub const MAX_MEDIA_BYTES: u32 = 20 * 1024 * 1024; // 20 MiB
pub const ALLOWED_MEDIA_MIME_TYPES: &[&str] =
    &["image/jpeg", "image/png", "image/webp", "image/avif"];

pub fn validate_media_upload(mime_type: &str, byte_size: u32) -> Result<(), DomainError> {
    if !ALLOWED_MEDIA_MIME_TYPES.contains(&mime_type) {
        return Err(DomainError::Validation {
            code: "UNSUPPORTED_MEDIA_MIME_TYPE",
            message: format!("MIME type '{mime_type}' is not in the safe image allowlist"),
        });
    }
    if byte_size == 0 || byte_size > MAX_MEDIA_BYTES {
        return Err(DomainError::Validation {
            code: "INVALID_MEDIA_SIZE",
            message: format!(
                "Media byte_size ({byte_size}) must be between 1 and {MAX_MEDIA_BYTES}"
            ),
        });
    }
    Ok(())
}

pub fn validate_media_metadata(input: &AddProductMediaInput) -> Result<(), DomainError> {
    validate_media_upload(&input.mime_type, input.byte_size)?;

    let key = input.storage_key.trim();
    if key.is_empty()
        || key.len() > 512
        || key.starts_with('/')
        || key.contains("..")
        || key.contains('\\')
        || key.contains('\0')
    {
        return Err(DomainError::Validation {
            code: "INVALID_MEDIA_STORAGE_KEY",
            message: "storage_key must be a safe relative object key without '..' or '\\'"
                .to_string(),
        });
    }

    let url = input.public_url.trim();
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| DomainError::Validation {
            code: "INSECURE_MEDIA_PUBLIC_URL",
            message: "Media public_url must use https://".to_string(),
        })?;
    let authority = rest.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    }
    .trim()
    .to_ascii_lowercase();

    if host.is_empty() || host.contains("..") {
        return Err(DomainError::Validation {
            code: "INVALID_MEDIA_PUBLIC_URL",
            message: "Media public_url must contain a valid hostname".to_string(),
        });
    }
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host == "metadata.google.internal"
    {
        return Err(DomainError::SsrfBlockedIp(IpAddr::from([127, 0, 0, 1])));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        validate_public_egress_ip(ip)?;
    }

    if input.alt_text.len() > 512 || input.alt_text.contains('<') || input.alt_text.contains('>') {
        return Err(DomainError::Validation {
            code: "UNSAFE_MEDIA_ALT_TEXT",
            message: "Media alt_text must not exceed 512 characters or contain HTML tags"
                .to_string(),
        });
    }

    Ok(())
}

fn validate_handle(handle: &str) -> Result<(), DomainError> {
    let valid = !handle.is_empty()
        && handle.len() <= 120
        && handle
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && handle
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !valid {
        return Err(DomainError::Validation {
            code: "INVALID_PRODUCT_HANDLE",
            message: format!("Invalid URL handle '{handle}'; must match ^[a-z0-9][a-z0-9-]*$"),
        });
    }
    Ok(())
}

fn validate_status(status: &str) -> Result<(), DomainError> {
    if !matches!(status, "draft" | "active" | "archived") {
        return Err(DomainError::Validation {
            code: "INVALID_PRODUCT_STATUS",
            message: format!(
                "Invalid product status '{status}'; expected draft, active, or archived"
            ),
        });
    }
    Ok(())
}

fn validate_tax_class(tax_class: &str) -> Result<(), DomainError> {
    if !matches!(
        tax_class,
        "standard" | "reduced" | "zero" | "exempt" | "non_taxable"
    ) {
        return Err(DomainError::Validation {
            code: "INVALID_TAX_CLASS",
            message: format!("Invalid tax_class '{tax_class}'"),
        });
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateVariantInput {
    pub sku: String,
    pub title: String,
    pub price: Money,
    #[serde(default = "default_true")]
    pub requires_shipping: bool,
    #[serde(default = "default_true")]
    pub track_inventory: bool,
    #[serde(default)]
    pub allow_backorder: bool,
    #[serde(default)]
    pub weight_grams: u32,
    pub length_mm: Option<u32>,
    pub width_mm: Option<u32>,
    pub height_mm: Option<u32>,
    #[serde(default = "default_standard_tax")]
    pub shipping_class: String,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CreateProductInput {
    pub title: String,
    pub handle: String,
    pub description_html: Option<String>,
    #[serde(default = "default_draft")]
    pub status: String,
    #[serde(default = "default_standard_tax")]
    pub tax_class: String,
    pub variants: Vec<CreateVariantInput>,
}

fn default_draft() -> String {
    "draft".to_string()
}

fn default_standard_tax() -> String {
    "standard".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AddProductMediaInput {
    pub storage_key: String,
    pub public_url: String,
    pub mime_type: String,
    pub byte_size: u32,
    pub width_px: Option<i32>,
    pub height_px: Option<i32>,
    pub alt_text: String,
    pub sha256_hex: String,
    pub variant_id: Option<VariantId>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttributeValueInput {
    pub attribute_id: Uuid,
    pub value_text: Option<String>,
    pub value_int: Option<i64>,
    pub value_bool: Option<bool>,
    pub value_json: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SetProductAttributesInput {
    pub attributes: Vec<AttributeValueInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssociateCategoriesInput {
    pub category_ids: Vec<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateProductInput {
    pub title: Option<String>,
    pub handle: Option<String>,
    pub description_html: Option<String>,
    pub status: Option<String>,
    pub expected_version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProductVariantView {
    pub id: VariantId,
    pub product_id: ProductId,
    pub sku: String,
    pub barcode: Option<String>,
    pub title: String,
    pub price: Money,
    pub compare_at_price: Option<Money>,
    pub available_for_sale: bool,
    pub available_quantity: i64,
    pub requires_shipping: bool,
    pub options: HashMap<String, String>,
    /// `false` for untracked (typically digital) variants: they are sellable regardless of physical stock.
    #[serde(default = "default_true")]
    pub track_inventory: bool,
    #[serde(default)]
    pub allow_backorder: bool,
}

/// Public, safe product media reference (HTTPS URL validated at write time by `validate_media_metadata`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProductMediaView {
    pub id: Uuid,
    pub url: String,
    pub alt_text: Option<String>,
    pub width_px: Option<i32>,
    pub height_px: Option<i32>,
    pub position: i32,
    pub variant_id: Option<VariantId>,
}

/// Product option axis (e.g. `Size`) with its distinct values across active variants, ordered by position.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProductOptionView {
    pub name: String,
    pub position: i16,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProductCategoryRef {
    pub id: Uuid,
    pub handle: String,
    pub name: String,
}

/// Merchant-defined attribute rendered to a display-safe string value.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProductAttributeView {
    pub code: String,
    pub name: String,
    pub value_type: String,
    pub value: String,
}

/// Storefront merchandising projection (P4-04). Flattened into `ProductView` for backward compatibility:
/// all fields are additive and default to empty for existing consumers.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProductMerchandising {
    #[serde(default)]
    pub seo_title: Option<String>,
    #[serde(default)]
    pub seo_description: Option<String>,
    #[serde(default)]
    pub media: Vec<ProductMediaView>,
    #[serde(default)]
    pub options: Vec<ProductOptionView>,
    #[serde(default)]
    pub categories: Vec<ProductCategoryRef>,
    #[serde(default)]
    pub attributes: Vec<ProductAttributeView>,
}

/// Deterministic storefront catalog sort orders (each ends with an `id` tie-breaker).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StorefrontProductSort {
    #[default]
    Newest,
    TitleAsc,
    PriceAsc,
    PriceDesc,
}

impl std::str::FromStr for StorefrontProductSort {
    type Err = DomainError;
    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim() {
            "" | "newest" => Ok(Self::Newest),
            "title_asc" => Ok(Self::TitleAsc),
            "price_asc" => Ok(Self::PriceAsc),
            "price_desc" => Ok(Self::PriceDesc),
            other => Err(DomainError::Validation {
                code: "INVALID_SORT",
                message: format!(
                    "Unsupported sort '{other}'; expected newest, title_asc, price_asc or price_desc"
                ),
            }),
        }
    }
}

/// Maximum storefront pagination offset (bounded to keep deep-offset scans cheap and predictable).
pub const MAX_STOREFRONT_OFFSET: u32 = 10_000;
/// Maximum storefront search query length in characters.
pub const MAX_STOREFRONT_SEARCH_CHARS: usize = 100;

#[derive(Debug, Clone, Default)]
pub struct StorefrontProductQuery {
    pub search: Option<String>,
    pub category_handle: Option<String>,
    pub sort: StorefrontProductSort,
    /// Opaque cursor (decimal offset) returned as `next_cursor` by a previous page.
    pub cursor: Option<String>,
}

impl StorefrontProductQuery {
    fn normalized_search(&self) -> Result<Option<String>, DomainError> {
        let Some(raw) = self
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };
        if raw.chars().count() > MAX_STOREFRONT_SEARCH_CHARS {
            return Err(DomainError::Validation {
                code: "SEARCH_QUERY_TOO_LONG",
                message: format!(
                    "Search query must not exceed {MAX_STOREFRONT_SEARCH_CHARS} characters"
                ),
            });
        }
        // Escape LIKE metacharacters so user input is always matched literally.
        let escaped = raw
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        Ok(Some(escaped))
    }

    fn offset(&self) -> Result<u32, DomainError> {
        let Some(raw) = self
            .cursor
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(0);
        };
        raw.parse::<u32>()
            .ok()
            .filter(|o| *o <= MAX_STOREFRONT_OFFSET)
            .ok_or_else(|| DomainError::Validation {
                code: "INVALID_CURSOR",
                message: "cursor must be a value previously returned as next_cursor".to_string(),
            })
    }
}

fn render_attribute_value(
    value_text: Option<String>,
    value_int: Option<i64>,
    value_bool: Option<bool>,
    value_json: Option<serde_json::Value>,
) -> Option<String> {
    if let Some(t) = value_text.filter(|t| !t.trim().is_empty()) {
        return Some(t);
    }
    if let Some(i) = value_int {
        return Some(i.to_string());
    }
    if let Some(b) = value_bool {
        return Some(if b { "Yes" } else { "No" }.to_string());
    }
    value_json.map(|j| match j {
        serde_json::Value::String(s) => s,
        other => other.to_string(),
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CategoryView {
    pub id: Uuid,
    pub parent_id: Option<Uuid>,
    pub handle: String,
    pub name: String,
    pub description: Option<String>,
    pub position: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProductView {
    pub id: ProductId,
    pub store_id: StoreId,
    pub title: String,
    pub subtitle: Option<String>,
    pub handle: String,
    pub description_html: Option<String>,
    pub status: String,
    pub tax_class: String,
    pub variants: Vec<ProductVariantView>,
    pub version: i64,
    pub published_at: Option<DateTime<Utc>>,
    #[serde(flatten, default)]
    pub merchandising: ProductMerchandising,
}

pub struct PgCatalogRepository;

impl PgCatalogRepository {
    /// Adds media to a product inside caller transaction `tx`.
    pub async fn add_media_to_product(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        product_id: ProductId,
        input: &AddProductMediaInput,
    ) -> Result<Uuid, DomainError> {
        validate_media_metadata(input)?;

        let store_uuid = scope.store_id().as_uuid();

        // Verify product exists in scope
        let exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM products WHERE store_id = $1 AND id = $2")
                .bind(store_uuid)
                .bind(product_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await?;

        if exists.is_none() {
            return Err(DomainError::NotFound {
                code: "PRODUCT_NOT_FOUND",
                message: format!("Product {product_id} not found in store scope"),
            });
        }

        if let Some(var_id) = input.variant_id {
            let var_exists: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM product_variants WHERE store_id = $1 AND product_id = $2 AND id = $3",
            )
            .bind(store_uuid)
            .bind(product_id.as_uuid())
            .bind(var_id.as_uuid())
            .fetch_optional(&mut **tx)
            .await?;

            if var_exists.is_none() {
                return Err(DomainError::NotFound {
                    code: "VARIANT_NOT_FOUND",
                    message: format!("Variant {var_id} not found on product {product_id}"),
                });
            }
        }

        // Get max position
        let (max_pos,): (i32,) = sqlx::query_as(
            "SELECT COALESCE(MAX(position), -1) FROM product_media WHERE store_id = $1 AND product_id = $2"
        )
        .bind(store_uuid)
        .bind(product_id.as_uuid())
        .fetch_one(&mut **tx)
        .await?;

        let new_pos = max_pos + 1;

        let media_id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO product_media (
                id, store_id, product_id, variant_id, storage_key, public_url,
                mime_type, byte_size, width_px, height_px, alt_text, position, sha256_hex
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            "#,
        )
        .bind(media_id)
        .bind(store_uuid)
        .bind(product_id.as_uuid())
        .bind(input.variant_id.map(|v| v.as_uuid()))
        .bind(&input.storage_key)
        .bind(&input.public_url)
        .bind(&input.mime_type)
        .bind(input.byte_size as i32)
        .bind(input.width_px)
        .bind(input.height_px)
        .bind(&input.alt_text)
        .bind(new_pos)
        .bind(&input.sha256_hex)
        .execute(&mut **tx)
        .await?;

        Ok(media_id)
    }

    /// Sets product attributes inside caller transaction `tx`, replacing all previous values.
    pub async fn set_product_attributes(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        product_id: ProductId,
        input: &SetProductAttributesInput,
    ) -> Result<(), DomainError> {
        let store_uuid = scope.store_id().as_uuid();

        let exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM products WHERE store_id = $1 AND id = $2")
                .bind(store_uuid)
                .bind(product_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await?;

        if exists.is_none() {
            return Err(DomainError::NotFound {
                code: "PRODUCT_NOT_FOUND",
                message: format!("Product {product_id} not found in store scope"),
            });
        }

        // Clear existing attributes for product
        sqlx::query("DELETE FROM attribute_values WHERE store_id = $1 AND product_id = $2")
            .bind(store_uuid)
            .bind(product_id.as_uuid())
            .execute(&mut **tx)
            .await?;

        // Insert new attributes after verifying store ownership of each attribute definition
        for attr in &input.attributes {
            let def_exists: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM attribute_definitions WHERE store_id = $1 AND id = $2",
            )
            .bind(store_uuid)
            .bind(attr.attribute_id)
            .fetch_optional(&mut **tx)
            .await?;

            if def_exists.is_none() {
                return Err(DomainError::NotFound {
                    code: "ATTRIBUTE_NOT_FOUND",
                    message: format!("Attribute {} not found in store scope", attr.attribute_id),
                });
            }

            sqlx::query(
                r#"
                INSERT INTO attribute_values (
                    store_id, product_id, attribute_id, value_text, value_int, value_bool, value_json
                ) VALUES ($1, $2, $3, $4, $5, $6, $7)
                "#
            )
            .bind(store_uuid)
            .bind(product_id.as_uuid())
            .bind(attr.attribute_id)
            .bind(&attr.value_text)
            .bind(attr.value_int)
            .bind(attr.value_bool)
            .bind(&attr.value_json)
            .execute(&mut **tx)
            .await?;
        }

        Ok(())
    }

    /// Associates a product with a list of categories inside caller transaction `tx`, replacing all previous associations.
    pub async fn associate_product_categories(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        product_id: ProductId,
        input: &AssociateCategoriesInput,
    ) -> Result<(), DomainError> {
        let store_uuid = scope.store_id().as_uuid();

        let exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM products WHERE store_id = $1 AND id = $2")
                .bind(store_uuid)
                .bind(product_id.as_uuid())
                .fetch_optional(&mut **tx)
                .await?;

        if exists.is_none() {
            return Err(DomainError::NotFound {
                code: "PRODUCT_NOT_FOUND",
                message: format!("Product {product_id} not found in store scope"),
            });
        }

        // Clear existing associations
        sqlx::query("DELETE FROM product_categories WHERE store_id = $1 AND product_id = $2")
            .bind(store_uuid)
            .bind(product_id.as_uuid())
            .execute(&mut **tx)
            .await?;

        // Insert new associations after verifying store ownership of each category
        for (pos, cat_id) in input.category_ids.iter().enumerate() {
            let cat_exists: Option<(Uuid,)> =
                sqlx::query_as("SELECT id FROM categories WHERE store_id = $1 AND id = $2")
                    .bind(store_uuid)
                    .bind(cat_id)
                    .fetch_optional(&mut **tx)
                    .await?;

            if cat_exists.is_none() {
                return Err(DomainError::NotFound {
                    code: "CATEGORY_NOT_FOUND",
                    message: format!("Category {cat_id} not found in store scope"),
                });
            }

            sqlx::query(
                r#"
                INSERT INTO product_categories (store_id, product_id, category_id, position)
                VALUES ($1, $2, $3, $4)
                "#,
            )
            .bind(store_uuid)
            .bind(product_id.as_uuid())
            .bind(cat_id)
            .bind(pos as i32)
            .execute(&mut **tx)
            .await?;
        }

        Ok(())
    }

    /// Creates a product, its variants, default price list entries, and initial 0-balance inventory items
    /// inside caller transaction `tx`. Emits `product.published.v1` outbox event ONLY if created with `status = "active"`.
    pub async fn create_product_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &CreateProductInput,
    ) -> Result<ProductView, DomainError> {
        let title = input.title.trim();
        if title.is_empty() || title.len() > 255 {
            return Err(DomainError::Validation {
                code: "INVALID_PRODUCT_TITLE",
                message: "Product title must be between 1 and 255 characters".to_string(),
            });
        }
        validate_handle(&input.handle)?;
        validate_status(&input.status)?;
        if input.status == "archived" {
            return Err(DomainError::Validation {
                code: "CANNOT_CREATE_ARCHIVED_PRODUCT",
                message: "New product status must be 'draft' or 'active'".to_string(),
            });
        }
        validate_tax_class(&input.tax_class)?;
        if input.variants.is_empty() {
            return Err(DomainError::Validation {
                code: "EMPTY_PRODUCT_VARIANTS",
                message: "Product must have at least one sellable variant".to_string(),
            });
        }

        for v in &input.variants {
            if v.sku.trim().is_empty() || v.title.trim().is_empty() {
                return Err(DomainError::Validation {
                    code: "INVALID_VARIANT_SKU_OR_TITLE",
                    message: "Variant SKU and title must not be empty".to_string(),
                });
            }
        }

        let store_uuid = scope.store_id().as_uuid();

        // Ensure default price_list exists for store
        let price_list_uuid: Uuid = {
            let existing: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM price_lists WHERE store_id = $1 AND code = 'default' LIMIT 1",
            )
            .bind(store_uuid)
            .fetch_optional(&mut **tx)
            .await?;
            if let Some((id,)) = existing {
                id
            } else {
                let id = Uuid::new_v4();
                sqlx::query(
                    r#"
                    INSERT INTO price_lists (id, store_id, code, name, is_default, active)
                    VALUES ($1, $2, 'default', 'Default Price List', true, true)
                    "#,
                )
                .bind(id)
                .bind(store_uuid)
                .execute(&mut **tx)
                .await?;
                id
            }
        };

        // Ensure at least one default inventory location exists for store so balances are initialized
        let default_loc_uuid: Uuid = {
            let existing: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM inventory_locations WHERE store_id = $1 AND active = true ORDER BY priority ASC, created_at ASC LIMIT 1",
            )
            .bind(store_uuid)
            .fetch_optional(&mut **tx)
            .await?;
            if let Some((id,)) = existing {
                id
            } else {
                let id = Uuid::new_v4();
                sqlx::query(
                    r#"
                    INSERT INTO inventory_locations (id, store_id, code, name, country_code, active)
                    VALUES ($1, $2, 'default-wh', 'Default Warehouse', 'US', true)
                    "#,
                )
                .bind(id)
                .bind(store_uuid)
                .execute(&mut **tx)
                .await?;
                id
            }
        };

        let product_id = ProductId::new();
        let published_at = if input.status == "active" {
            Some(Utc::now())
        } else {
            None
        };

        let insert_prod = sqlx::query(
            r#"
            INSERT INTO products (
                id, store_id, handle, title, description_html,
                status, tax_class, version, published_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, 1, $8)
            "#,
        )
        .bind(product_id.as_uuid())
        .bind(store_uuid)
        .bind(&input.handle)
        .bind(title)
        .bind(&input.description_html)
        .bind(&input.status)
        .bind(&input.tax_class)
        .bind(published_at)
        .execute(&mut **tx)
        .await;

        if let Err(e) = insert_prod {
            let msg = e.to_string();
            if msg.contains("products_store_id_handle_key") || msg.contains("unique") {
                return Err(DomainError::Conflict {
                    code: "DUPLICATE_PRODUCT_HANDLE",
                    message: format!(
                        "Product handle '{}' already exists in this store",
                        input.handle
                    ),
                });
            }
            return Err(DomainError::Database(msg));
        }

        let mut variant_views = Vec::with_capacity(input.variants.len());
        for (idx, v) in input.variants.iter().enumerate() {
            let var_id = VariantId::new();
            let sku_trimmed = v.sku.trim().to_string();
            let title_trimmed = v.title.trim().to_string();
            let pos = i32::try_from(idx).unwrap_or(0);

            let ins_var = sqlx::query(
                r#"
                INSERT INTO product_variants (
                    id, store_id, product_id, sku, title,
                    requires_shipping, track_inventory, allow_backorder,
                    weight_grams, length_mm, width_mm, height_mm, shipping_class,
                    position, active
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, true)
                "#,
            )
            .bind(var_id.as_uuid())
            .bind(store_uuid)
            .bind(product_id.as_uuid())
            .bind(&sku_trimmed)
            .bind(&title_trimmed)
            .bind(v.requires_shipping)
            .bind(v.track_inventory)
            .bind(v.allow_backorder)
            .bind(i32::try_from(v.weight_grams).unwrap_or(0))
            .bind(v.length_mm.and_then(|x| i32::try_from(x).ok()))
            .bind(v.width_mm.and_then(|x| i32::try_from(x).ok()))
            .bind(v.height_mm.and_then(|x| i32::try_from(x).ok()))
            .bind(v.shipping_class.trim().to_ascii_lowercase())
            .bind(pos)
            .execute(&mut **tx)
            .await;

            if let Err(e) = ins_var {
                let msg = e.to_string();
                if msg.contains("product_variants_store_id_sku_key") || msg.contains("unique") {
                    return Err(DomainError::Conflict {
                        code: "DUPLICATE_VARIANT_SKU",
                        message: format!("SKU '{sku_trimmed}' already exists in this store"),
                    });
                }
                return Err(DomainError::Database(msg));
            }

            sqlx::query(
                r#"
                INSERT INTO prices (store_id, price_list_id, variant_id, currency, amount_minor, min_quantity)
                VALUES ($1, $2, $3, $4, $5, 1)
                "#,
            )
            .bind(store_uuid)
            .bind(price_list_uuid)
            .bind(var_id.as_uuid())
            .bind(v.price.currency().as_str())
            .bind(v.price.amount_minor())
            .execute(&mut **tx)
            .await?;

            let item_uuid = Uuid::new_v4();
            sqlx::query(
                r#"
                INSERT INTO inventory_items (id, store_id, variant_id, sku_snapshot, tracked)
                VALUES ($1, $2, $3, $4, $5)
                "#,
            )
            .bind(item_uuid)
            .bind(store_uuid)
            .bind(var_id.as_uuid())
            .bind(&sku_trimmed)
            .bind(v.track_inventory)
            .execute(&mut **tx)
            .await?;

            sqlx::query(
                r#"
                INSERT INTO inventory_balances (
                    store_id, item_id, variant_id, location_id,
                    on_hand, reserved, allocated, allow_backorder
                ) VALUES ($1, $2, $3, $4, 0, 0, 0, $5)
                "#,
            )
            .bind(store_uuid)
            .bind(item_uuid)
            .bind(var_id.as_uuid())
            .bind(default_loc_uuid)
            .bind(v.allow_backorder)
            .execute(&mut **tx)
            .await?;

            variant_views.push(ProductVariantView {
                id: var_id,
                product_id,
                sku: sku_trimmed,
                barcode: None,
                title: title_trimmed,
                price: v.price,
                compare_at_price: None,
                available_for_sale: !v.track_inventory || v.allow_backorder,
                available_quantity: 0,
                requires_shipping: v.requires_shipping,
                options: HashMap::new(),
                track_inventory: v.track_inventory,
                allow_backorder: v.allow_backorder,
            });
        }

        if input.status == "active" {
            let outbox_id = OutboxEventId::new();
            sqlx::query(
                r#"
                INSERT INTO outbox_events (
                    id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
                ) VALUES ($1, $2, 'product.published.v1', 'product', $3, $4, 10)
                "#,
            )
            .bind(outbox_id.as_uuid())
            .bind(store_uuid)
            .bind(product_id.as_uuid())
            .bind(serde_json::json!({
                "product_id": product_id,
                "store_id": scope.store_id(),
                "handle": input.handle,
                "status": "active"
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
                action: "product.created".to_string(),
                target_type: "product".to_string(),
                target_id: product_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "handle": input.handle,
                    "status": input.status,
                    "variant_count": variant_views.len()
                }),
            },
        )
        .await?;

        Ok(ProductView {
            id: product_id,
            store_id: scope.store_id(),
            title: title.to_string(),
            subtitle: None,
            handle: input.handle.clone(),
            description_html: input.description_html.clone(),
            status: input.status.clone(),
            tax_class: input.tax_class.clone(),
            variants: variant_views,
            version: 1,
            published_at,
            merchandising: ProductMerchandising::default(),
        })
    }

    /// Updates a product with optimistic concurrency control (`expected_version`) and emits
    /// `product.published.v1` ONLY when transitioning from non-`active` to `active`.
    pub async fn update_product(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        product_id: ProductId,
        input: &UpdateProductInput,
    ) -> Result<ProductView, DomainError> {
        let mut tx = pool.begin().await?;
        let store_uuid = scope.store_id().as_uuid();

        type ExistingProdTuple = (
            String,
            Option<String>,
            String,
            Option<String>,
            String,
            String,
            i64,
            Option<DateTime<Utc>>,
        );
        let existing: Option<ExistingProdTuple> = sqlx::query_as(
            r#"
            SELECT title, subtitle, handle, description_html, status, tax_class, version, published_at
              FROM products
             WHERE store_id = $1 AND id = $2
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .bind(product_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;

        let (
            cur_title,
            cur_subtitle,
            cur_handle,
            cur_desc,
            cur_status,
            cur_tax_class,
            cur_version,
            cur_published_at,
        ) = existing.ok_or_else(|| DomainError::NotFound {
            code: "PRODUCT_NOT_FOUND",
            message: format!("Product {product_id} not found in store scope"),
        })?;

        if cur_version != input.expected_version {
            return Err(DomainError::Conflict {
                code: "PRODUCT_VERSION_CONFLICT",
                message: format!(
                    "Product version conflict: expected {}, current is {cur_version}",
                    input.expected_version
                ),
            });
        }

        let new_title = match &input.title {
            Some(t) => {
                let trimmed = t.trim();
                if trimmed.is_empty() || trimmed.len() > 255 {
                    return Err(DomainError::Validation {
                        code: "INVALID_PRODUCT_TITLE",
                        message: "Product title must be between 1 and 255 characters".to_string(),
                    });
                }
                trimmed.to_string()
            }
            None => cur_title,
        };

        let new_handle = match &input.handle {
            Some(h) => {
                validate_handle(h)?;
                h.clone()
            }
            None => cur_handle,
        };

        let new_desc = match &input.description_html {
            Some(d) => Some(d.clone()),
            None => cur_desc,
        };

        let new_status = match &input.status {
            Some(s) => {
                validate_status(s)?;
                s.clone()
            }
            None => cur_status.clone(),
        };

        let is_publishing_transition = cur_status != "active" && new_status == "active";
        let is_archiving_transition = cur_status != "archived" && new_status == "archived";
        let new_published_at = if is_publishing_transition {
            Some(Utc::now())
        } else if new_status != "active" {
            None
        } else {
            cur_published_at
        };
        let new_version = cur_version + 1;

        let upd = sqlx::query(
            r#"
            UPDATE products
               SET title = $1,
                   handle = $2,
                   description_html = $3,
                   status = $4,
                   version = $5,
                   published_at = $6,
                   updated_at = now()
             WHERE store_id = $7 AND id = $8
            "#,
        )
        .bind(&new_title)
        .bind(&new_handle)
        .bind(&new_desc)
        .bind(&new_status)
        .bind(new_version)
        .bind(new_published_at)
        .bind(store_uuid)
        .bind(product_id.as_uuid())
        .execute(&mut *tx)
        .await;

        if let Err(e) = upd {
            let msg = e.to_string();
            if msg.contains("products_store_id_handle_key") || msg.contains("unique") {
                return Err(DomainError::Conflict {
                    code: "DUPLICATE_PRODUCT_HANDLE",
                    message: format!("Product handle '{new_handle}' already exists in this store"),
                });
            }
            return Err(DomainError::Database(msg));
        }

        if is_publishing_transition {
            sqlx::query(
                r#"
                INSERT INTO outbox_events (
                    id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
                ) VALUES ($1, $2, 'product.published.v1', 'product', $3, $4, 10)
                "#,
            )
            .bind(OutboxEventId::new().as_uuid())
            .bind(store_uuid)
            .bind(product_id.as_uuid())
            .bind(serde_json::json!({
                "product_id": product_id,
                "store_id": scope.store_id(),
                "handle": new_handle,
                "from_status": cur_status,
                "to_status": new_status,
                "version": new_version
            }))
            .execute(&mut *tx)
            .await?;
        } else if is_archiving_transition {
            sqlx::query(
                r#"
                INSERT INTO outbox_events (
                    id, store_id, event_type, aggregate_type, aggregate_id, payload, max_attempts
                ) VALUES ($1, $2, 'product.archived.v1', 'product', $3, $4, 10)
                "#,
            )
            .bind(OutboxEventId::new().as_uuid())
            .bind(store_uuid)
            .bind(product_id.as_uuid())
            .bind(serde_json::json!({
                "product_id": product_id,
                "store_id": scope.store_id(),
                "handle": new_handle,
                "from_status": cur_status,
                "to_status": new_status,
                "version": new_version
            }))
            .execute(&mut *tx)
            .await?;
        }

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "product.updated".to_string(),
                target_type: "product".to_string(),
                target_id: product_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "from_status": cur_status,
                    "to_status": new_status,
                    "version": new_version
                }),
            },
        )
        .await?;

        tx.commit().await?;

        let variants =
            Self::load_variants_for_product(pool, store_uuid, product_id.as_uuid()).await?;
        Ok(ProductView {
            id: product_id,
            store_id: scope.store_id(),
            title: new_title,
            subtitle: cur_subtitle,
            handle: new_handle,
            description_html: new_desc,
            status: new_status,
            tax_class: cur_tax_class,
            variants,
            version: new_version,
            published_at: new_published_at,
            merchandising: ProductMerchandising::default(),
        })
    }

    pub async fn get_admin_product_by_id(
        pool: &PgPool,
        scope: StoreScopeGuard,
        product_id: ProductId,
    ) -> Result<ProductView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type ProductDetailTuple = (
            Uuid,
            String,
            Option<String>,
            String,
            Option<String>,
            String,
            String,
            i64,
            Option<DateTime<Utc>>,
        );
        let row: Option<ProductDetailTuple> = sqlx::query_as(
            r#"
            SELECT id, title, subtitle, handle, description_html, status, tax_class, version, published_at
              FROM products
             WHERE store_id = $1 AND id = $2
            "#,
        )
        .bind(store_uuid)
        .bind(product_id.as_uuid())
        .fetch_optional(pool)
        .await?;

        let (prod_id, title, subtitle, handle, desc, status, tax_class, version, published_at) =
            row.ok_or_else(|| DomainError::NotFound {
                code: "PRODUCT_NOT_FOUND",
                message: format!("Product {product_id} not found in store scope"),
            })?;

        let variants = Self::load_variants_for_product(pool, store_uuid, prod_id).await?;
        Ok(ProductView {
            id: ProductId::from_uuid(prod_id),
            store_id: scope.store_id(),
            title,
            subtitle,
            handle,
            description_html: desc,
            status,
            tax_class,
            variants,
            version,
            published_at,
            merchandising: ProductMerchandising::default(),
        })
    }

    pub async fn list_admin_products(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: PaginationLimit,
        status_filter: Option<&str>,
    ) -> Result<CursorPage<ProductView>, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type ProductRowTuple = (
            Uuid,
            String,
            Option<String>,
            String,
            Option<String>,
            String,
            String,
            i64,
            Option<DateTime<Utc>>,
        );
        let rows: Vec<ProductRowTuple> = if let Some(st) = status_filter {
            validate_status(st)?;
            sqlx::query_as(
                r#"
                SELECT id, title, subtitle, handle, description_html, status, tax_class, version, published_at
                  FROM products
                 WHERE store_id = $1 AND status = $2
                 ORDER BY created_at DESC, id DESC
                 LIMIT $3
                "#,
            )
            .bind(store_uuid)
            .bind(st)
            .bind(limit.get())
            .fetch_all(pool)
            .await?
        } else {
            sqlx::query_as(
                r#"
                SELECT id, title, subtitle, handle, description_html, status, tax_class, version, published_at
                  FROM products
                 WHERE store_id = $1
                 ORDER BY created_at DESC, id DESC
                 LIMIT $2
                "#,
            )
            .bind(store_uuid)
            .bind(limit.get())
            .fetch_all(pool)
            .await?
        };

        let product_uuids: Vec<Uuid> = rows.iter().map(|r| r.0).collect();
        let mut variants_by_product =
            Self::load_variants_for_products(pool, store_uuid, &product_uuids).await?;

        let mut items = Vec::with_capacity(rows.len());
        for (prod_id, title, subtitle, handle, desc, status, tax_class, version, published_at) in
            rows
        {
            let variants = variants_by_product.remove(&prod_id).unwrap_or_default();
            items.push(ProductView {
                id: ProductId::from_uuid(prod_id),
                store_id: scope.store_id(),
                title,
                subtitle,
                handle,
                description_html: desc,
                status,
                tax_class,
                variants,
                version,
                published_at,
                merchandising: ProductMerchandising::default(),
            });
        }
        Ok(CursorPage {
            items,
            next_cursor: None,
        })
    }

    /// Backward-compatible storefront listing (title search only, newest first, first page).
    pub async fn list_published_products(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: PaginationLimit,
        search_query: Option<&str>,
    ) -> Result<CursorPage<ProductView>, DomainError> {
        let query = StorefrontProductQuery {
            search: search_query.map(str::to_string),
            ..StorefrontProductQuery::default()
        };
        Self::list_storefront_products(pool, scope, limit, &query).await
    }

    /// P4-04 storefront catalog query: only `status = 'active'` products of the guarded store.
    ///
    /// - `search`: literal (LIKE-escaped) case-insensitive match on title, handle or active variant SKU.
    /// - `category_handle`: active category handle; unknown/inactive handle yields `CATEGORY_NOT_FOUND`.
    /// - `sort`: deterministic order with `id` tie-breaker; price sorts use the lowest active base price
    ///   (min quantity 1, active in-window price lists, store default currency) as the sort key only —
    ///   displayed prices are always resolved by the pricing engine at the API boundary.
    /// - `cursor`: opaque offset cursor bounded by `MAX_STOREFRONT_OFFSET`; `next_cursor` is set only when
    ///   a further page exists (`limit + 1` probe).
    pub async fn list_storefront_products(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: PaginationLimit,
        query: &StorefrontProductQuery,
    ) -> Result<CursorPage<ProductView>, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let search = query.normalized_search()?;
        let offset = query.offset()?;

        let category_id: Option<Uuid> = match query
            .category_handle
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(handle) => {
                let row: Option<(Uuid,)> = sqlx::query_as(
                    "SELECT id FROM categories WHERE store_id = $1 AND handle = $2 AND active = true",
                )
                .bind(store_uuid)
                .bind(handle)
                .fetch_optional(pool)
                .await?;
                Some(row.map(|r| r.0).ok_or_else(|| DomainError::NotFound {
                    code: "CATEGORY_NOT_FOUND",
                    message: format!("Active category '{handle}' not found"),
                })?)
            }
            None => None,
        };

        let mut qb: sqlx::QueryBuilder<'_, Postgres> = sqlx::QueryBuilder::new(
            r#"
            SELECT p.id, p.title, p.subtitle, p.handle, p.description_html, p.status, p.tax_class,
                   p.version, p.published_at, p.seo_title, p.seo_description
              FROM products p
             WHERE p.store_id = "#,
        );
        qb.push_bind(store_uuid);
        qb.push(" AND p.status = 'active'");
        if let Some(cat) = category_id {
            qb.push(
                " AND EXISTS (SELECT 1 FROM product_categories pc WHERE pc.store_id = p.store_id AND pc.product_id = p.id AND pc.category_id = ",
            );
            qb.push_bind(cat);
            qb.push(")");
        }
        if let Some(term) = search.as_deref() {
            qb.push(" AND (p.title ILIKE '%' || ");
            qb.push_bind(term.to_string());
            qb.push(" || '%' ESCAPE '\\' OR p.handle ILIKE '%' || ");
            qb.push_bind(term.to_string());
            qb.push(
                " || '%' ESCAPE '\\' OR EXISTS (SELECT 1 FROM product_variants sv WHERE sv.store_id = p.store_id AND sv.product_id = p.id AND sv.active = true AND sv.sku ILIKE '%' || ",
            );
            qb.push_bind(term.to_string());
            qb.push(" || '%' ESCAPE '\\'))");
        }
        let price_key = r#"(
            SELECT MIN(pr.amount_minor)
              FROM product_variants v
              JOIN prices pr ON pr.store_id = v.store_id AND pr.variant_id = v.id
              JOIN price_lists pl ON pl.store_id = pr.store_id AND pl.id = pr.price_list_id
              JOIN stores s ON s.id = p.store_id
             WHERE v.store_id = p.store_id AND v.product_id = p.id AND v.active = true
               AND pr.min_quantity = 1 AND trim(pr.currency) = trim(s.default_currency)
               AND pl.active = true AND pl.customer_group_id IS NULL
               AND (pl.starts_at IS NULL OR pl.starts_at <= now())
               AND (pl.ends_at IS NULL OR pl.ends_at > now())
        )"#;
        match query.sort {
            StorefrontProductSort::Newest => {
                qb.push(" ORDER BY p.created_at DESC, p.id DESC");
            }
            StorefrontProductSort::TitleAsc => {
                qb.push(" ORDER BY lower(p.title) ASC, p.id ASC");
            }
            StorefrontProductSort::PriceAsc => {
                qb.push(" ORDER BY ");
                qb.push(price_key);
                qb.push(" ASC NULLS LAST, p.id ASC");
            }
            StorefrontProductSort::PriceDesc => {
                qb.push(" ORDER BY ");
                qb.push(price_key);
                qb.push(" DESC NULLS LAST, p.id ASC");
            }
        }
        qb.push(" LIMIT ");
        qb.push_bind(limit.get() + 1);
        qb.push(" OFFSET ");
        qb.push_bind(i64::from(offset));

        type StorefrontProductRow = (
            Uuid,
            String,
            Option<String>,
            String,
            Option<String>,
            String,
            String,
            i64,
            Option<DateTime<Utc>>,
            Option<String>,
            Option<String>,
        );
        let mut rows: Vec<StorefrontProductRow> = qb.build_query_as().fetch_all(pool).await?;

        let page_size = usize::try_from(limit.get()).unwrap_or(20);
        let next_cursor = if rows.len() > page_size {
            rows.truncate(page_size);
            let next = i64::from(offset) + limit.get();
            (next <= i64::from(MAX_STOREFRONT_OFFSET)).then(|| next.to_string())
        } else {
            None
        };

        let product_uuids: Vec<Uuid> = rows.iter().map(|r| r.0).collect();
        let (mut variants_by_product, mut merch_by_product) = tokio::try_join!(
            Self::load_variants_for_products(pool, store_uuid, &product_uuids),
            Self::load_merchandising(pool, store_uuid, &product_uuids, false),
        )?;

        let items = rows
            .into_iter()
            .map(
                |(
                    prod_id,
                    title,
                    subtitle,
                    handle,
                    desc,
                    status,
                    tax_class,
                    version,
                    published_at,
                    seo_title,
                    seo_description,
                )| {
                    let mut merchandising = merch_by_product.remove(&prod_id).unwrap_or_default();
                    merchandising.seo_title = seo_title;
                    merchandising.seo_description = seo_description;
                    ProductView {
                        id: ProductId::from_uuid(prod_id),
                        store_id: scope.store_id(),
                        title,
                        subtitle,
                        handle,
                        description_html: desc,
                        status,
                        tax_class,
                        variants: variants_by_product.remove(&prod_id).unwrap_or_default(),
                        version,
                        published_at,
                        merchandising,
                    }
                },
            )
            .collect();

        Ok(CursorPage { items, next_cursor })
    }

    pub async fn get_published_by_handle(
        pool: &PgPool,
        scope: StoreScopeGuard,
        handle: &str,
    ) -> Result<ProductView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type ProductDetailTuple = (
            Uuid,
            String,
            Option<String>,
            String,
            Option<String>,
            String,
            String,
            i64,
            Option<DateTime<Utc>>,
            Option<String>,
            Option<String>,
        );
        let row: Option<ProductDetailTuple> = sqlx::query_as(
            r#"
            SELECT id, title, subtitle, handle, description_html, status, tax_class, version,
                   published_at, seo_title, seo_description
              FROM products
             WHERE store_id = $1 AND handle = $2 AND status = 'active'
            "#,
        )
        .bind(store_uuid)
        .bind(handle)
        .fetch_optional(pool)
        .await?;

        let (
            prod_id,
            title,
            subtitle,
            handle,
            desc,
            status,
            tax_class,
            version,
            published_at,
            seo_title,
            seo_description,
        ) = row.ok_or_else(|| DomainError::NotFound {
            code: "PRODUCT_NOT_FOUND",
            message: format!("Published product '{handle}' not found"),
        })?;

        let prod_ids = [prod_id];
        let (variants, mut merch_map) = tokio::try_join!(
            Self::load_variants_for_product(pool, store_uuid, prod_id),
            Self::load_merchandising(pool, store_uuid, &prod_ids, true),
        )?;
        let mut merchandising = merch_map.remove(&prod_id).unwrap_or_default();
        merchandising.seo_title = seo_title;
        merchandising.seo_description = seo_description;

        Ok(ProductView {
            id: ProductId::from_uuid(prod_id),
            store_id: scope.store_id(),
            title,
            subtitle,
            handle,
            description_html: desc,
            status,
            tax_class,
            variants,
            version,
            published_at,
            merchandising,
        })
    }

    /// Public sitemap source: handles + last-modified timestamps of active products and active categories.
    pub async fn list_storefront_sitemap_entries(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<(Vec<(String, DateTime<Utc>)>, Vec<String>), DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let products: Vec<(String, DateTime<Utc>)> = sqlx::query_as(
            r#"
            SELECT handle, updated_at
              FROM products
             WHERE store_id = $1 AND status = 'active'
             ORDER BY updated_at DESC, id ASC
             LIMIT 5000
            "#,
        )
        .bind(store_uuid)
        .fetch_all(pool)
        .await?;
        let categories: Vec<(String,)> = sqlx::query_as(
            "SELECT handle FROM categories WHERE store_id = $1 AND active = true ORDER BY position ASC, id ASC LIMIT 1000",
        )
        .bind(store_uuid)
        .fetch_all(pool)
        .await?;
        Ok((products, categories.into_iter().map(|r| r.0).collect()))
    }

    /// Batch-loads storefront merchandising (media + option axes always; categories + attributes when
    /// `include_detail`). All queries are store-scoped.
    async fn load_merchandising(
        pool: &PgPool,
        store_uuid: Uuid,
        product_uuids: &[Uuid],
        include_detail: bool,
    ) -> Result<HashMap<Uuid, ProductMerchandising>, DomainError> {
        let mut out: HashMap<Uuid, ProductMerchandising> = HashMap::new();
        if product_uuids.is_empty() {
            return Ok(out);
        }

        type MediaRow = (
            Uuid,
            Uuid,
            String,
            String,
            Option<i32>,
            Option<i32>,
            i32,
            Option<Uuid>,
        );
        type OptionRow = (Uuid, String, i16, Option<Vec<String>>);
        type CatRow = (Uuid, Uuid, String, String);
        type AttrRow = (
            Uuid,
            String,
            String,
            String,
            Option<String>,
            Option<i64>,
            Option<bool>,
            Option<serde_json::Value>,
        );

        let media_fut = async {
            sqlx::query_as::<_, MediaRow>(
                r#"
                SELECT product_id, id, public_url, alt_text, width_px, height_px, position, variant_id
                  FROM product_media
                 WHERE store_id = $1 AND product_id = ANY($2)
                 ORDER BY product_id ASC, position ASC, created_at ASC, id ASC
                "#,
            )
            .bind(store_uuid)
            .bind(product_uuids)
            .fetch_all(pool)
            .await
            .map_err(DomainError::from)
        };
        let options_fut = async {
            sqlx::query_as::<_, OptionRow>(
                r#"
                SELECT po.product_id, po.name, po.position,
                       ARRAY(
                           SELECT DISTINCT vov.value
                             FROM variant_option_values vov
                             JOIN product_variants v ON v.store_id = vov.store_id AND v.id = vov.variant_id
                            WHERE vov.store_id = po.store_id AND vov.option_id = po.id AND v.active = true
                            ORDER BY vov.value
                       ) AS option_values
                  FROM product_options po
                 WHERE po.store_id = $1 AND po.product_id = ANY($2)
                 ORDER BY po.product_id ASC, po.position ASC
                "#,
            )
            .bind(store_uuid)
            .bind(product_uuids)
            .fetch_all(pool)
            .await
            .map_err(DomainError::from)
        };
        let cats_fut = async {
            if !include_detail {
                return Ok::<Vec<CatRow>, DomainError>(Vec::new());
            }
            sqlx::query_as::<_, CatRow>(
                r#"
                SELECT pc.product_id, c.id, c.handle, c.name
                  FROM product_categories pc
                  JOIN categories c ON c.store_id = pc.store_id AND c.id = pc.category_id
                 WHERE pc.store_id = $1 AND pc.product_id = ANY($2) AND c.active = true
                 ORDER BY pc.product_id ASC, pc.position ASC, c.position ASC, c.id ASC
                "#,
            )
            .bind(store_uuid)
            .bind(product_uuids)
            .fetch_all(pool)
            .await
            .map_err(DomainError::from)
        };
        let attrs_fut = async {
            if !include_detail {
                return Ok::<Vec<AttrRow>, DomainError>(Vec::new());
            }
            sqlx::query_as::<_, AttrRow>(
                r#"
                SELECT av.product_id, ad.code, ad.name, ad.value_type,
                       av.value_text, av.value_int, av.value_bool, av.value_json
                  FROM attribute_values av
                  JOIN attribute_definitions ad ON ad.store_id = av.store_id AND ad.id = av.attribute_id
                 WHERE av.store_id = $1 AND av.product_id = ANY($2)
                 ORDER BY av.product_id ASC, ad.name ASC, ad.code ASC
                "#,
            )
            .bind(store_uuid)
            .bind(product_uuids)
            .fetch_all(pool)
            .await
            .map_err(DomainError::from)
        };

        let (media, options, cats, attrs) =
            tokio::try_join!(media_fut, options_fut, cats_fut, attrs_fut)?;

        for (product_id, id, url, alt, w, h, position, variant_id) in media {
            out.entry(product_id)
                .or_default()
                .media
                .push(ProductMediaView {
                    id,
                    url,
                    alt_text: Some(alt).filter(|a| !a.trim().is_empty()),
                    width_px: w,
                    height_px: h,
                    position,
                    variant_id: variant_id.map(VariantId::from_uuid),
                });
        }
        for (product_id, name, position, values) in options {
            out.entry(product_id)
                .or_default()
                .options
                .push(ProductOptionView {
                    name,
                    position,
                    values: values.unwrap_or_default(),
                });
        }
        for (product_id, id, handle, name) in cats {
            out.entry(product_id)
                .or_default()
                .categories
                .push(ProductCategoryRef { id, handle, name });
        }
        for (product_id, code, name, value_type, vt, vi, vb, vj) in attrs {
            if let Some(value) = render_attribute_value(vt, vi, vb, vj) {
                out.entry(product_id)
                    .or_default()
                    .attributes
                    .push(ProductAttributeView {
                        code,
                        name,
                        value_type,
                        value,
                    });
            }
        }

        Ok(out)
    }

    pub async fn list_active_categories(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: PaginationLimit,
    ) -> Result<Vec<CategoryView>, DomainError> {
        type CatRow = (Uuid, Option<Uuid>, String, String, Option<String>, i32);
        let rows: Vec<CatRow> = sqlx::query_as(
            r#"
            SELECT id, parent_id, handle, name, description, position
              FROM categories
             WHERE store_id = $1 AND active = true
             ORDER BY position ASC, id ASC
             LIMIT $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(limit.get())
        .fetch_all(pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(
                |(id, parent_id, handle, name, description, position)| CategoryView {
                    id,
                    parent_id,
                    handle,
                    name,
                    description,
                    position,
                },
            )
            .collect())
    }

    async fn load_variants_for_product(
        pool: &PgPool,
        store_uuid: Uuid,
        product_uuid: Uuid,
    ) -> Result<Vec<ProductVariantView>, DomainError> {
        let mut by_product =
            Self::load_variants_for_products(pool, store_uuid, &[product_uuid]).await?;
        Ok(by_product.remove(&product_uuid).unwrap_or_default())
    }

    async fn load_variants_for_products(
        pool: &PgPool,
        store_uuid: Uuid,
        product_uuids: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<ProductVariantView>>, DomainError> {
        if product_uuids.is_empty() {
            return Ok(HashMap::new());
        }
        type VariantRowTuple = (
            Uuid,
            Uuid,
            String,
            Option<String>,
            String,
            bool,
            bool,
            bool,
            i64,
            Option<i64>,
            String,
            i64,
        );
        let rows: Vec<VariantRowTuple> = sqlx::query_as(
            r#"
            SELECT
                v.product_id,
                v.id,
                v.sku,
                v.barcode,
                v.title,
                v.requires_shipping,
                v.track_inventory,
                v.allow_backorder,
                COALESCE(p.amount_minor, 0) AS price_minor,
                p.compare_at_amount_minor,
                COALESCE(trim(p.currency), 'USD') AS currency,
                COALESCE((
                    SELECT SUM(ib.on_hand - ib.reserved - ib.allocated)
                      FROM inventory_balances ib
                     WHERE ib.store_id = v.store_id AND ib.variant_id = v.id
                ), 0)::bigint AS ats
              FROM product_variants v
              LEFT JOIN LATERAL (
                  SELECT amount_minor, compare_at_amount_minor, currency
                    FROM prices pr
                   WHERE pr.store_id = v.store_id AND pr.variant_id = v.id
                   ORDER BY pr.min_quantity ASC
                   LIMIT 1
              ) p ON true
             WHERE v.store_id = $1 AND v.product_id = ANY($2) AND v.active = true
             ORDER BY v.product_id ASC, v.position ASC, v.created_at ASC
            "#,
        )
        .bind(store_uuid)
        .bind(product_uuids)
        .fetch_all(pool)
        .await?;

        let variant_uuids: Vec<Uuid> = rows.iter().map(|r| r.1).collect();
        let option_rows: Vec<(Uuid, String, String)> = if variant_uuids.is_empty() {
            Vec::new()
        } else {
            sqlx::query_as(
                r#"
                SELECT vov.variant_id, po.name, vov.value
                  FROM variant_option_values vov
                  JOIN product_options po ON po.store_id = vov.store_id AND po.id = vov.option_id
                 WHERE vov.store_id = $1 AND vov.variant_id = ANY($2)
                "#,
            )
            .bind(store_uuid)
            .bind(&variant_uuids)
            .fetch_all(pool)
            .await?
        };
        let mut options_by_variant: HashMap<Uuid, HashMap<String, String>> = HashMap::new();
        for (variant_uuid, name, value) in option_rows {
            options_by_variant
                .entry(variant_uuid)
                .or_default()
                .insert(name, value);
        }

        let mut out: HashMap<Uuid, Vec<ProductVariantView>> =
            HashMap::with_capacity(product_uuids.len());
        for (
            product_uuid,
            id,
            sku,
            barcode,
            title,
            req_ship,
            track_inventory,
            allow_backorder,
            price_minor,
            compare_minor,
            curr_str,
            ats,
        ) in rows
        {
            let curr: CurrencyCode = curr_str.parse().unwrap_or(CurrencyCode::USD);
            let compare_at_price = match compare_minor {
                Some(c) if c > price_minor => Some(Money::new(c, curr)?),
                _ => None,
            };
            out.entry(product_uuid)
                .or_default()
                .push(ProductVariantView {
                    id: VariantId::from_uuid(id),
                    product_id: ProductId::from_uuid(product_uuid),
                    sku,
                    barcode,
                    title,
                    price: Money::new(price_minor, curr)?,
                    compare_at_price,
                    // Untracked (digital) variants are never blocked by zero physical stock; this mirrors
                    // the authoritative cart rule `track_inventory && !allow_backorder && ats < qty`.
                    available_for_sale: !track_inventory || allow_backorder || ats > 0,
                    available_quantity: ats,
                    requires_shipping: req_ship,
                    options: options_by_variant.remove(&id).unwrap_or_default(),
                    track_inventory,
                    allow_backorder,
                });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_upload_validator_enforces_mime_allowlist_and_size_bounds() {
        assert!(validate_media_upload("image/webp", 150_000).is_ok());
        assert!(validate_media_upload("text/html", 1024).is_err());
        assert!(validate_media_upload("image/svg+xml", 1024).is_err());
        assert!(validate_media_upload("image/png", 0).is_err());
        assert!(validate_media_upload("image/png", MAX_MEDIA_BYTES + 1).is_err());
    }
}
