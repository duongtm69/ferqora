//! `ferqora-cart` — Layer 3 (`L3`) shopping carts, guest cart token protection,
//! cart line mutations, coupon attachment, server-authoritative line totals via `PricingEngine`,
//! discount evaluation via `PromotionEngine`, and optimistic concurrency control.
//!
//! Ownership (`docs/02-architecture.md`):
//! - Tables: `carts`, `cart_lines`, `cart_adjustments`
//! - Allowed internal crate dependencies: `L0`, `L1`, `ferqora-catalog`, `ferqora-pricing`, `ferqora-promotion`, `ferqora-customer`

use std::{collections::BTreeSet, str::FromStr};

use chrono::Utc;
use ferqora_foundation::{
    resolve_subdivision_for_country, CartId, ChannelId, CountryCode, CurrencyCode, DomainError,
    Money, ProductKind, StoreId, SubdivisionResolution, VariantId,
};
use ferqora_identity::sha256_token_hex;
use ferqora_pricing::{PricingContext, PricingEngine};
use ferqora_promotion::{
    EvaluationLine, PgPromotionRepository, PromotionEngine, PromotionEvaluationContext,
};
use ferqora_store::{
    MarketAuditTargetContext, MarketCheckTargetItem, PgMarketAccessRepository, StoreScopeGuard,
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

const fn default_true_line() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CartLineView {
    pub id: Uuid,
    pub variant_id: VariantId,
    pub sku: String,
    pub title: String,
    pub quantity: u32,
    pub unit_price: Money,
    pub line_subtotal: Money,
    #[serde(default = "default_true_line")]
    pub requires_shipping: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_handle: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CartView {
    pub id: CartId,
    pub store_id: StoreId,
    pub currency: CurrencyCode,
    pub status: String,
    pub coupon_code: Option<String>,
    pub lines: Vec<CartLineView>,
    pub subtotal: Money,
    pub discount_total: Money,
    pub version: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_subdivision_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cart_access_token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCartDestinationInput {
    pub country_code: String,
    #[serde(default)]
    pub subdivision_code: Option<String>,
    pub expected_version: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddCartLineInput {
    pub variant_id: VariantId,
    pub quantity: u32,
    pub expected_version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCartLineInput {
    pub quantity: u32,
    pub expected_version: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyCartCouponInput {
    pub code: String,
    pub expected_version: Option<i64>,
}

pub struct PgCartRepository;

impl PgCartRepository {
    pub async fn create_cart(
        pool: &PgPool,
        scope: StoreScopeGuard,
        channel_id: Option<ChannelId>,
        currency: CurrencyCode,
        locale: &str,
    ) -> Result<CartView, DomainError> {
        Self::create_cart_with_destination(pool, scope, channel_id, currency, locale, None, None)
            .await
    }

    pub async fn create_cart_with_destination(
        pool: &PgPool,
        scope: StoreScopeGuard,
        channel_id: Option<ChannelId>,
        currency: CurrencyCode,
        locale: &str,
        destination_country_code: Option<&str>,
        destination_subdivision_code: Option<&str>,
    ) -> Result<CartView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let resolved_channel_uuid = if let Some(ch) = channel_id {
            ch.as_uuid()
        } else {
            let row: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM sales_channels WHERE store_id = $1 AND active = true ORDER BY created_at ASC LIMIT 1",
            )
            .bind(store_uuid)
            .fetch_optional(pool)
            .await?;

            row.ok_or_else(|| DomainError::NotFound {
                code: "SALES_CHANNEL_NOT_FOUND",
                message: "No active sales channel found for store".to_string(),
            })?
            .0
        };

        let (norm_country, norm_subdiv) =
            Self::normalize_destination(destination_country_code, destination_subdivision_code)?;

        let cart_id = CartId::new();
        let raw_access_token = format!(
            "ctok_{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        );
        let token_hash = sha256_token_hex(&raw_access_token);

        let mut tx = pool.begin().await?;
        let mut policy_ver_opt: Option<String> = None;

        if let Some(ref cc) = norm_country {
            let trace_id = format!("cart-create-{}", cart_id.as_uuid());
            let decision = PgMarketAccessRepository::evaluate_items_in_tx(
                &mut tx,
                scope,
                cc,
                norm_subdiv.as_deref(),
                &[],
                &BTreeSet::new(),
                false,
                &trace_id,
                Some(&MarketAuditTargetContext {
                    event_kind: "cart_check",
                    cart_id: Some(cart_id.as_uuid()),
                    checkout_session_id: None,
                    order_id: None,
                    actor_type: "customer",
                    actor_id: None,
                }),
            )
            .await?;
            if !decision.outcome.is_permitted() {
                tx.commit().await?;
                return Err(decision.into_enforcement_error());
            }
            policy_ver_opt = Some(decision.policy_version);
        }

        sqlx::query(
            r#"
            INSERT INTO carts (
                id, store_id, channel_id, currency, locale,
                status, version, access_token_sha256,
                destination_country_code, destination_subdivision_code, market_policy_version,
                expires_at
            )
            VALUES ($1, $2, $3, $4, $5, 'open', 1, $6, $7, $8, $9, now() + interval '7 days')
            "#,
        )
        .bind(cart_id.as_uuid())
        .bind(store_uuid)
        .bind(resolved_channel_uuid)
        .bind(currency.as_str())
        .bind(locale)
        .bind(token_hash)
        .bind(&norm_country)
        .bind(&norm_subdiv)
        .bind(&policy_ver_opt)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        Ok(CartView {
            id: cart_id,
            store_id: scope.store_id(),
            currency,
            status: "open".to_string(),
            coupon_code: None,
            lines: Vec::new(),
            subtotal: Money::zero(currency),
            discount_total: Money::zero(currency),
            version: 1,
            destination_country_code: norm_country,
            destination_subdivision_code: norm_subdiv,
            cart_access_token: Some(raw_access_token),
        })
    }

    fn normalize_destination(
        country_opt: Option<&str>,
        subdivision_opt: Option<&str>,
    ) -> Result<(Option<String>, Option<String>), DomainError> {
        let Some(raw_cc) = country_opt.map(str::trim).filter(|s| !s.is_empty()) else {
            if subdivision_opt
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
            {
                return Err(DomainError::Validation {
                    code: "COUNTRY_REQUIRED_FOR_SUBDIVISION",
                    message:
                        "destination country_code is required when subdivision_code is provided"
                            .to_string(),
                });
            }
            return Ok((None, None));
        };
        let cc = CountryCode::parse_canonical(raw_cc)?;
        let sub = match subdivision_opt.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw_sub) => match resolve_subdivision_for_country(cc.as_str(), raw_sub) {
                SubdivisionResolution::Canonical { code, .. } => Some(code),
                SubdivisionResolution::UserEntered { raw_value } => Some(raw_value),
                SubdivisionResolution::CountryMismatch {
                    expected_country,
                    actual_country,
                    ..
                } => {
                    return Err(DomainError::Validation {
                        code: "SUBDIVISION_COUNTRY_MISMATCH",
                        message: format!(
                            "Subdivision '{raw_sub}' belongs to country '{actual_country}', not '{expected_country}'"
                        ),
                    });
                }
            },
            None => None,
        };
        Ok((Some(cc.as_str().to_string()), sub))
    }

    pub async fn update_destination(
        pool: &PgPool,
        scope: StoreScopeGuard,
        cart_id: CartId,
        provided_cart_token: Option<&str>,
        input: &UpdateCartDestinationInput,
    ) -> Result<CartView, DomainError> {
        let (norm_country, norm_subdiv) = Self::normalize_destination(
            Some(&input.country_code),
            input.subdivision_code.as_deref(),
        )?;
        let cc = norm_country
            .as_deref()
            .ok_or_else(|| DomainError::Validation {
                code: "INVALID_COUNTRY_CODE",
                message: "country_code is required".to_string(),
            })?;

        let mut tx = pool.begin().await?;
        let (currency, new_version) = Self::lock_and_bump_open_cart(
            &mut tx,
            scope,
            cart_id,
            provided_cart_token,
            input.expected_version,
        )
        .await?;

        let item_rows: Vec<(Uuid, Uuid, bool)> = sqlx::query_as(
            r#"
            SELECT pv.product_id, cl.variant_id, pv.requires_shipping
              FROM cart_lines cl
              JOIN product_variants pv ON pv.store_id = cl.store_id AND pv.id = cl.variant_id
             WHERE cl.store_id = $1 AND cl.cart_id = $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(cart_id.as_uuid())
        .fetch_all(&mut *tx)
        .await?;

        let items: Vec<MarketCheckTargetItem> = item_rows
            .into_iter()
            .map(|(pid, vid, req_ship)| MarketCheckTargetItem {
                product_id: pid,
                variant_id: Some(vid),
                product_kind: if req_ship {
                    ProductKind::Physical
                } else {
                    ProductKind::Digital
                },
            })
            .collect();

        let trace_id = format!("cart-dest-{}-v{}", cart_id.as_uuid(), new_version);
        let decision = PgMarketAccessRepository::evaluate_items_in_tx(
            &mut tx,
            scope,
            cc,
            norm_subdiv.as_deref(),
            &items,
            &BTreeSet::new(),
            false,
            &trace_id,
            Some(&MarketAuditTargetContext {
                event_kind: "cart_check",
                cart_id: Some(cart_id.as_uuid()),
                checkout_session_id: None,
                order_id: None,
                actor_type: "customer",
                actor_id: None,
            }),
        )
        .await?;

        if !decision.outcome.is_permitted() {
            // Persist the denied audit row cleanly without mutating the cart destination
            let audit_err = decision.into_enforcement_error();
            tx.rollback().await?;
            let _ = PgMarketAccessRepository::evaluate_items(
                pool,
                scope,
                cc,
                norm_subdiv.as_deref(),
                &items,
                &BTreeSet::new(),
                false,
                &trace_id,
                Some(&MarketAuditTargetContext {
                    event_kind: "cart_check",
                    cart_id: Some(cart_id.as_uuid()),
                    checkout_session_id: None,
                    order_id: None,
                    actor_type: "customer",
                    actor_id: None,
                }),
            )
            .await;
            return Err(audit_err);
        }

        sqlx::query(
            r#"
            UPDATE carts
               SET destination_country_code = $1,
                   destination_subdivision_code = $2,
                   market_policy_version = $3,
                   updated_at = now()
             WHERE store_id = $4 AND id = $5
            "#,
        )
        .bind(cc)
        .bind(&norm_subdiv)
        .bind(&decision.policy_version)
        .bind(scope.store_id().as_uuid())
        .bind(cart_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        Self::invalidate_quoted_checkout_if_any(&mut tx, scope, cart_id).await?;
        tx.commit().await?;

        Self::build_cart_view(
            pool,
            scope,
            cart_id,
            currency,
            "open".to_string(),
            new_version,
        )
        .await
    }

    pub fn verify_guest_cart_token(
        stored_hash: Option<&str>,
        provided_token: Option<&str>,
    ) -> Result<(), DomainError> {
        if let Some(expected_hash) = stored_hash {
            let raw = provided_token.ok_or_else(|| DomainError::Forbidden {
                code: "CART_ACCESS_TOKEN_REQUIRED",
                message: "Guest cart requires X-Ferqora-Cart-Token header".to_string(),
            })?;
            let actual_hash = sha256_token_hex(raw.trim());
            if actual_hash != expected_hash {
                return Err(DomainError::Forbidden {
                    code: "INVALID_CART_ACCESS_TOKEN",
                    message: "Provided X-Ferqora-Cart-Token does not match cart ownership"
                        .to_string(),
                });
            }
        }
        Ok(())
    }

    pub async fn get_cart(
        pool: &PgPool,
        scope: StoreScopeGuard,
        cart_id: CartId,
        provided_cart_token: Option<&str>,
    ) -> Result<CartView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let row: Option<(Uuid, String, String, i64, Option<String>)> = sqlx::query_as(
            "SELECT id, trim(currency), status, version, access_token_sha256 FROM carts WHERE store_id = $1 AND id = $2",
        )
        .bind(store_uuid)
        .bind(cart_id.as_uuid())
        .fetch_optional(pool)
        .await?;

        let (_, curr_str, status, version, token_hash) =
            row.ok_or_else(|| DomainError::NotFound {
                code: "CART_NOT_FOUND",
                message: format!("Cart {cart_id} not found"),
            })?;

        Self::verify_guest_cart_token(token_hash.as_deref(), provided_cart_token)?;
        let currency = CurrencyCode::from_str(&curr_str)?;
        Self::build_cart_view(pool, scope, cart_id, currency, status, version).await
    }

    pub async fn add_or_increment_line(
        pool: &PgPool,
        scope: StoreScopeGuard,
        cart_id: CartId,
        provided_cart_token: Option<&str>,
        input: &AddCartLineInput,
    ) -> Result<CartView, DomainError> {
        if input.quantity == 0 || input.quantity > 10_000 {
            return Err(DomainError::Validation {
                code: "INVALID_LINE_QUANTITY",
                message: "Cart line quantity must be between 1 and 10000".to_string(),
            });
        }

        let mut tx = pool.begin().await?;
        let (currency, new_version) = Self::lock_and_bump_open_cart(
            &mut tx,
            scope,
            cart_id,
            provided_cart_token,
            Some(input.expected_version),
        )
        .await?;

        // Check existing quantity in cart for this variant
        let existing_line: Option<(Uuid, i32)> = sqlx::query_as(
            "SELECT id, quantity FROM cart_lines WHERE store_id = $1 AND cart_id = $2 AND variant_id = $3 FOR UPDATE",
        )
        .bind(scope.store_id().as_uuid())
        .bind(cart_id.as_uuid())
        .bind(input.variant_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;

        let target_qty = if let Some((_, cur_q)) = existing_line {
            u32::try_from(cur_q)
                .unwrap_or(0)
                .checked_add(input.quantity)
                .ok_or(DomainError::ArithmeticOverflow)?
        } else {
            input.quantity
        };

        Self::validate_sellable_variant_and_stock(
            &mut tx,
            scope,
            input.variant_id,
            currency,
            target_qty,
        )
        .await?;

        // Enforce server-side market-access policy when cart already has destination country context
        let cart_dest: Option<(Option<String>, Option<String>)> = sqlx::query_as(
            "SELECT trim(destination_country_code), destination_subdivision_code FROM carts WHERE store_id = $1 AND id = $2",
        )
        .bind(scope.store_id().as_uuid())
        .bind(cart_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((Some(dest_cc), dest_sub)) = cart_dest {
            let (prod_id, req_ship): (Uuid, bool) = sqlx::query_as(
                "SELECT product_id, requires_shipping FROM product_variants WHERE store_id = $1 AND id = $2",
            )
            .bind(scope.store_id().as_uuid())
            .bind(input.variant_id.as_uuid())
            .fetch_one(&mut *tx)
            .await?;
            let item = MarketCheckTargetItem {
                product_id: prod_id,
                variant_id: Some(input.variant_id.as_uuid()),
                product_kind: if req_ship {
                    ProductKind::Physical
                } else {
                    ProductKind::Digital
                },
            };
            let trace_id = format!("cart-add-line-{}-v{}", cart_id.as_uuid(), new_version);
            let decision = PgMarketAccessRepository::evaluate_items_in_tx(
                &mut tx,
                scope,
                &dest_cc,
                dest_sub.as_deref(),
                &[item],
                &BTreeSet::new(),
                false,
                &trace_id,
                Some(&MarketAuditTargetContext {
                    event_kind: "cart_check",
                    cart_id: Some(cart_id.as_uuid()),
                    checkout_session_id: None,
                    order_id: None,
                    actor_type: "customer",
                    actor_id: None,
                }),
            )
            .await?;
            if !decision.outcome.is_permitted() {
                tx.rollback().await?;
                return Err(decision.into_enforcement_error());
            }
        }

        if let Some((line_uuid, _)) = existing_line {
            sqlx::query(
                "UPDATE cart_lines SET quantity = $1, updated_at = now() WHERE id = $2 AND store_id = $3",
            )
            .bind(i32::try_from(target_qty).unwrap_or(1))
            .bind(line_uuid)
            .bind(scope.store_id().as_uuid())
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query(
                r#"
                INSERT INTO cart_lines (id, store_id, cart_id, variant_id, quantity)
                VALUES ($1, $2, $3, $4, $5)
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(scope.store_id().as_uuid())
            .bind(cart_id.as_uuid())
            .bind(input.variant_id.as_uuid())
            .bind(i32::try_from(target_qty).unwrap_or(1))
            .execute(&mut *tx)
            .await?;
        }

        Self::invalidate_quoted_checkout_if_any(&mut tx, scope, cart_id).await?;
        tx.commit().await?;

        Self::build_cart_view(
            pool,
            scope,
            cart_id,
            currency,
            "open".to_string(),
            new_version,
        )
        .await
    }

    pub async fn update_line_quantity(
        pool: &PgPool,
        scope: StoreScopeGuard,
        cart_id: CartId,
        line_id: Uuid,
        provided_cart_token: Option<&str>,
        input: &UpdateCartLineInput,
    ) -> Result<CartView, DomainError> {
        if input.quantity == 0 || input.quantity > 10_000 {
            return Err(DomainError::Validation {
                code: "INVALID_LINE_QUANTITY",
                message: "Cart line quantity must be between 1 and 10000".to_string(),
            });
        }

        let mut tx = pool.begin().await?;
        let (currency, new_version) = Self::lock_and_bump_open_cart(
            &mut tx,
            scope,
            cart_id,
            provided_cart_token,
            Some(input.expected_version),
        )
        .await?;

        let line_row: Option<(Uuid,)> = sqlx::query_as(
            "SELECT variant_id FROM cart_lines WHERE store_id = $1 AND cart_id = $2 AND id = $3 FOR UPDATE",
        )
        .bind(scope.store_id().as_uuid())
        .bind(cart_id.as_uuid())
        .bind(line_id)
        .fetch_optional(&mut *tx)
        .await?;

        let (var_uuid,) = line_row.ok_or_else(|| DomainError::NotFound {
            code: "CART_LINE_NOT_FOUND",
            message: format!("Cart line {line_id} not found"),
        })?;

        Self::validate_sellable_variant_and_stock(
            &mut tx,
            scope,
            VariantId::from_uuid(var_uuid),
            currency,
            input.quantity,
        )
        .await?;

        sqlx::query(
            "UPDATE cart_lines SET quantity = $1, updated_at = now() WHERE id = $2 AND store_id = $3",
        )
        .bind(i32::try_from(input.quantity).unwrap_or(1))
        .bind(line_id)
        .bind(scope.store_id().as_uuid())
        .execute(&mut *tx)
        .await?;

        Self::invalidate_quoted_checkout_if_any(&mut tx, scope, cart_id).await?;
        tx.commit().await?;

        Self::build_cart_view(
            pool,
            scope,
            cart_id,
            currency,
            "open".to_string(),
            new_version,
        )
        .await
    }

    pub async fn remove_line(
        pool: &PgPool,
        scope: StoreScopeGuard,
        cart_id: CartId,
        line_id: Uuid,
        provided_cart_token: Option<&str>,
    ) -> Result<CartView, DomainError> {
        let mut tx = pool.begin().await?;
        let (currency, new_version) =
            Self::lock_and_bump_open_cart(&mut tx, scope, cart_id, provided_cart_token, None)
                .await?;

        let del =
            sqlx::query("DELETE FROM cart_lines WHERE store_id = $1 AND cart_id = $2 AND id = $3")
                .bind(scope.store_id().as_uuid())
                .bind(cart_id.as_uuid())
                .bind(line_id)
                .execute(&mut *tx)
                .await?;

        if del.rows_affected() == 0 {
            return Err(DomainError::NotFound {
                code: "CART_LINE_NOT_FOUND",
                message: format!("Cart line {line_id} not found"),
            });
        }

        Self::invalidate_quoted_checkout_if_any(&mut tx, scope, cart_id).await?;
        tx.commit().await?;

        Self::build_cart_view(
            pool,
            scope,
            cart_id,
            currency,
            "open".to_string(),
            new_version,
        )
        .await
    }

    /// Attaches a validated coupon code to `cart_id` (`P3-03-05`), invalidating any quoted checkout session
    /// and recomputing cart adjustments via `PromotionEngine::evaluate`.
    pub async fn apply_coupon(
        pool: &PgPool,
        scope: StoreScopeGuard,
        cart_id: CartId,
        provided_cart_token: Option<&str>,
        input: &ApplyCartCouponInput,
    ) -> Result<CartView, DomainError> {
        let mut tx = pool.begin().await?;
        let (currency, new_version) = Self::lock_and_bump_open_cart(
            &mut tx,
            scope,
            cart_id,
            provided_cart_token,
            input.expected_version,
        )
        .await?;

        let (customer_id,): (Option<Uuid>,) =
            sqlx::query_as("SELECT customer_id FROM carts WHERE store_id = $1 AND id = $2")
                .bind(scope.store_id().as_uuid())
                .bind(cart_id.as_uuid())
                .fetch_one(&mut *tx)
                .await?;

        let coupon = PgPromotionRepository::validate_coupon_for_cart_in_tx(
            &mut tx,
            scope,
            &input.code,
            currency,
            customer_id,
            Utc::now(),
        )
        .await?;

        sqlx::query(
            "UPDATE carts SET coupon_code_id = $1, updated_at = now() WHERE store_id = $2 AND id = $3",
        )
        .bind(coupon.id)
        .bind(scope.store_id().as_uuid())
        .bind(cart_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        Self::invalidate_quoted_checkout_if_any(&mut tx, scope, cart_id).await?;
        tx.commit().await?;

        Self::build_cart_view(
            pool,
            scope,
            cart_id,
            currency,
            "open".to_string(),
            new_version,
        )
        .await
    }

    /// Removes any attached coupon code from `cart_id` (`P3-03-05`), clearing coupon adjustments
    /// and invalidating any quoted checkout session.
    pub async fn remove_coupon(
        pool: &PgPool,
        scope: StoreScopeGuard,
        cart_id: CartId,
        provided_cart_token: Option<&str>,
    ) -> Result<CartView, DomainError> {
        let mut tx = pool.begin().await?;
        let (currency, new_version) =
            Self::lock_and_bump_open_cart(&mut tx, scope, cart_id, provided_cart_token, None)
                .await?;

        sqlx::query(
            "UPDATE carts SET coupon_code_id = NULL, updated_at = now() WHERE store_id = $1 AND id = $2",
        )
        .bind(scope.store_id().as_uuid())
        .bind(cart_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM cart_adjustments WHERE store_id = $1 AND cart_id = $2")
            .bind(scope.store_id().as_uuid())
            .bind(cart_id.as_uuid())
            .execute(&mut *tx)
            .await?;

        Self::invalidate_quoted_checkout_if_any(&mut tx, scope, cart_id).await?;
        tx.commit().await?;

        Self::build_cart_view(
            pool,
            scope,
            cart_id,
            currency,
            "open".to_string(),
            new_version,
        )
        .await
    }

    async fn lock_and_bump_open_cart(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        cart_id: CartId,
        provided_cart_token: Option<&str>,
        expected_version: Option<i64>,
    ) -> Result<(CurrencyCode, i64), DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let row: Option<(String, String, i64, Option<String>)> = sqlx::query_as(
            "SELECT trim(currency), status, version, access_token_sha256 FROM carts WHERE store_id = $1 AND id = $2 FOR UPDATE",
        )
        .bind(store_uuid)
        .bind(cart_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (curr_str, status, cur_version, token_hash) =
            row.ok_or_else(|| DomainError::NotFound {
                code: "CART_NOT_FOUND",
                message: format!("Cart {cart_id} not found"),
            })?;

        Self::verify_guest_cart_token(token_hash.as_deref(), provided_cart_token)?;

        if status != "open" {
            return Err(DomainError::Conflict {
                code: "CART_NOT_OPEN",
                message: format!("Cart {cart_id} is in '{status}' status and cannot be modified"),
            });
        }

        if let Some(exp) = expected_version {
            if cur_version != exp {
                return Err(DomainError::Conflict {
                    code: "CART_VERSION_CONFLICT",
                    message: format!(
                        "Cart version conflict: expected {exp}, current is {cur_version}"
                    ),
                });
            }
        }

        let new_version = cur_version + 1;
        sqlx::query(
            "UPDATE carts SET version = $1, updated_at = now() WHERE store_id = $2 AND id = $3",
        )
        .bind(new_version)
        .bind(store_uuid)
        .bind(cart_id.as_uuid())
        .execute(&mut **tx)
        .await?;

        Ok((CurrencyCode::from_str(&curr_str)?, new_version))
    }

    async fn validate_sellable_variant_and_stock(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        variant_id: VariantId,
        currency: CurrencyCode,
        requested_qty: u32,
    ) -> Result<(), DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type VarCheckTuple = (String, bool, bool, bool, i64);
        let row: Option<VarCheckTuple> = sqlx::query_as(
            r#"
            SELECT
                p.status AS product_status,
                pv.active AS variant_active,
                pv.track_inventory,
                pv.allow_backorder,
                COALESCE((
                    SELECT SUM(ib.on_hand - ib.reserved - ib.allocated)
                      FROM inventory_balances ib
                     WHERE ib.store_id = pv.store_id AND ib.variant_id = pv.id
                ), 0)::bigint AS ats
              FROM product_variants pv
              JOIN products p ON p.store_id = pv.store_id AND p.id = pv.product_id
             WHERE pv.store_id = $1 AND pv.id = $2
            "#,
        )
        .bind(store_uuid)
        .bind(variant_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (prod_status, var_active, track_inventory, allow_backorder, ats) =
            row.ok_or_else(|| DomainError::NotFound {
                code: "VARIANT_NOT_FOUND",
                message: format!("Variant {variant_id} not found in store scope"),
            })?;

        if prod_status != "active" || !var_active {
            return Err(DomainError::Validation {
                code: "VARIANT_NOT_PUBLISHED",
                message: format!("Variant {variant_id} is not published for sale"),
            });
        }

        // Resolve price via PricingEngine (respects active price lists, schedule windows, and quantity breaks)
        let pricing_ctx = PricingContext {
            store_id: store_uuid,
            variant_id,
            currency,
            sales_channel_id: None,
            customer_group_id: None,
            quantity: requested_qty,
            at: Utc::now(),
        };
        if PricingEngine::resolve_in_tx(tx, &pricing_ctx)
            .await
            .is_err()
        {
            return Err(DomainError::Validation {
                code: "VARIANT_PRICE_MISSING_FOR_CURRENCY",
                message: format!(
                    "Variant {variant_id} has no active price in currency {}",
                    currency.as_str()
                ),
            });
        }

        if track_inventory && !allow_backorder && ats < i64::from(requested_qty) {
            return Err(DomainError::Conflict {
                code: "INSUFFICIENT_STOCK",
                message: format!(
                    "Insufficient stock for variant {variant_id}: requested {requested_qty}, available {ats}"
                ),
            });
        }

        Ok(())
    }

    async fn invalidate_quoted_checkout_if_any(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        cart_id: CartId,
    ) -> Result<(), DomainError> {
        sqlx::query(
            r#"
            UPDATE checkout_sessions
               SET status = 'open',
                   quote_fingerprint = NULL,
                   version = version + 1,
                   updated_at = now()
             WHERE store_id = $1 AND cart_id = $2 AND status = 'quoted'
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(cart_id.as_uuid())
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    async fn build_cart_view(
        pool: &PgPool,
        scope: StoreScopeGuard,
        cart_id: CartId,
        currency: CurrencyCode,
        status: String,
        version: i64,
    ) -> Result<CartView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let now = Utc::now();

        type CartMetaTuple = (
            Uuid,
            Option<Uuid>,
            Option<Uuid>,
            Option<String>,
            Option<String>,
        );
        let (channel_id, customer_id, coupon_code_id, destination_country_code, destination_subdivision_code): CartMetaTuple =
            sqlx::query_as(
                "SELECT channel_id, customer_id, coupon_code_id, trim(destination_country_code), destination_subdivision_code FROM carts WHERE store_id = $1 AND id = $2",
            )
            .bind(store_uuid)
            .bind(cart_id.as_uuid())
            .fetch_one(pool)
            .await?;

        let coupon_code_str: Option<String> = if let Some(cid) = coupon_code_id {
            let row: Option<(String,)> =
                sqlx::query_as("SELECT code FROM coupon_codes WHERE store_id = $1 AND id = $2")
                    .bind(store_uuid)
                    .bind(cid)
                    .fetch_optional(pool)
                    .await?;
            row.map(|r| r.0)
        } else {
            None
        };

        type CartLineRow = (Uuid, Uuid, Uuid, String, String, i32, bool, String);
        let line_rows: Vec<CartLineRow> = sqlx::query_as(
            r#"
            SELECT
                cl.id,
                cl.variant_id,
                pv.product_id,
                pv.sku,
                pv.title,
                cl.quantity,
                pv.requires_shipping,
                p.handle
              FROM cart_lines cl
              JOIN product_variants pv ON pv.store_id = cl.store_id AND pv.id = cl.variant_id
              JOIN products p ON p.store_id = pv.store_id AND p.id = pv.product_id
             WHERE cl.store_id = $1 AND cl.cart_id = $2
             ORDER BY cl.created_at ASC
            "#,
        )
        .bind(store_uuid)
        .bind(cart_id.as_uuid())
        .fetch_all(pool)
        .await?;

        let mut lines = Vec::with_capacity(line_rows.len());
        let mut eval_lines = Vec::with_capacity(line_rows.len());
        let mut subtotal = Money::zero(currency);

        for (
            line_id,
            var_uuid,
            prod_uuid,
            sku,
            title,
            qty_i32,
            requires_shipping,
            product_handle,
        ) in line_rows
        {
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
            let resolved = PricingEngine::resolve_detailed(pool, &pricing_ctx).await?;
            let unit_price = resolved.unit_price;
            let line_subtotal = resolved.line_subtotal;
            subtotal = subtotal.checked_add(line_subtotal)?;

            let cat_rows: Vec<(Uuid,)> = sqlx::query_as(
                "SELECT category_id FROM product_categories WHERE store_id = $1 AND product_id = $2",
            )
            .bind(store_uuid)
            .bind(prod_uuid)
            .fetch_all(pool)
            .await?;
            let category_ids = cat_rows.into_iter().map(|r| r.0).collect();

            eval_lines.push(EvaluationLine {
                variant_id,
                product_id: Some(prod_uuid),
                category_ids,
                quantity: qty,
                unit_price,
            });

            lines.push(CartLineView {
                id: line_id,
                variant_id,
                sku,
                title,
                quantity: qty,
                unit_price,
                line_subtotal,
                requires_shipping,
                product_handle: Some(product_handle),
            });
        }

        let mut discount_total = Money::zero(currency);
        if !eval_lines.is_empty() {
            let mut tx = pool.begin().await?;
            let candidates = PgPromotionRepository::load_evaluation_candidates_in_tx(
                &mut tx,
                scope,
                currency,
                coupon_code_id,
                customer_id,
                None,
            )
            .await?;

            let eval_ctx = PromotionEvaluationContext {
                store_id: store_uuid,
                currency,
                customer_id,
                customer_email: None,
                customer_group_ids: Vec::new(),
                is_first_order: true,
                applied_coupon_codes: coupon_code_str.iter().cloned().collect(),
                cart_total: subtotal,
                shipping_amount: Money::zero(currency),
                lines: eval_lines,
                at: now,
            };

            let eval_res = PromotionEngine::evaluate(&candidates, &eval_ctx)?;
            discount_total = eval_res.total_discount;

            sqlx::query("DELETE FROM cart_adjustments WHERE store_id = $1 AND cart_id = $2")
                .bind(store_uuid)
                .bind(cart_id.as_uuid())
                .execute(&mut *tx)
                .await?;

            for disc in &eval_res.applied_discounts {
                sqlx::query(
                    r#"
                    INSERT INTO cart_adjustments (
                        store_id, cart_id, promotion_id, code_snapshot, description, amount_minor
                    ) VALUES ($1, $2, $3, $4, $5, $6)
                    "#,
                )
                .bind(store_uuid)
                .bind(cart_id.as_uuid())
                .bind(disc.promotion_id)
                .bind(disc.coupon_code.as_deref().or(Some(&disc.promotion_code)))
                .bind(&disc.promotion_name)
                .bind(disc.amount.amount_minor())
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
        }

        Ok(CartView {
            id: cart_id,
            store_id: scope.store_id(),
            currency,
            status,
            coupon_code: coupon_code_str,
            lines,
            subtotal,
            discount_total,
            version,
            destination_country_code,
            destination_subdivision_code,
            cart_access_token: None,
        })
    }
}
