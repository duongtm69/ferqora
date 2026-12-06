//! `ferqora-store` — Layer 1 (`L1`) store, channel, domain, and onboarding context.
//!
//! Ownership (`docs/02-architecture.md`):
//! - Tables: `stores`, `sales_channels`, `storefront_domains`, `store_settings`, `locales`
//! - Allowed internal crate dependencies: `ferqora-foundation`, `ferqora-observability`

pub mod localization_repo;
pub mod market_access_repo;

pub use localization_repo::{
    PgStoreLocalizationRepository, StoreLocalizationSettingsView,
    UpsertStoreLocalizationSettingsInput,
};
pub use market_access_repo::{
    MarketAccessAuditView, MarketAuditTargetContext, MarketCheckTargetItem,
    PgMarketAccessRepository, PlatformCountryReadinessItemView, PlatformReadinessSummaryView,
    UpsertMerchantMarketPolicyInput, UpsertProductMarketRestrictionInput,
};

use std::str::FromStr;

use ferqora_foundation::{ChannelId, CurrencyCode, DomainError, RequestId, StoreId, UserId};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreStatus {
    Onboarding,
    Active,
    Maintenance,
    Suspended,
}

impl StoreStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Onboarding => "onboarding",
            Self::Active => "active",
            Self::Maintenance => "maintenance",
            Self::Suspended => "suspended",
        }
    }
}

impl FromStr for StoreStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "onboarding" => Ok(Self::Onboarding),
            "active" => Ok(Self::Active),
            "maintenance" => Ok(Self::Maintenance),
            "suspended" => Ok(Self::Suspended),
            other => Err(DomainError::Validation {
                code: "INVALID_STORE_STATUS",
                message: format!("Invalid store status: {other}"),
            }),
        }
    }
}

/// Enforces store-level tenant isolation at the service & repository boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreScopeGuard {
    store_id: StoreId,
}

impl StoreScopeGuard {
    #[must_use]
    pub const fn new(store_id: StoreId) -> Self {
        Self { store_id }
    }

    #[must_use]
    pub const fn store_id(self) -> StoreId {
        self.store_id
    }

    pub fn assert_matches(self, resource_store_id: StoreId) -> Result<(), DomainError> {
        if self.store_id != resource_store_id {
            return Err(DomainError::Forbidden {
                code: "CROSS_STORE_ACCESS_DENIED",
                message: "Resource does not belong to the authenticated store scope".to_string(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OnboardingChecklist {
    pub store_profile_complete: bool,
    pub location_configured: bool,
    pub tax_configured: bool,
    pub shipping_configured: bool,
    pub payment_configured: bool,
    pub first_product_published: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreAdminView {
    pub id: StoreId,
    pub slug: String,
    pub name: String,
    pub default_currency: CurrencyCode,
    pub default_locale: String,
    pub timezone: String,
    pub tax_inclusive_pricing: bool,
    pub status: StoreStatus,
    pub onboarding_checklist: OnboardingChecklist,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SalesChannel {
    pub id: ChannelId,
    pub store_id: StoreId,
    pub code: String,
    pub name: String,
    pub default_currency: CurrencyCode,
    pub active: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct UpdateStoreSettingsInput {
    pub name: Option<String>,
    pub legal_name: Option<String>,
    pub default_currency: Option<String>,
    pub default_locale: Option<String>,
    pub timezone: Option<String>,
    pub tax_inclusive_pricing: Option<bool>,
    pub status: Option<String>,
}

fn validate_locale_code(locale: &str) -> Result<(), DomainError> {
    let bytes = locale.as_bytes();
    let valid = match bytes.len() {
        2 => bytes[0].is_ascii_lowercase() && bytes[1].is_ascii_lowercase(),
        5 => {
            bytes[0].is_ascii_lowercase()
                && bytes[1].is_ascii_lowercase()
                && bytes[2] == b'-'
                && bytes[3].is_ascii_uppercase()
                && bytes[4].is_ascii_uppercase()
        }
        _ => false,
    };
    if !valid {
        return Err(DomainError::Validation {
            code: "INVALID_LOCALE",
            message: format!(
                "default_locale '{locale}' must match ^[a-z]{{2}}(-[A-Z]{{2}})?$ (e.g. en-US)"
            ),
        });
    }
    Ok(())
}

pub struct PgStoreRepository;

impl PgStoreRepository {
    pub async fn create_store_with_default_channel(
        pool: &PgPool,
        slug: &str,
        name: &str,
        currency: CurrencyCode,
    ) -> Result<(StoreId, ChannelId), DomainError> {
        let mut tx = pool.begin().await?;
        let store_id = StoreId::new();
        let channel_id = ChannelId::new();

        sqlx::query(
            r#"
            INSERT INTO stores (id, slug, name, default_currency, default_locale, timezone, status)
            VALUES ($1, $2, $3, $4, 'en-US', 'UTC', 'active')
            "#,
        )
        .bind(store_id.as_uuid())
        .bind(slug)
        .bind(name)
        .bind(currency.as_str())
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO sales_channels (id, store_id, code, name, channel_type, default_currency, active)
            VALUES ($1, $2, 'web', 'Web Storefront', 'web_storefront', $3, true)
            "#,
        )
        .bind(channel_id.as_uuid())
        .bind(store_id.as_uuid())
        .bind(currency.as_str())
        .execute(&mut *tx)
        .await?;

        // Seed default warehouse location, price list, US/VN tax zones, and US/VN shipping zones
        let loc_id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO inventory_locations (id, store_id, code, name, country_code, priority, active)
            VALUES ($1, $2, 'default-wh', 'Primary Warehouse', 'US', 0, true)
            "#,
        )
        .bind(loc_id)
        .bind(store_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO price_lists (id, store_id, channel_id, code, name, is_default, active)
            VALUES ($1, $2, $3, 'default', 'Default Price List', true, true)
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_id.as_uuid())
        .bind(channel_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        let ship_zone_id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO shipping_zones (id, store_id, name, country_codes, active)
            VALUES ($1, $2, 'Supported Launch Zone', ARRAY['US','VN']::char(2)[], true)
            "#,
        )
        .bind(ship_zone_id)
        .bind(store_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        let ship_method_id = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO shipping_methods (id, store_id, zone_id, code, name, carrier_code, estimated_days_min, estimated_days_max, tax_class, active)
            VALUES ($1, $2, $3, 'standard', 'Standard Tracked Shipping', 'UPS', 2, 5, 'standard', true)
            "#,
        )
        .bind(ship_method_id)
        .bind(store_id.as_uuid())
        .bind(ship_zone_id)
        .execute(&mut *tx)
        .await?;

        let default_ship_minor: i64 = match currency.minor_units() {
            0 => 30_000,
            _ => 1_000,
        };
        sqlx::query(
            r#"
            INSERT INTO shipping_rates (store_id, method_id, currency, rate_type, amount_minor)
            VALUES ($1, $2, $3, 'flat', $4)
            "#,
        )
        .bind(store_id.as_uuid())
        .bind(ship_method_id)
        .bind(currency.as_str())
        .bind(default_ship_minor)
        .execute(&mut *tx)
        .await?;

        let tax_zone_us = Uuid::new_v4();
        sqlx::query(
            r#"
            INSERT INTO tax_zones (id, store_id, name, country_code, tax_regime, active)
            VALUES ($1, $2, 'United States Sales Tax', 'US', 'sales_tax', true)
            "#,
        )
        .bind(tax_zone_us)
        .bind(store_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO tax_rules (store_id, tax_zone_id, name, tax_class, rate_bps, priority, active)
            VALUES
              ($1, $2, 'US Standard Sales Tax (8.88%)', 'standard', 888, 1, true),
              ($1, $2, 'US Reduced Tax (4.00%)', 'reduced', 400, 1, true),
              ($1, $2, 'US Zero/Exempt Tax', 'zero', 0, 1, true),
              ($1, $2, 'US Exempt Tax', 'exempt', 0, 1, true)
            "#,
        )
        .bind(store_id.as_uuid())
        .bind(tax_zone_us)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok((store_id, channel_id))
    }

    pub async fn get_admin_view(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<StoreAdminView, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type StoreRowTuple = (Uuid, String, String, String, String, String, bool, String);
        let row: Option<StoreRowTuple> = sqlx::query_as(
            r#"
                SELECT id, slug, name, trim(default_currency), default_locale,
                       timezone, tax_inclusive_pricing, status
                  FROM stores
                 WHERE id = $1
                "#,
        )
        .bind(store_uuid)
        .fetch_optional(pool)
        .await?;

        let (id, slug, name, curr_str, default_locale, timezone, tax_inc, status_str) = row
            .ok_or_else(|| DomainError::NotFound {
                code: "STORE_NOT_FOUND",
                message: format!("Store {store_uuid} not found"),
            })?;

        let (loc_ok, tax_ok, ship_ok, prod_ok): (bool, bool, bool, bool) = sqlx::query_as(
            r#"
            SELECT
                EXISTS (SELECT 1 FROM inventory_locations WHERE store_id = $1 AND active = true),
                EXISTS (SELECT 1 FROM tax_rules WHERE store_id = $1 AND active = true),
                EXISTS (SELECT 1 FROM shipping_methods WHERE store_id = $1 AND active = true),
                EXISTS (SELECT 1 FROM products WHERE store_id = $1 AND status = 'active')
            "#,
        )
        .bind(store_uuid)
        .fetch_one(pool)
        .await?;

        let (pay_ok,): (bool,) = sqlx::query_as(
            r#"
            SELECT EXISTS (
                SELECT 1 FROM store_settings
                 WHERE store_id = $1 AND namespace = 'payments' AND key = 'provider_configured'
            )
            "#,
        )
        .bind(store_uuid)
        .fetch_one(pool)
        .await?;

        Ok(StoreAdminView {
            id: StoreId::from_uuid(id),
            slug,
            name: name.clone(),
            default_currency: CurrencyCode::from_str(&curr_str)?,
            default_locale,
            timezone,
            tax_inclusive_pricing: tax_inc,
            status: StoreStatus::from_str(&status_str)?,
            onboarding_checklist: OnboardingChecklist {
                store_profile_complete: !name.trim().is_empty(),
                location_configured: loc_ok,
                tax_configured: tax_ok,
                shipping_configured: ship_ok,
                payment_configured: pay_ok,
                first_product_published: prod_ok,
            },
        })
    }

    pub async fn update_store_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &UpdateStoreSettingsInput,
    ) -> Result<(), DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        type StoreLockTuple = (String, Option<String>, String, String, String, bool, String);
        let row: Option<StoreLockTuple> = sqlx::query_as(
            r#"
            SELECT name, legal_name, trim(default_currency), default_locale,
                   timezone, tax_inclusive_pricing, status
              FROM stores
             WHERE id = $1
             FOR UPDATE
            "#,
        )
        .bind(store_uuid)
        .fetch_optional(&mut **tx)
        .await?;

        let (cur_name, cur_legal_name, cur_currency, cur_locale, cur_tz, cur_tax_inc, cur_status) =
            row.ok_or_else(|| DomainError::NotFound {
                code: "STORE_NOT_FOUND",
                message: format!("Store {store_uuid} not found"),
            })?;

        let new_name = match &input.name {
            Some(n) => {
                let t = n.trim();
                if t.is_empty() || t.len() > 160 {
                    return Err(DomainError::Validation {
                        code: "INVALID_STORE_NAME",
                        message: "Store name must be between 1 and 160 characters".to_string(),
                    });
                }
                t.to_string()
            }
            None => cur_name,
        };

        let new_legal_name = match &input.legal_name {
            Some(l) => {
                let t = l.trim();
                if t.len() > 240 {
                    return Err(DomainError::Validation {
                        code: "INVALID_LEGAL_NAME",
                        message: "legal_name must be <= 240 characters".to_string(),
                    });
                }
                if t.is_empty() {
                    None
                } else {
                    Some(t.to_string())
                }
            }
            None => cur_legal_name,
        };

        let new_currency = match &input.default_currency {
            Some(c) => CurrencyCode::from_str(c)?.as_str().to_string(),
            None => cur_currency,
        };

        let new_locale = match &input.default_locale {
            Some(loc) => {
                let t = loc.trim();
                validate_locale_code(t)?;
                t.to_string()
            }
            None => cur_locale,
        };

        let new_tz = match &input.timezone {
            Some(tz) => {
                let t = tz.trim();
                if t.is_empty() || t.len() > 64 {
                    return Err(DomainError::Validation {
                        code: "INVALID_TIMEZONE",
                        message: "timezone must be between 1 and 64 characters".to_string(),
                    });
                }
                t.to_string()
            }
            None => cur_tz,
        };

        let new_tax_inc = input.tax_inclusive_pricing.unwrap_or(cur_tax_inc);

        let new_status = match &input.status {
            Some(st) => StoreStatus::from_str(st.trim())?.as_str().to_string(),
            None => cur_status,
        };

        sqlx::query(
            r#"
            UPDATE stores
               SET name = $1,
                   legal_name = $2,
                   default_currency = $3,
                   default_locale = $4,
                   timezone = $5,
                   tax_inclusive_pricing = $6,
                   status = $7,
                   updated_at = now()
             WHERE id = $8
            "#,
        )
        .bind(&new_name)
        .bind(&new_legal_name)
        .bind(&new_currency)
        .bind(&new_locale)
        .bind(&new_tz)
        .bind(new_tax_inc)
        .bind(&new_status)
        .bind(store_uuid)
        .execute(&mut **tx)
        .await?;

        PgAuditRepository::record_in_tx(
            tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "store.updated".to_string(),
                target_type: "store".to_string(),
                target_id: scope.store_id().to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "name": new_name,
                    "default_currency": new_currency,
                    "default_locale": new_locale,
                    "timezone": new_tz,
                    "tax_inclusive_pricing": new_tax_inc,
                    "status": new_status
                }),
            },
        )
        .await?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_scope_guard_blocks_cross_store_access() {
        let store_a = StoreId::new();
        let store_b = StoreId::new();
        let guard = StoreScopeGuard::new(store_a);
        assert!(guard.assert_matches(store_a).is_ok());
        assert!(matches!(
            guard.assert_matches(store_b),
            Err(DomainError::Forbidden {
                code: "CROSS_STORE_ACCESS_DENIED",
                ..
            })
        ));
    }
}
