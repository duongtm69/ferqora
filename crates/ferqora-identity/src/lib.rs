//! `ferqora-identity` — Layer 1 (`L1`) authentication, TOTP MFA, step-up MFA, RBAC,
//! initial admin bootstrap, and scoped API keys.
//!
//! Ownership (`docs/02-architecture.md` & `docs/11-permissions-and-isolation.md`):
//! - Tables: `users`, `sessions`, `roles`, `role_permissions`, `staff_memberships`,
//!   `mfa_factors`, `mfa_recovery_codes`, `admin_auth_challenges`, `platform_bootstrap_state`, `api_keys`
//! - Allowed internal crate dependencies: `ferqora-foundation`, `ferqora-observability`, `ferqora-store`

use std::{collections::HashSet, str::FromStr};

use chrono::{DateTime, Duration, Utc};
use ferqora_foundation::{
    ChannelId, CurrencyCode, DomainError, MigrationRunner, RequestId, SessionId, StoreId, UserId,
    LATEST_SCHEMA_VERSION,
};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::{PgStoreRepository, StoreScopeGuard};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use subtle::ConstantTimeEq;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;
type HmacSha1 = Hmac<Sha1>;

pub mod enterprise_sso;
pub use enterprise_sso::*;

/// All permission scopes defined in `docs/11-permissions-and-isolation.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PermissionScope {
    StoreRead,
    StoreManage,
    StaffManage,
    CatalogRead,
    CatalogWrite,
    PricingWrite,
    InventoryRead,
    InventoryWrite,
    OrdersRead,
    OrdersWrite,
    FulfillmentsWrite,
    ReturnsWrite,
    RefundsApprove,
    PromotionsWrite,
    CustomersRead,
    CustomersManage,
    ThemesWrite,
    AppsManage,
    PaymentsManage,
    AuditRead,
    WebhooksRead,
    WebhooksWrite,
}

impl PermissionScope {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreRead => "store.read",
            Self::StoreManage => "store.manage",
            Self::StaffManage => "staff.manage",
            Self::CatalogRead => "catalog.read",
            Self::CatalogWrite => "catalog.write",
            Self::PricingWrite => "pricing.write",
            Self::InventoryRead => "inventory.read",
            Self::InventoryWrite => "inventory.write",
            Self::OrdersRead => "orders.read",
            Self::OrdersWrite => "orders.write",
            Self::FulfillmentsWrite => "fulfillments.write",
            Self::ReturnsWrite => "returns.write",
            Self::RefundsApprove => "refunds.approve",
            Self::PromotionsWrite => "promotions.write",
            Self::CustomersRead => "customers.read",
            Self::CustomersManage => "customers.manage",
            Self::ThemesWrite => "themes.write",
            Self::AppsManage => "apps.manage",
            Self::PaymentsManage => "payments.manage",
            Self::AuditRead => "audit.read",
            Self::WebhooksRead => "webhooks.read",
            Self::WebhooksWrite => "webhooks.write",
        }
    }

    /// Returns `true` if this scope requires an active 15-minute MFA step-up window (`docs/11-permissions-and-isolation.md` §1.1).
    #[must_use]
    pub const fn requires_step_up_mfa(self) -> bool {
        matches!(
            self,
            Self::StoreManage
                | Self::StaffManage
                | Self::RefundsApprove
                | Self::CustomersManage
                | Self::AppsManage
                | Self::PaymentsManage
        )
    }

    /// Returns `true` if this scope may be granted to an out-of-process extension app (`docs/11-permissions-and-isolation.md` §2).
    #[must_use]
    pub const fn allowed_for_extension_app(self) -> bool {
        matches!(
            self,
            Self::CatalogRead
                | Self::CatalogWrite
                | Self::InventoryRead
                | Self::InventoryWrite
                | Self::OrdersRead
                | Self::FulfillmentsWrite
                | Self::CustomersRead
                | Self::WebhooksRead
                | Self::WebhooksWrite
        )
    }
}

impl FromStr for PermissionScope {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "store.read" => Ok(Self::StoreRead),
            "store.manage" => Ok(Self::StoreManage),
            "staff.manage" => Ok(Self::StaffManage),
            "catalog.read" => Ok(Self::CatalogRead),
            "catalog.write" => Ok(Self::CatalogWrite),
            "pricing.write" => Ok(Self::PricingWrite),
            "inventory.read" => Ok(Self::InventoryRead),
            "inventory.write" => Ok(Self::InventoryWrite),
            "orders.read" => Ok(Self::OrdersRead),
            "orders.write" => Ok(Self::OrdersWrite),
            "fulfillments.write" => Ok(Self::FulfillmentsWrite),
            "returns.write" => Ok(Self::ReturnsWrite),
            "refunds.approve" => Ok(Self::RefundsApprove),
            "promotions.write" => Ok(Self::PromotionsWrite),
            "customers.read" => Ok(Self::CustomersRead),
            "customers.manage" => Ok(Self::CustomersManage),
            "themes.write" => Ok(Self::ThemesWrite),
            "apps.manage" => Ok(Self::AppsManage),
            "payments.manage" => Ok(Self::PaymentsManage),
            "audit.read" => Ok(Self::AuditRead),
            "webhooks.read" => Ok(Self::WebhooksRead),
            "webhooks.write" => Ok(Self::WebhooksWrite),
            other => Err(DomainError::Validation {
                code: "UNKNOWN_PERMISSION_SCOPE",
                message: format!("Unknown permission scope: {other}"),
            }),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SystemRole {
    Owner,
    StoreAdmin,
    CatalogManager,
    OrderFulfillmentStaff,
    FinanceAuditor,
    SupportAgent,
}

impl SystemRole {
    #[must_use]
    pub fn default_permissions(self) -> HashSet<PermissionScope> {
        use PermissionScope::*;
        match self {
            Self::Owner => [
                StoreRead,
                StoreManage,
                StaffManage,
                CatalogRead,
                CatalogWrite,
                PricingWrite,
                InventoryRead,
                InventoryWrite,
                OrdersRead,
                OrdersWrite,
                FulfillmentsWrite,
                ReturnsWrite,
                RefundsApprove,
                PromotionsWrite,
                CustomersRead,
                CustomersManage,
                ThemesWrite,
                AppsManage,
                PaymentsManage,
                AuditRead,
                WebhooksRead,
                WebhooksWrite,
            ]
            .into_iter()
            .collect(),
            Self::StoreAdmin => [
                StoreRead,
                StaffManage,
                CatalogRead,
                CatalogWrite,
                PricingWrite,
                InventoryRead,
                InventoryWrite,
                OrdersRead,
                OrdersWrite,
                FulfillmentsWrite,
                ReturnsWrite,
                RefundsApprove,
                PromotionsWrite,
                CustomersRead,
                CustomersManage,
                ThemesWrite,
                AppsManage,
                AuditRead,
                WebhooksRead,
                WebhooksWrite,
            ]
            .into_iter()
            .collect(),
            Self::CatalogManager => [
                StoreRead,
                CatalogRead,
                CatalogWrite,
                PricingWrite,
                InventoryRead,
                InventoryWrite,
                PromotionsWrite,
                ThemesWrite,
            ]
            .into_iter()
            .collect(),
            Self::OrderFulfillmentStaff => [
                StoreRead,
                CatalogRead,
                InventoryRead,
                InventoryWrite,
                OrdersRead,
                OrdersWrite,
                FulfillmentsWrite,
                ReturnsWrite,
            ]
            .into_iter()
            .collect(),
            Self::FinanceAuditor => [
                StoreRead,
                CatalogRead,
                InventoryRead,
                OrdersRead,
                RefundsApprove,
                CustomersRead,
                AuditRead,
            ]
            .into_iter()
            .collect(),
            Self::SupportAgent => [
                StoreRead,
                CatalogRead,
                InventoryRead,
                OrdersRead,
                OrdersWrite,
                ReturnsWrite,
                CustomersRead,
            ]
            .into_iter()
            .collect(),
        }
    }
}

#[derive(Debug, Clone)]
pub enum PrincipalContext {
    StorefrontPublic {
        store_id: StoreId,
        key_id: Uuid,
    },
    StaffSession {
        session_id: SessionId,
        user_id: UserId,
        store_id: StoreId,
        mfa_verified: bool,
        step_up_verified_until: Option<DateTime<Utc>>,
        permissions: HashSet<PermissionScope>,
    },
    IntegrationApp {
        app_or_key_id: Uuid,
        store_id: StoreId,
        permissions: HashSet<PermissionScope>,
    },
}

impl PrincipalContext {
    #[must_use]
    pub const fn store_id(&self) -> StoreId {
        match self {
            Self::StorefrontPublic { store_id, .. }
            | Self::StaffSession { store_id, .. }
            | Self::IntegrationApp { store_id, .. } => *store_id,
        }
    }

    #[must_use]
    pub const fn store_scope(&self) -> StoreScopeGuard {
        StoreScopeGuard::new(self.store_id())
    }
}

/// Deny-by-default RBAC & Step-Up policy enforcer.
pub struct RbacPolicyEnforcer;

impl RbacPolicyEnforcer {
    pub fn authorize_staff(
        principal: &PrincipalContext,
        target_store_id: StoreId,
        required_scope: PermissionScope,
        now: DateTime<Utc>,
    ) -> Result<StoreScopeGuard, DomainError> {
        match principal {
            PrincipalContext::StaffSession {
                store_id,
                mfa_verified,
                step_up_verified_until,
                permissions,
                ..
            } => {
                let guard = StoreScopeGuard::new(*store_id);
                guard.assert_matches(target_store_id)?;

                if !mfa_verified {
                    return Err(DomainError::Forbidden {
                        code: "MFA_VERIFICATION_REQUIRED",
                        message: "Admin session requires completed TOTP MFA verification"
                            .to_string(),
                    });
                }

                if !permissions.contains(&required_scope) {
                    return Err(DomainError::Forbidden {
                        code: "INSUFFICIENT_PERMISSION_SCOPE",
                        message: format!(
                            "Missing required permission: {}",
                            required_scope.as_str()
                        ),
                    });
                }

                if required_scope.requires_step_up_mfa() {
                    match step_up_verified_until {
                        Some(until) if *until > now => {}
                        _ => {
                            return Err(DomainError::Forbidden {
                                code: "STEP_UP_MFA_REQUIRED",
                                message: format!(
                                    "Scope '{}' requires active 15-minute step-up MFA verification",
                                    required_scope.as_str()
                                ),
                            });
                        }
                    }
                }

                Ok(guard)
            }
            _ => Err(DomainError::Forbidden {
                code: "STAFF_SESSION_REQUIRED",
                message: "Endpoint requires an authenticated staff session".to_string(),
            }),
        }
    }

    pub fn authorize_integration(
        principal: &PrincipalContext,
        target_store_id: StoreId,
        required_scope: PermissionScope,
    ) -> Result<StoreScopeGuard, DomainError> {
        if !required_scope.allowed_for_extension_app() {
            return Err(DomainError::Forbidden {
                code: "SCOPE_FORBIDDEN_FOR_INTEGRATION",
                message: format!(
                    "Scope '{}' is never grantable to integration apps",
                    required_scope.as_str()
                ),
            });
        }
        match principal {
            PrincipalContext::IntegrationApp {
                store_id,
                permissions,
                ..
            } => {
                let guard = StoreScopeGuard::new(*store_id);
                guard.assert_matches(target_store_id)?;
                if !permissions.contains(&required_scope) {
                    return Err(DomainError::Forbidden {
                        code: "INSUFFICIENT_APP_GRANT",
                        message: format!(
                            "App lacks required scope grant: {}",
                            required_scope.as_str()
                        ),
                    });
                }
                Ok(guard)
            }
            _ => Err(DomainError::Forbidden {
                code: "INTEGRATION_TOKEN_REQUIRED",
                message: "Endpoint requires a scoped integration bearer token".to_string(),
            }),
        }
    }
}

#[must_use]
pub fn sha256_token_hex(raw_token: &str) -> String {
    hex::encode(Sha256::digest(raw_token.as_bytes()))
}

pub struct PgIdentityRepository;

impl PgIdentityRepository {
    /// Seeds an API key in `api_keys` (storing only `key_sha256` in PostgreSQL).
    pub async fn create_api_key(
        pool: &PgPool,
        store_id: StoreId,
        name: &str,
        raw_token: &str,
        key_type: &str,
        scopes: &[PermissionScope],
    ) -> Result<Uuid, DomainError> {
        let id = Uuid::new_v4();
        let prefix = raw_token.chars().take(8).collect::<String>();
        let token_hash = sha256_token_hex(raw_token);
        let scope_strs: Vec<String> = scopes.iter().map(|s| s.as_str().to_string()).collect();

        sqlx::query(
            r#"
            INSERT INTO api_keys (id, store_id, name, key_prefix, key_sha256, key_type, scopes)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            "#,
        )
        .bind(id)
        .bind(store_id.as_uuid())
        .bind(name)
        .bind(prefix)
        .bind(token_hash)
        .bind(key_type)
        .bind(&scope_strs)
        .execute(pool)
        .await?;

        Ok(id)
    }

    /// Creates a staff user, role, membership, and active session in PostgreSQL.
    pub async fn create_staff_session(
        pool: &PgPool,
        store_id: StoreId,
        email: &str,
        role: SystemRole,
        raw_session_token: &str,
        mfa_verified: bool,
        with_step_up: bool,
    ) -> Result<(UserId, SessionId), DomainError> {
        let mut tx = pool.begin().await?;
        let user_id = UserId::new();
        let role_id = Uuid::new_v4();
        let session_id = SessionId::new();
        let token_hash = sha256_token_hex(raw_session_token);
        let csrf_hash = sha256_token_hex(&format!("csrf-{session_id}"));
        let step_up_until = if with_step_up {
            Some(Utc::now() + Duration::minutes(15))
        } else {
            None
        };

        sqlx::query(
            r#"
            INSERT INTO users (id, email, password_hash, full_name, status, mfa_enforced)
            VALUES ($1, $2, '$argon2id$v=19$m=65536,t=3,p=4$redacted', 'Staff User', 'active', true)
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(email.to_ascii_lowercase())
        .execute(&mut *tx)
        .await?;

        let role_code = format!("role_{}", Uuid::new_v4().simple());
        sqlx::query(
            r#"
            INSERT INTO roles (id, store_id, code, name, is_system)
            VALUES ($1, $2, $3, 'System Role', true)
            "#,
        )
        .bind(role_id)
        .bind(store_id.as_uuid())
        .bind(role_code)
        .execute(&mut *tx)
        .await?;

        for perm in role.default_permissions() {
            sqlx::query("INSERT INTO role_permissions (role_id, permission_scope) VALUES ($1, $2)")
                .bind(role_id)
                .bind(perm.as_str())
                .execute(&mut *tx)
                .await?;
        }

        sqlx::query(
            r#"
            INSERT INTO staff_memberships (store_id, user_id, role_id, active)
            VALUES ($1, $2, $3, true)
            "#,
        )
        .bind(store_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(role_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO sessions (
                id, user_id, store_id, token_sha256, csrf_token_sha256,
                mfa_verified, step_up_verified_until, expires_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, now() + interval '8 hours')
            "#,
        )
        .bind(session_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(store_id.as_uuid())
        .bind(token_hash)
        .bind(csrf_hash)
        .bind(mfa_verified)
        .bind(step_up_until)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok((user_id, session_id))
    }

    pub async fn authenticate_storefront_key(
        pool: &PgPool,
        raw_publishable_key: &str,
    ) -> Result<PrincipalContext, DomainError> {
        let key_hash = sha256_token_hex(raw_publishable_key);
        let row: Option<(Uuid, Uuid, Option<DateTime<Utc>>)> = sqlx::query_as(
            r#"
            SELECT id, store_id, last_used_at
              FROM api_keys
             WHERE key_sha256 = $1
               AND key_type = 'storefront_public'
               AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > now())
            "#,
        )
        .bind(key_hash)
        .fetch_optional(pool)
        .await?;

        let (key_id, store_uuid, last_used_at) = row.ok_or_else(|| DomainError::Unauthorized {
            code: "INVALID_PUBLISHABLE_KEY",
            message: "Invalid or revoked X-Ferqora-Publishable-Key".to_string(),
        })?;

        if last_used_at.is_none_or(|ts| Utc::now() - ts >= Duration::seconds(60)) {
            let _ = sqlx::query(
                r#"
                UPDATE api_keys
                   SET last_used_at = now()
                 WHERE id = $1
                   AND (last_used_at IS NULL OR last_used_at < now() - interval '60 seconds')
                "#,
            )
            .bind(key_id)
            .execute(pool)
            .await;
        }

        Ok(PrincipalContext::StorefrontPublic {
            store_id: StoreId::from_uuid(store_uuid),
            key_id,
        })
    }

    pub async fn authenticate_integration_key(
        pool: &PgPool,
        raw_bearer: &str,
    ) -> Result<PrincipalContext, DomainError> {
        let key_hash = sha256_token_hex(raw_bearer);
        type IntegrationKeyRow = (Uuid, Uuid, Vec<String>, Option<DateTime<Utc>>, Option<Uuid>);
        let row: Option<IntegrationKeyRow> = sqlx::query_as(
            r#"
            SELECT ak.id, ak.store_id, ak.scopes, ak.last_used_at, ak.installed_app_id
              FROM api_keys ak
              LEFT JOIN installed_apps ia ON ia.store_id = ak.store_id AND ia.id = ak.installed_app_id
             WHERE ak.key_sha256 = $1
               AND ak.key_type = 'integration_scoped'
               AND ak.revoked_at IS NULL
               AND (ak.expires_at IS NULL OR ak.expires_at > now())
               AND (ak.installed_app_id IS NULL OR (ia.status = 'active' AND ia.revoked_at IS NULL))
            "#,
        )
        .bind(key_hash)
        .fetch_optional(pool)
        .await?;

        let (key_id, store_uuid, raw_scopes, last_used_at, installed_app_id) =
            row.ok_or_else(|| DomainError::Unauthorized {
                code: "INVALID_INTEGRATION_TOKEN",
                message: "Invalid or revoked integration bearer token".to_string(),
            })?;

        if last_used_at.is_none_or(|ts| Utc::now() - ts >= Duration::seconds(60)) {
            let _ = sqlx::query(
                r#"
                UPDATE api_keys
                   SET last_used_at = now()
                 WHERE id = $1
                   AND (last_used_at IS NULL OR last_used_at < now() - interval '60 seconds')
                "#,
            )
            .bind(key_id)
            .execute(pool)
            .await;
        }

        let mut permissions = HashSet::new();
        for s in raw_scopes {
            let scope = PermissionScope::from_str(&s)?;
            if scope.allowed_for_extension_app() {
                permissions.insert(scope);
            }
        }

        Ok(PrincipalContext::IntegrationApp {
            app_or_key_id: installed_app_id.unwrap_or(key_id),
            store_id: StoreId::from_uuid(store_uuid),
            permissions,
        })
    }

    pub async fn authenticate_staff_session(
        pool: &PgPool,
        raw_bearer: &str,
    ) -> Result<PrincipalContext, DomainError> {
        let token_hash = sha256_token_hex(raw_bearer);
        type SessionAuthTuple = (
            Uuid,
            Uuid,
            Uuid,
            bool,
            Option<DateTime<Utc>>,
            Uuid,
            Option<DateTime<Utc>>,
        );
        let row: Option<SessionAuthTuple> = sqlx::query_as(
            r#"
            SELECT s.id, s.user_id, s.store_id, s.mfa_verified, s.step_up_verified_until, sm.role_id, s.last_used_at
              FROM sessions s
              JOIN users u ON u.id = s.user_id
              JOIN staff_memberships sm ON sm.store_id = s.store_id AND sm.user_id = s.user_id
             WHERE s.token_sha256 = $1
               AND s.revoked_at IS NULL
               AND s.expires_at > now()
               AND u.status = 'active'
               AND u.email_verified_at IS NOT NULL
               AND (u.locked_until IS NULL OR u.locked_until <= now())
               AND sm.active = true
            "#,
        )
        .bind(token_hash)
        .fetch_optional(pool)
        .await?;

        let (sess_id, usr_id, store_uuid, mfa_verified, step_up_until, role_id, last_used_at) = row
            .ok_or_else(|| DomainError::Unauthorized {
                code: "INVALID_ADMIN_SESSION",
                message: "Invalid, expired, or revoked admin bearer session".to_string(),
            })?;

        if last_used_at.is_none_or(|ts| Utc::now() - ts >= Duration::seconds(60)) {
            let _ = sqlx::query(
                r#"
                UPDATE sessions
                   SET last_used_at = now()
                 WHERE id = $1
                   AND (last_used_at IS NULL OR last_used_at < now() - interval '60 seconds')
                "#,
            )
            .bind(sess_id)
            .execute(pool)
            .await;
        }

        let perm_rows: Vec<(String,)> =
            sqlx::query_as("SELECT permission_scope FROM role_permissions WHERE role_id = $1")
                .bind(role_id)
                .fetch_all(pool)
                .await?;

        let mut permissions = HashSet::new();
        for (p,) in perm_rows {
            if let Ok(scope) = PermissionScope::from_str(&p) {
                permissions.insert(scope);
            }
        }

        Ok(PrincipalContext::StaffSession {
            session_id: SessionId::from_uuid(sess_id),
            user_id: UserId::from_uuid(usr_id),
            store_id: StoreId::from_uuid(store_uuid),
            mfa_verified,
            step_up_verified_until: step_up_until,
            permissions,
        })
    }

    /// Bootstraps the initial platform/store owner administrator inside a single PostgreSQL
    /// transaction protected by a transaction-level advisory lock and the singleton
    /// `platform_bootstrap_state` table (`P4-01-06`).
    pub async fn bootstrap_initial_admin(
        pool: &PgPool,
        master_key: &[u8],
        key_version: u16,
        request_id: RequestId,
        input: &BootstrapInitialAdminInput,
    ) -> Result<BootstrapInitialAdminOutcome, DomainError> {
        let current_ver = MigrationRunner::current_version(pool).await?;
        if current_ver < LATEST_SCHEMA_VERSION {
            return Err(DomainError::Conflict {
                code: "SCHEMA_NOT_MIGRATED_FOR_BOOTSTRAP",
                message: format!(
                    "Database schema version ({current_ver}) must be at latest version ({LATEST_SCHEMA_VERSION}) before bootstrap"
                ),
            });
        }

        validate_master_key_entropy(master_key)?;
        let email_norm = validate_admin_email(&input.admin_email)?;
        validate_password_policy(&input.admin_password)?;
        let full_name = input.admin_full_name.trim();
        if full_name.is_empty() || full_name.len() > 120 {
            return Err(DomainError::Validation {
                code: "INVALID_ADMIN_FULL_NAME",
                message: "Administrator full_name must be between 1 and 120 characters".to_string(),
            });
        }

        let mut tx = pool.begin().await?;

        // Serialize concurrent bootstrap invocations across all connections/processes
        sqlx::query("SELECT pg_advisory_xact_lock(4010012026)")
            .execute(&mut *tx)
            .await?;

        let (already_bootstrapped,): (bool,) = sqlx::query_as(
            r#"
            SELECT EXISTS (SELECT 1 FROM platform_bootstrap_state)
                OR EXISTS (SELECT 1 FROM users WHERE is_platform_admin = true)
            "#,
        )
        .fetch_one(&mut *tx)
        .await?;

        if already_bootstrapped {
            return Err(DomainError::Conflict {
                code: "BOOTSTRAP_ALREADY_COMPLETED",
                message: "Initial administrator bootstrap has already been completed; use the documented recovery procedure".to_string(),
            });
        }

        // Provision initial merchant store, default channel, and default warehouse location inside tx
        let store_slug = input.store_slug.trim().to_ascii_lowercase();
        let store_name = input.store_name.trim();
        if store_slug.len() < 3
            || store_slug.len() > 63
            || !store_slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(DomainError::Validation {
                code: "INVALID_STORE_SLUG",
                message: "Store slug must be 3..=63 lowercase alphanumeric/hyphen characters"
                    .to_string(),
            });
        }
        if store_name.is_empty() || store_name.len() > 120 {
            return Err(DomainError::Validation {
                code: "INVALID_STORE_NAME",
                message: "Store name must be between 1 and 120 characters".to_string(),
            });
        }

        let store_id = StoreId::new();
        let channel_id = ChannelId::new();
        let loc_id = Uuid::new_v4();

        sqlx::query(
            r#"
            INSERT INTO stores (id, slug, name, default_currency, status)
            VALUES ($1, $2, $3, $4, 'active')
            "#,
        )
        .bind(store_id.as_uuid())
        .bind(&store_slug)
        .bind(store_name)
        .bind(input.default_currency.as_str())
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO sales_channels (id, store_id, code, name, channel_type, default_currency, active)
            VALUES ($1, $2, 'online_store', 'Online Store', 'web_storefront', $3, true)
            "#,
        )
        .bind(channel_id.as_uuid())
        .bind(store_id.as_uuid())
        .bind(input.default_currency.as_str())
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO inventory_locations (id, store_id, code, name, country_code, priority, active)
            VALUES ($1, $2, 'default-wh', 'Default Warehouse', 'US', 0, true)
            "#,
        )
        .bind(loc_id)
        .bind(store_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        let user_id = UserId::new();
        let role_id = Uuid::new_v4();
        let pw_hash = hash_password(&input.admin_password)?;

        sqlx::query(
            r#"
            INSERT INTO users (
                id, email, password_hash, full_name, status, mfa_enforced,
                email_verified_at, password_hash_version, is_platform_admin
            ) VALUES ($1, $2, $3, $4, 'active', true, now(), $5, true)
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(&email_norm)
        .bind(&pw_hash)
        .bind(full_name)
        .bind(PASSWORD_HASH_VERSION_CURRENT)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO roles (id, store_id, code, name, description, is_system)
            VALUES ($1, $2, 'owner', 'Store Owner', 'Initial bootstrapped store owner role', true)
            "#,
        )
        .bind(role_id)
        .bind(store_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        for perm in SystemRole::Owner.default_permissions() {
            sqlx::query("INSERT INTO role_permissions (role_id, permission_scope) VALUES ($1, $2)")
                .bind(role_id)
                .bind(perm.as_str())
                .execute(&mut *tx)
                .await?;
        }

        sqlx::query(
            r#"
            INSERT INTO staff_memberships (store_id, user_id, role_id, active)
            VALUES ($1, $2, $3, true)
            "#,
        )
        .bind(store_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(role_id)
        .execute(&mut *tx)
        .await?;

        // Enroll and encrypt TOTP factor (FQMF2 RFC 8439 ChaCha20-Poly1305 AEAD) + single-use recovery codes
        let factor_id = Uuid::new_v4();
        let raw_totp_secret = generate_totp_secret();
        let totp_secret_base32 = base32_encode(&raw_totp_secret);
        let otpauth_uri = build_otpauth_uri("FERQORA", &email_norm, &totp_secret_base32);
        let encrypted_secret = encrypt_totp_secret_for_factor(
            master_key,
            key_version,
            user_id,
            factor_id,
            &raw_totp_secret,
        )?;

        sqlx::query(
            r#"
            INSERT INTO mfa_factors (
                id, user_id, factor_type, secret_ciphertext, label,
                verified_at, encryption_key_version, secret_encryption_format
            ) VALUES ($1, $2, 'totp', $3, 'Primary Authenticator', now(), $4, 'FQMF2')
            "#,
        )
        .bind(factor_id)
        .bind(user_id.as_uuid())
        .bind(&encrypted_secret)
        .bind(i16::try_from(key_version).unwrap_or(1))
        .execute(&mut *tx)
        .await?;

        let recovery_codes = generate_recovery_codes();
        for rc in &recovery_codes {
            let code_hash = hash_recovery_code(user_id, rc);
            sqlx::query(
                "INSERT INTO mfa_recovery_codes (id, user_id, code_sha256) VALUES ($1, $2, $3)",
            )
            .bind(Uuid::new_v4())
            .bind(user_id.as_uuid())
            .bind(code_hash)
            .execute(&mut *tx)
            .await?;
        }

        let (bootstrapped_at,): (DateTime<Utc>,) = sqlx::query_as(
            r#"
            INSERT INTO platform_bootstrap_state (
                singleton_key, bootstrapped_user_id, bootstrapped_store_id, bootstrap_method
            ) VALUES ('initial_admin_bootstrap', $1, $2, $3)
            RETURNING bootstrapped_at
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(store_id.as_uuid())
        .bind(input.bootstrap_method.trim())
        .fetch_one(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(store_id),
                actor_type: AuditActorType::System,
                actor_id: user_id.to_string(),
                action: "auth.initial_admin_bootstrapped".to_string(),
                target_type: "user".to_string(),
                target_id: user_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "store_id": store_id,
                    "store_slug": store_slug,
                    "role": "Owner",
                    "mfa_enforced": true,
                    "recovery_codes_issued": recovery_codes.len(),
                    "bootstrap_method": input.bootstrap_method.trim()
                }),
            },
        )
        .await?;

        tx.commit().await?;

        let _ = PgStoreRepository::get_admin_view(pool, StoreScopeGuard::new(store_id)).await;

        Ok(BootstrapInitialAdminOutcome {
            store_id,
            channel_id,
            user_id,
            role_id,
            totp_secret_base32,
            otpauth_uri,
            recovery_codes,
            bootstrapped_at,
        })
    }

    /// Provisions a merchant staff user with a hashed password and optional encrypted TOTP factor.
    pub async fn provision_staff_user(
        pool: &PgPool,
        master_key: &[u8],
        key_version: u16,
        request_id: RequestId,
        input: &ProvisionStaffUserInput,
    ) -> Result<ProvisionStaffUserOutcome, DomainError> {
        validate_master_key_entropy(master_key)?;
        let email_norm = validate_admin_email(&input.email)?;
        validate_password_policy(&input.password)?;

        let mut tx = pool.begin().await?;
        let user_id = UserId::new();
        let role_id = Uuid::new_v4();
        let pw_hash = if let Some(v1_iter) = input.legacy_v1_iterations {
            let mut salt = [0u8; 16];
            OsRng.fill_bytes(&mut salt);
            hash_password_with_params(&input.password, PASSWORD_HASH_VERSION_V1, v1_iter, &salt)
        } else {
            hash_password(&input.password)?
        };
        let pw_ver = if input.legacy_v1_iterations.is_some() {
            PASSWORD_HASH_VERSION_V1
        } else {
            PASSWORD_HASH_VERSION_CURRENT
        };
        let verified_at = if input.email_verified {
            Some(Utc::now())
        } else {
            None
        };

        sqlx::query(
            r#"
            INSERT INTO users (
                id, email, password_hash, full_name, status, mfa_enforced,
                email_verified_at, password_hash_version, is_platform_admin
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(&email_norm)
        .bind(&pw_hash)
        .bind(input.full_name.trim())
        .bind(input.status.trim())
        .bind(input.mfa_enforced)
        .bind(verified_at)
        .bind(pw_ver)
        .bind(input.is_platform_admin)
        .execute(&mut *tx)
        .await?;

        let role_code = format!("role_{}", Uuid::new_v4().simple());
        sqlx::query(
            r#"
            INSERT INTO roles (id, store_id, code, name, is_system)
            VALUES ($1, $2, $3, 'Staff Role', true)
            "#,
        )
        .bind(role_id)
        .bind(input.store_id.as_uuid())
        .bind(&role_code)
        .execute(&mut *tx)
        .await?;

        for perm in input.role.default_permissions() {
            sqlx::query("INSERT INTO role_permissions (role_id, permission_scope) VALUES ($1, $2)")
                .bind(role_id)
                .bind(perm.as_str())
                .execute(&mut *tx)
                .await?;
        }

        sqlx::query(
            r#"
            INSERT INTO staff_memberships (store_id, user_id, role_id, active)
            VALUES ($1, $2, $3, $4)
            "#,
        )
        .bind(input.store_id.as_uuid())
        .bind(user_id.as_uuid())
        .bind(role_id)
        .bind(input.membership_active)
        .execute(&mut *tx)
        .await?;

        let mut totp_secret_base32 = None;
        let mut recovery_codes = Vec::new();
        if input.enroll_totp {
            let factor_id = Uuid::new_v4();
            let raw_secret = generate_totp_secret();
            let b32 = base32_encode(&raw_secret);
            let enc = encrypt_totp_secret_for_factor(
                master_key,
                key_version,
                user_id,
                factor_id,
                &raw_secret,
            )?;
            sqlx::query(
                r#"
                INSERT INTO mfa_factors (
                    id, user_id, factor_type, secret_ciphertext, label,
                    verified_at, encryption_key_version, secret_encryption_format
                ) VALUES ($1, $2, 'totp', $3, 'Authenticator', now(), $4, 'FQMF2')
                "#,
            )
            .bind(factor_id)
            .bind(user_id.as_uuid())
            .bind(&enc)
            .bind(i16::try_from(key_version).unwrap_or(1))
            .execute(&mut *tx)
            .await?;
            totp_secret_base32 = Some(b32);

            recovery_codes = generate_recovery_codes();
            for rc in &recovery_codes {
                let ch = hash_recovery_code(user_id, rc);
                sqlx::query(
                    "INSERT INTO mfa_recovery_codes (id, user_id, code_sha256) VALUES ($1, $2, $3)",
                )
                .bind(Uuid::new_v4())
                .bind(user_id.as_uuid())
                .bind(ch)
                .execute(&mut *tx)
                .await?;
            }
        }

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(input.store_id),
                actor_type: AuditActorType::Staff,
                actor_id: user_id.to_string(),
                action: "auth.staff_provisioned".to_string(),
                target_type: "user".to_string(),
                target_id: user_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "role": format!("{:?}", input.role),
                    "status": input.status,
                    "mfa_enrolled": input.enroll_totp
                }),
            },
        )
        .await?;

        tx.commit().await?;

        Ok(ProvisionStaffUserOutcome {
            user_id,
            role_id,
            totp_secret_base32,
            recovery_codes,
        })
    }

    /// Authenticates staff email + password (`POST /api/v1/admin/auth/login`), enforcing:
    /// - Constant-time PBKDF2-HMAC-SHA256 verification (including dummy verification on unknown email)
    /// - Generic anti-enumeration failure responses (`401 INVALID_ADMIN_CREDENTIALS`)
    /// - Account status (`active`), email verification, lockout window, active store membership, and mandatory MFA enrollment
    /// - Automatic password hash upgrade (`v=1 -> v=2`) on successful verification
    /// - Issuing a short-lived (`5 min`), one-time pre-authentication MFA challenge in `admin_auth_challenges`
    ///   without creating an active session in `sessions`.
    pub async fn login_staff(
        pool: &PgPool,
        request_id: RequestId,
        input: &AdminLoginInput,
    ) -> Result<AdminLoginChallengeResponse, DomainError> {
        let email_norm = validate_admin_email(&input.email)?;
        if input.password.is_empty() || input.password.len() > 128 {
            return Err(DomainError::Validation {
                code: "INVALID_LOGIN_INPUT",
                message: "Password must be between 1 and 128 characters".to_string(),
            });
        }

        type UserLoginRow = (
            Uuid,
            String,
            String,
            bool,
            i32,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
        );
        let user_row: Option<UserLoginRow> = sqlx::query_as(
            r#"
            SELECT id, password_hash, status, mfa_enforced, failed_login_attempts, locked_until, email_verified_at
              FROM users
             WHERE email = $1
            "#,
        )
        .bind(&email_norm)
        .fetch_optional(pool)
        .await?;

        let Some((
            user_uuid,
            stored_hash,
            status,
            mfa_enforced,
            failed_attempts,
            locked_until,
            email_verified_at,
        )) = user_row
        else {
            // Perform dummy PBKDF2 work to prevent timing-based account enumeration
            let _ = verify_password_constant_time(&input.password, DUMMY_PBKDF2_HASH);
            let _ = PgAuditRepository::record(
                pool,
                &NewAuditEvent {
                    store_id: input.store_id,
                    actor_type: AuditActorType::System,
                    actor_id: "unauthenticated".to_string(),
                    action: "auth.login_failed".to_string(),
                    target_type: "user".to_string(),
                    target_id: sha256_token_hex(&email_norm)[..16].to_string(),
                    request_id,
                    ip_hash: input.ip_hash.clone(),
                    metadata: serde_json::json!({ "reason": "unknown_account" }),
                },
            )
            .await;
            return Err(generic_login_failure());
        };

        let user_id = UserId::from_uuid(user_uuid);
        let now = Utc::now();

        // Always run constant-time password verification before branching on account status
        let pw_outcome = verify_password_constant_time(&input.password, &stored_hash);

        if locked_until.is_some_and(|until| until > now) || status == "locked" {
            let _ = PgAuditRepository::record(
                pool,
                &NewAuditEvent {
                    store_id: input.store_id,
                    actor_type: AuditActorType::Staff,
                    actor_id: user_id.to_string(),
                    action: "auth.login_failed".to_string(),
                    target_type: "user".to_string(),
                    target_id: user_id.to_string(),
                    request_id,
                    ip_hash: input.ip_hash.clone(),
                    metadata: serde_json::json!({ "reason": "account_locked" }),
                },
            )
            .await;
            return Err(generic_login_failure());
        }

        if status != "active" || email_verified_at.is_none() {
            let reason = if email_verified_at.is_none() || status == "unverified" {
                "identity_unverified"
            } else if status == "suspended" {
                "account_suspended"
            } else {
                "account_disabled"
            };
            let _ = PgAuditRepository::record(
                pool,
                &NewAuditEvent {
                    store_id: input.store_id,
                    actor_type: AuditActorType::Staff,
                    actor_id: user_id.to_string(),
                    action: "auth.login_failed".to_string(),
                    target_type: "user".to_string(),
                    target_id: user_id.to_string(),
                    request_id,
                    ip_hash: input.ip_hash.clone(),
                    metadata: serde_json::json!({ "reason": reason }),
                },
            )
            .await;
            return Err(generic_login_failure());
        }

        if !pw_outcome.valid {
            let next_failures = failed_attempts.saturating_add(1);
            let lockout_dur = compute_progressive_lockout_duration(next_failures);
            let new_lock = lockout_dur.map(|d| now + d);
            let _ = sqlx::query(
                "UPDATE users SET failed_login_attempts = $1, locked_until = COALESCE($2, locked_until), updated_at = now() WHERE id = $3",
            )
            .bind(next_failures)
            .bind(new_lock)
            .bind(user_uuid)
            .execute(pool)
            .await;

            let _ = PgAuditRepository::record(
                pool,
                &NewAuditEvent {
                    store_id: input.store_id,
                    actor_type: AuditActorType::Staff,
                    actor_id: user_id.to_string(),
                    action: "auth.login_failed".to_string(),
                    target_type: "user".to_string(),
                    target_id: user_id.to_string(),
                    request_id,
                    ip_hash: input.ip_hash.clone(),
                    metadata: serde_json::json!({
                        "reason": "invalid_password",
                        "failed_attempts": next_failures,
                        "temporary_lockout_applied": new_lock.is_some(),
                        "lockout_seconds": lockout_dur.map(|d| d.num_seconds())
                    }),
                },
            )
            .await;
            return Err(generic_login_failure());
        }

        // Resolve active staff membership for target store (or sole active store)
        let memberships: Vec<(Uuid, bool)> = sqlx::query_as(
            r#"
            SELECT sm.store_id, sm.active
              FROM staff_memberships sm
              JOIN stores st ON st.id = sm.store_id
             WHERE sm.user_id = $1 AND st.status = 'active'
             ORDER BY sm.created_at ASC
            "#,
        )
        .bind(user_uuid)
        .fetch_all(pool)
        .await?;

        let target_store_uuid = if let Some(req_store) = input.store_id {
            match memberships
                .iter()
                .find(|(sid, active)| *sid == req_store.as_uuid() && *active)
            {
                Some((sid, _)) => *sid,
                None => {
                    let _ = PgAuditRepository::record(
                        pool,
                        &NewAuditEvent {
                            store_id: Some(req_store),
                            actor_type: AuditActorType::Staff,
                            actor_id: user_id.to_string(),
                            action: "auth.login_failed".to_string(),
                            target_type: "user".to_string(),
                            target_id: user_id.to_string(),
                            request_id,
                            ip_hash: input.ip_hash.clone(),
                            metadata: serde_json::json!({ "reason": "store_membership_inactive_or_missing" }),
                        },
                    )
                    .await;
                    return Err(generic_login_failure());
                }
            }
        } else {
            match memberships.into_iter().find(|(_, active)| *active) {
                Some((sid, _)) => sid,
                None => {
                    let _ = PgAuditRepository::record(
                        pool,
                        &NewAuditEvent {
                            store_id: None,
                            actor_type: AuditActorType::Staff,
                            actor_id: user_id.to_string(),
                            action: "auth.login_failed".to_string(),
                            target_type: "user".to_string(),
                            target_id: user_id.to_string(),
                            request_id,
                            ip_hash: input.ip_hash.clone(),
                            metadata: serde_json::json!({ "reason": "no_active_store_membership" }),
                        },
                    )
                    .await;
                    return Err(generic_login_failure());
                }
            }
        };

        let store_id = StoreId::from_uuid(target_store_uuid);

        // Verify active TOTP MFA factor is enrolled for this admin account
        let (has_active_totp,): (bool,) = sqlx::query_as(
            r#"
            SELECT EXISTS (
                SELECT 1 FROM mfa_factors
                 WHERE user_id = $1
                   AND factor_type = 'totp'
                   AND verified_at IS NOT NULL
                   AND revoked_at IS NULL
            )
            "#,
        )
        .bind(user_uuid)
        .fetch_one(pool)
        .await?;

        if !mfa_enforced || !has_active_totp {
            let _ = PgAuditRepository::record(
                pool,
                &NewAuditEvent {
                    store_id: Some(store_id),
                    actor_type: AuditActorType::Staff,
                    actor_id: user_id.to_string(),
                    action: "auth.login_failed".to_string(),
                    target_type: "user".to_string(),
                    target_id: user_id.to_string(),
                    request_id,
                    ip_hash: input.ip_hash.clone(),
                    metadata: serde_json::json!({ "reason": "mfa_enrollment_missing" }),
                },
            )
            .await;
            return Err(DomainError::Forbidden {
                code: "MFA_ENROLLMENT_REQUIRED",
                message: "Administrative access requires an enrolled and verified TOTP MFA factor"
                    .to_string(),
            });
        }

        let mut tx = pool.begin().await?;

        // Reset failure counters and automatically upgrade password hash if needed
        if pw_outcome.needs_rehash {
            let upgraded_hash = hash_password(&input.password)?;
            sqlx::query(
                r#"
                UPDATE users
                   SET password_hash = $1,
                       password_hash_version = $2,
                       password_changed_at = now(),
                       failed_login_attempts = 0,
                       locked_until = NULL,
                       updated_at = now()
                 WHERE id = $3
                "#,
            )
            .bind(upgraded_hash)
            .bind(PASSWORD_HASH_VERSION_CURRENT)
            .bind(user_uuid)
            .execute(&mut *tx)
            .await?;
        } else if failed_attempts > 0 || locked_until.is_some() {
            sqlx::query(
                "UPDATE users SET failed_login_attempts = 0, locked_until = NULL, updated_at = now() WHERE id = $1",
            )
            .bind(user_uuid)
            .execute(&mut *tx)
            .await?;
        }

        // Create short-lived (5-minute), one-time pre-authentication MFA challenge
        let challenge_id = Uuid::new_v4();
        let raw_challenge_token = generate_prefixed_token("mfa_chall_");
        let challenge_hash = sha256_token_hex(&raw_challenge_token);
        let expires_at = now + Duration::minutes(5);

        sqlx::query(
            r#"
            INSERT INTO admin_auth_challenges (
                id, user_id, store_id, challenge_token_sha256, ip_hash, user_agent, expires_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7)
            "#,
        )
        .bind(challenge_id)
        .bind(user_uuid)
        .bind(target_store_uuid)
        .bind(challenge_hash)
        .bind(&input.ip_hash)
        .bind(&input.user_agent)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(store_id),
                actor_type: AuditActorType::Staff,
                actor_id: user_id.to_string(),
                action: "auth.mfa_challenge_issued".to_string(),
                target_type: "admin_auth_challenge".to_string(),
                target_id: challenge_id.to_string(),
                request_id,
                ip_hash: input.ip_hash.clone(),
                metadata: serde_json::json!({
                    "password_rehashed": pw_outcome.needs_rehash,
                    "expires_at": expires_at
                }),
            },
        )
        .await?;

        tx.commit().await?;

        Ok(AdminLoginChallengeResponse {
            session_id: challenge_id,
            challenge_id,
            mfa_required: true,
            mfa_challenge_token: raw_challenge_token,
            access_token: None,
            store_id,
            expires_at,
        })
    }

    /// Completes an MFA challenge (`Bearer mfa_chall_...`) to issue a full administrative session,
    /// OR elevates/rotates an already-active administrative session (`Bearer sess_...`) with a fresh
    /// 15-minute step-up MFA window (`POST /api/v1/admin/auth/mfa/verify`).
    #[allow(clippy::too_many_arguments)]
    pub async fn verify_mfa_or_step_up(
        pool: &PgPool,
        master_key: &[u8],
        key_version: u16,
        raw_bearer: &str,
        request_id: RequestId,
        now_override: Option<DateTime<Utc>>,
        input: &AdminMfaVerifyInput,
    ) -> Result<AdminMfaVerifyResponse, DomainError> {
        validate_master_key_entropy(master_key)?;
        let now = now_override.unwrap_or_else(Utc::now);
        let token_hash = sha256_token_hex(raw_bearer);

        // First check if raw_bearer is a pre-authentication challenge token in admin_auth_challenges
        let mut tx = pool.begin().await?;
        type ChallengeLockRow = (Uuid, Uuid, Uuid, i32, DateTime<Utc>, Option<DateTime<Utc>>);
        let challenge_row: Option<ChallengeLockRow> = sqlx::query_as(
            r#"
            SELECT id, user_id, store_id, failed_attempts, expires_at, consumed_at
              FROM admin_auth_challenges
             WHERE challenge_token_sha256 = $1
             FOR UPDATE
            "#,
        )
        .bind(&token_hash)
        .fetch_optional(&mut *tx)
        .await?;

        if let Some((chall_id, user_uuid, store_uuid, failed_attempts, expires_at, consumed_at)) =
            challenge_row
        {
            let user_id = UserId::from_uuid(user_uuid);
            let store_id = StoreId::from_uuid(store_uuid);

            if consumed_at.is_some() {
                return Err(DomainError::Unauthorized {
                    code: "MFA_CHALLENGE_ALREADY_CONSUMED",
                    message: "MFA challenge has already been used".to_string(),
                });
            }
            if expires_at <= now {
                return Err(DomainError::Unauthorized {
                    code: "MFA_CHALLENGE_EXPIRED",
                    message: "MFA challenge has expired; please log in again".to_string(),
                });
            }
            if failed_attempts >= 5 {
                return Err(DomainError::Unauthorized {
                    code: "MFA_CHALLENGE_LOCKED",
                    message: "MFA challenge exceeded maximum verification attempts".to_string(),
                });
            }

            // Verify user and membership are still active
            let active_ok: Option<(bool,)> = sqlx::query_as(
                r#"
                SELECT true
                  FROM users u
                  JOIN staff_memberships sm ON sm.user_id = u.id AND sm.store_id = $2
                 WHERE u.id = $1
                   AND u.status = 'active'
                   AND u.email_verified_at IS NOT NULL
                   AND (u.locked_until IS NULL OR u.locked_until <= $3)
                   AND sm.active = true
                "#,
            )
            .bind(user_uuid)
            .bind(store_uuid)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await?;

            if active_ok.is_none() {
                return Err(DomainError::Unauthorized {
                    code: "INVALID_ADMIN_ACCOUNT_STATE",
                    message: "Administrator account is no longer active".to_string(),
                });
            }

            match Self::verify_user_mfa_factor_in_tx(
                &mut tx,
                master_key,
                key_version,
                user_id,
                store_id,
                request_id,
                now,
                input,
            )
            .await
            {
                Ok(()) => {}
                Err(err) => {
                    sqlx::query(
                        "UPDATE admin_auth_challenges SET failed_attempts = failed_attempts + 1 WHERE id = $1",
                    )
                    .bind(chall_id)
                    .execute(&mut *tx)
                    .await?;
                    PgAuditRepository::record_in_tx(
                        &mut tx,
                        &NewAuditEvent {
                            store_id: Some(store_id),
                            actor_type: AuditActorType::Staff,
                            actor_id: user_id.to_string(),
                            action: "auth.mfa_verification_failed".to_string(),
                            target_type: "admin_auth_challenge".to_string(),
                            target_id: chall_id.to_string(),
                            request_id,
                            ip_hash: None,
                            metadata: serde_json::json!({
                                "failed_attempts": failed_attempts + 1
                            }),
                        },
                    )
                    .await?;
                    tx.commit().await?;
                    return Err(err);
                }
            }

            // Consume challenge and issue full privileged admin session
            sqlx::query("UPDATE admin_auth_challenges SET consumed_at = $1 WHERE id = $2")
                .bind(now)
                .bind(chall_id)
                .execute(&mut *tx)
                .await?;

            sqlx::query("UPDATE users SET last_login_at = $1, updated_at = $1 WHERE id = $2")
                .bind(now)
                .bind(user_uuid)
                .execute(&mut *tx)
                .await?;

            let session_id = SessionId::new();
            let raw_session_token = generate_prefixed_token("sess_");
            let session_token_hash = sha256_token_hex(&raw_session_token);
            let csrf_hash = sha256_token_hex(&format!("csrf-{session_id}"));
            let step_up_until = now + Duration::minutes(15);
            let session_expires_at = now + Duration::hours(8);

            sqlx::query(
                r#"
                INSERT INTO sessions (
                    id, user_id, store_id, token_sha256, csrf_token_sha256,
                    mfa_verified, step_up_verified_until, expires_at, last_used_at
                ) VALUES ($1, $2, $3, $4, $5, true, $6, $7, $8)
                "#,
            )
            .bind(session_id.as_uuid())
            .bind(user_uuid)
            .bind(store_uuid)
            .bind(session_token_hash)
            .bind(csrf_hash)
            .bind(step_up_until)
            .bind(session_expires_at)
            .bind(now)
            .execute(&mut *tx)
            .await?;

            PgAuditRepository::record_in_tx(
                &mut tx,
                &NewAuditEvent {
                    store_id: Some(store_id),
                    actor_type: AuditActorType::Staff,
                    actor_id: user_id.to_string(),
                    action: "auth.mfa_verified_session_issued".to_string(),
                    target_type: "session".to_string(),
                    target_id: session_id.to_string(),
                    request_id,
                    ip_hash: None,
                    metadata: serde_json::json!({
                        "challenge_id": chall_id,
                        "step_up_verified_until": step_up_until,
                        "expires_at": session_expires_at
                    }),
                },
            )
            .await?;

            tx.commit().await?;

            return Ok(AdminMfaVerifyResponse {
                session_id,
                access_token: Some(raw_session_token),
                mfa_verified: true,
                step_up_verified_until: step_up_until,
                expires_at: session_expires_at,
                store_id,
                user_id,
            });
        }

        // Otherwise check if raw_bearer is an active staff session token performing Step-Up MFA, rotation, or logout
        type ActiveSessionLockRow = (Uuid, Uuid, Uuid, DateTime<Utc>);
        let sess_row: Option<ActiveSessionLockRow> = sqlx::query_as(
            r#"
            SELECT s.id, s.user_id, s.store_id, s.expires_at
              FROM sessions s
              JOIN users u ON u.id = s.user_id
              JOIN staff_memberships sm ON sm.store_id = s.store_id AND sm.user_id = s.user_id
             WHERE s.token_sha256 = $1
               AND s.revoked_at IS NULL
               AND s.expires_at > $2
               AND u.status = 'active'
               AND u.email_verified_at IS NOT NULL
               AND (u.locked_until IS NULL OR u.locked_until <= $2)
               AND sm.active = true
             FOR UPDATE OF s
            "#,
        )
        .bind(&token_hash)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;

        let (sess_uuid, user_uuid, store_uuid, expires_at) =
            sess_row.ok_or_else(|| DomainError::Unauthorized {
                code: "INVALID_MFA_CHALLENGE_OR_SESSION",
                message: "Invalid, expired, or revoked MFA challenge or admin session".to_string(),
            })?;

        let user_id = UserId::from_uuid(user_uuid);
        let store_id = StoreId::from_uuid(store_uuid);

        if input.revoke_session == Some(true) {
            sqlx::query(
                "UPDATE sessions SET revoked_at = $1, revocation_reason = 'user_logout' WHERE id = $2",
            )
            .bind(now)
            .bind(sess_uuid)
            .execute(&mut *tx)
            .await?;

            PgAuditRepository::record_in_tx(
                &mut tx,
                &NewAuditEvent {
                    store_id: Some(store_id),
                    actor_type: AuditActorType::Staff,
                    actor_id: user_id.to_string(),
                    action: "auth.session_logged_out".to_string(),
                    target_type: "session".to_string(),
                    target_id: sess_uuid.to_string(),
                    request_id,
                    ip_hash: None,
                    metadata: serde_json::json!({ "revoked": true }),
                },
            )
            .await?;

            tx.commit().await?;
            return Ok(AdminMfaVerifyResponse {
                session_id: SessionId::from_uuid(sess_uuid),
                access_token: None,
                mfa_verified: false,
                step_up_verified_until: now,
                expires_at: now,
                store_id,
                user_id,
            });
        }

        Self::verify_user_mfa_factor_in_tx(
            &mut tx,
            master_key,
            key_version,
            user_id,
            store_id,
            request_id,
            now,
            input,
        )
        .await?;

        let step_up_until = now + Duration::minutes(15);

        if input.rotate_session == Some(true) {
            sqlx::query(
                "UPDATE sessions SET revoked_at = $1, revocation_reason = 'session_rotated' WHERE id = $2",
            )
            .bind(now)
            .bind(sess_uuid)
            .execute(&mut *tx)
            .await?;

            let new_session_id = SessionId::new();
            let new_raw_token = generate_prefixed_token("sess_");
            let new_token_hash = sha256_token_hex(&new_raw_token);
            let new_csrf_hash = sha256_token_hex(&format!("csrf-{new_session_id}"));

            sqlx::query(
                r#"
                INSERT INTO sessions (
                    id, user_id, store_id, token_sha256, csrf_token_sha256,
                    mfa_verified, step_up_verified_until, expires_at, last_used_at, rotated_from_session_id
                ) VALUES ($1, $2, $3, $4, $5, true, $6, $7, $8, $9)
                "#,
            )
            .bind(new_session_id.as_uuid())
            .bind(user_uuid)
            .bind(store_uuid)
            .bind(new_token_hash)
            .bind(new_csrf_hash)
            .bind(step_up_until)
            .bind(expires_at)
            .bind(now)
            .bind(sess_uuid)
            .execute(&mut *tx)
            .await?;

            PgAuditRepository::record_in_tx(
                &mut tx,
                &NewAuditEvent {
                    store_id: Some(store_id),
                    actor_type: AuditActorType::Staff,
                    actor_id: user_id.to_string(),
                    action: "auth.session_rotated_with_step_up".to_string(),
                    target_type: "session".to_string(),
                    target_id: new_session_id.to_string(),
                    request_id,
                    ip_hash: None,
                    metadata: serde_json::json!({
                        "rotated_from_session_id": sess_uuid,
                        "step_up_verified_until": step_up_until
                    }),
                },
            )
            .await?;

            tx.commit().await?;
            return Ok(AdminMfaVerifyResponse {
                session_id: new_session_id,
                access_token: Some(new_raw_token),
                mfa_verified: true,
                step_up_verified_until: step_up_until,
                expires_at,
                store_id,
                user_id,
            });
        }

        sqlx::query(
            r#"
            UPDATE sessions
               SET mfa_verified = true,
                   step_up_verified_until = $1,
                   last_used_at = $2
             WHERE id = $3
            "#,
        )
        .bind(step_up_until)
        .bind(now)
        .bind(sess_uuid)
        .execute(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(store_id),
                actor_type: AuditActorType::Staff,
                actor_id: user_id.to_string(),
                action: "auth.step_up_mfa_verified".to_string(),
                target_type: "session".to_string(),
                target_id: sess_uuid.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "step_up_verified_until": step_up_until
                }),
            },
        )
        .await?;

        tx.commit().await?;
        Ok(AdminMfaVerifyResponse {
            session_id: SessionId::from_uuid(sess_uuid),
            access_token: None,
            mfa_verified: true,
            step_up_verified_until: step_up_until,
            expires_at,
            store_id,
            user_id,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_user_mfa_factor_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        master_key: &[u8],
        key_version: u16,
        user_id: UserId,
        store_id: StoreId,
        request_id: RequestId,
        now: DateTime<Utc>,
        input: &AdminMfaVerifyInput,
    ) -> Result<(), DomainError> {
        if let Some(raw_recovery) = input
            .recovery_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let code_hash = hash_recovery_code(user_id, raw_recovery);
            let rec_row: Option<(Uuid, Option<DateTime<Utc>>)> = sqlx::query_as(
                r#"
                SELECT id, used_at
                  FROM mfa_recovery_codes
                 WHERE user_id = $1 AND code_sha256 = $2
                 FOR UPDATE
                "#,
            )
            .bind(user_id.as_uuid())
            .bind(code_hash)
            .fetch_optional(&mut **tx)
            .await?;

            let (rec_id, used_at) = rec_row.ok_or_else(|| DomainError::Unauthorized {
                code: "INVALID_MFA_RECOVERY_CODE",
                message: "Invalid or already consumed MFA recovery code".to_string(),
            })?;

            if used_at.is_some() {
                return Err(DomainError::Unauthorized {
                    code: "MFA_RECOVERY_CODE_REPLAYED",
                    message: "MFA recovery code has already been consumed".to_string(),
                });
            }

            sqlx::query("UPDATE mfa_recovery_codes SET used_at = $1 WHERE id = $2")
                .bind(now)
                .bind(rec_id)
                .execute(&mut **tx)
                .await?;

            PgAuditRepository::record_in_tx(
                tx,
                &NewAuditEvent {
                    store_id: Some(store_id),
                    actor_type: AuditActorType::Staff,
                    actor_id: user_id.to_string(),
                    action: "auth.mfa_recovery_code_used".to_string(),
                    target_type: "mfa_recovery_code".to_string(),
                    target_id: rec_id.to_string(),
                    request_id,
                    ip_hash: None,
                    metadata: serde_json::json!({ "single_use_consumed": true }),
                },
            )
            .await?;
            return Ok(());
        }

        let totp_code = input
            .totp_code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DomainError::Validation {
                code: "MISSING_MFA_CODE",
                message: "Either totp_code or recovery_code is required".to_string(),
            })?;

        type FactorLockRow = (Uuid, Vec<u8>, i16, Option<i64>);
        let factor_row: Option<FactorLockRow> = sqlx::query_as(
            r#"
            SELECT id, secret_ciphertext, encryption_key_version, last_accepted_time_step
              FROM mfa_factors
             WHERE user_id = $1
               AND factor_type = 'totp'
               AND verified_at IS NOT NULL
               AND revoked_at IS NULL
             FOR UPDATE
            "#,
        )
        .bind(user_id.as_uuid())
        .fetch_optional(&mut **tx)
        .await?;

        let (factor_id, ciphertext, enc_ver, last_step) =
            factor_row.ok_or_else(|| DomainError::Forbidden {
                code: "MFA_ENROLLMENT_REQUIRED",
                message: "No active TOTP factor enrolled for administrator".to_string(),
            })?;

        let expected_ver = u16::try_from(enc_ver).unwrap_or(key_version);
        if expected_ver != key_version {
            return Err(DomainError::Unauthorized {
                code: "MFA_KEY_VERSION_MISMATCH",
                message: "TOTP factor encryption key version mismatch".to_string(),
            });
        }

        let secret = decrypt_totp_secret_for_factor(
            master_key,
            expected_ver,
            user_id,
            factor_id,
            &ciphertext,
        )?;
        let accepted_step =
            verify_totp_code_with_replay_guard(&secret, totp_code, now.timestamp(), 1, last_step)?;

        // Transparently migrate legacy FQMF1 ciphertext -> FQMF2 (RFC 8439 ChaCha20-Poly1305 AEAD)
        if is_fqmf1_legacy_ciphertext(&ciphertext) {
            let upgraded_ct = encrypt_totp_secret_for_factor(
                master_key,
                key_version,
                user_id,
                factor_id,
                &secret,
            )?;
            sqlx::query(
                r#"
                UPDATE mfa_factors
                   SET secret_ciphertext = $1,
                       encryption_key_version = $2,
                       secret_encryption_format = 'FQMF2',
                       last_accepted_time_step = $3,
                       last_used_at = $4
                 WHERE id = $5
                "#,
            )
            .bind(&upgraded_ct)
            .bind(i16::try_from(key_version).unwrap_or(1))
            .bind(accepted_step)
            .bind(now)
            .bind(factor_id)
            .execute(&mut **tx)
            .await?;

            PgAuditRepository::record_in_tx(
                tx,
                &NewAuditEvent {
                    store_id: Some(store_id),
                    actor_type: AuditActorType::System,
                    actor_id: user_id.to_string(),
                    action: "auth.mfa_secret_upgraded_fqmf2".to_string(),
                    target_type: "mfa_factor".to_string(),
                    target_id: factor_id.to_string(),
                    request_id,
                    ip_hash: None,
                    metadata: serde_json::json!({
                        "from_format": "FQMF1",
                        "to_format": "FQMF2",
                        "key_version": key_version
                    }),
                },
            )
            .await?;
        } else {
            sqlx::query(
                r#"
                UPDATE mfa_factors
                   SET last_accepted_time_step = $1,
                       last_used_at = $2
                 WHERE id = $3
                "#,
            )
            .bind(accepted_step)
            .bind(now)
            .bind(factor_id)
            .execute(&mut **tx)
            .await?;
        }

        Ok(())
    }

    /// Explicitly logs out (revokes) an active staff session token.
    pub async fn logout_staff_session(
        pool: &PgPool,
        raw_bearer: &str,
        request_id: RequestId,
    ) -> Result<(), DomainError> {
        let token_hash = sha256_token_hex(raw_bearer);
        let mut tx = pool.begin().await?;
        let row: Option<(Uuid, Uuid, Option<Uuid>)> = sqlx::query_as(
            r#"
            UPDATE sessions
               SET revoked_at = now(),
                   revocation_reason = 'user_logout'
             WHERE token_sha256 = $1
               AND revoked_at IS NULL
            RETURNING id, user_id, store_id
            "#,
        )
        .bind(token_hash)
        .fetch_optional(&mut *tx)
        .await?;

        let (sess_id, user_uuid, store_uuid_opt) =
            row.ok_or_else(|| DomainError::Unauthorized {
                code: "INVALID_ADMIN_SESSION",
                message: "Session is already revoked or invalid".to_string(),
            })?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: store_uuid_opt.map(StoreId::from_uuid),
                actor_type: AuditActorType::Staff,
                actor_id: user_uuid.to_string(),
                action: "auth.session_logged_out".to_string(),
                target_type: "session".to_string(),
                target_id: sess_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({ "reason": "user_logout" }),
            },
        )
        .await?;

        tx.commit().await?;
        Ok(())
    }

    /// Revokes all active sessions for `user_id` upon password change, MFA compromise, or account suspension.
    pub async fn revoke_all_user_sessions(
        pool: &PgPool,
        user_id: UserId,
        reason: &str,
        request_id: RequestId,
    ) -> Result<u64, DomainError> {
        let mut tx = pool.begin().await?;
        let res = sqlx::query(
            r#"
            UPDATE sessions
               SET revoked_at = now(),
                   revocation_reason = $1
             WHERE user_id = $2
               AND revoked_at IS NULL
            "#,
        )
        .bind(reason)
        .bind(user_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: None,
                actor_type: AuditActorType::System,
                actor_id: user_id.to_string(),
                action: "auth.all_user_sessions_revoked".to_string(),
                target_type: "user".to_string(),
                target_id: user_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "reason": reason,
                    "revoked_count": res.rows_affected()
                }),
            },
        )
        .await?;

        tx.commit().await?;
        Ok(res.rows_affected())
    }

    /// Clears a temporary progressive lockout on a staff user account (`P4-02-00.B`),
    /// preventing attacker-induced account denial of service.
    pub async fn unlock_staff_account(
        pool: &PgPool,
        store_id: StoreId,
        target_user_id: UserId,
        actor_user_id: UserId,
        request_id: RequestId,
    ) -> Result<(), DomainError> {
        let mut tx = pool.begin().await?;
        let res = sqlx::query(
            r#"
            UPDATE users u
               SET failed_login_attempts = 0,
                   locked_until = NULL,
                   updated_at = now()
              FROM staff_memberships sm
             WHERE sm.user_id = u.id
               AND sm.store_id = $1
               AND u.id = $2
            "#,
        )
        .bind(store_id.as_uuid())
        .bind(target_user_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        if res.rows_affected() == 0 {
            return Err(DomainError::NotFound {
                code: "STAFF_USER_NOT_FOUND",
                message: format!("Staff user '{target_user_id}' not found in store scope"),
            });
        }

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(store_id),
                actor_type: AuditActorType::Staff,
                actor_id: actor_user_id.to_string(),
                action: "auth.account_lockout_cleared".to_string(),
                target_type: "user".to_string(),
                target_id: target_user_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({ "unlocked_by": actor_user_id }),
            },
        )
        .await?;

        tx.commit().await?;
        Ok(())
    }

    /// Controlled migration worker routine (`P4-02-00.C`): re-encrypts any remaining legacy `FQMF1`
    /// TOTP factors into standard RFC 8439 `ChaCha20-Poly1305` (`FQMF2`) envelopes with factor-bound AAD.
    pub async fn migrate_fqmf1_factors_to_fqmf2(
        pool: &PgPool,
        master_key: &[u8],
        key_version: u16,
        request_id: RequestId,
    ) -> Result<usize, DomainError> {
        validate_master_key_entropy(master_key)?;
        let mut tx = pool.begin().await?;
        let rows: Vec<(Uuid, Uuid, Vec<u8>, i16)> = sqlx::query_as(
            r#"
            SELECT id, user_id, secret_ciphertext, encryption_key_version
              FROM mfa_factors
             WHERE revoked_at IS NULL
               AND (secret_encryption_format = 'FQMF1' OR substring(secret_ciphertext from 1 for 5) = E'\\x46514d4631')
             FOR UPDATE
            "#,
        )
        .fetch_all(&mut *tx)
        .await?;

        let mut migrated = 0usize;
        for (factor_id, user_uuid, ct, enc_ver) in rows {
            let uid = UserId::from_uuid(user_uuid);
            let old_ver = u16::try_from(enc_ver).unwrap_or(key_version);
            let plaintext =
                decrypt_totp_secret_for_factor(master_key, old_ver, uid, factor_id, &ct)?;
            let new_ct = encrypt_totp_secret_for_factor(
                master_key,
                key_version,
                uid,
                factor_id,
                &plaintext,
            )?;
            sqlx::query(
                r#"
                UPDATE mfa_factors
                   SET secret_ciphertext = $1,
                       encryption_key_version = $2,
                       secret_encryption_format = 'FQMF2'
                 WHERE id = $3
                "#,
            )
            .bind(&new_ct)
            .bind(i16::try_from(key_version).unwrap_or(1))
            .bind(factor_id)
            .execute(&mut *tx)
            .await?;

            PgAuditRepository::record_in_tx(
                &mut tx,
                &NewAuditEvent {
                    store_id: None,
                    actor_type: AuditActorType::System,
                    actor_id: "mfa_migration_worker".to_string(),
                    action: "auth.mfa_secret_upgraded_fqmf2".to_string(),
                    target_type: "mfa_factor".to_string(),
                    target_id: factor_id.to_string(),
                    request_id,
                    ip_hash: None,
                    metadata: serde_json::json!({
                        "from_format": "FQMF1",
                        "to_format": "FQMF2",
                        "key_version": key_version
                    }),
                },
            )
            .await?;
            migrated += 1;
        }

        tx.commit().await?;
        Ok(migrated)
    }

    /// Starts first-time or re-enrollment TOTP setup (`P4-02-00.D`): creates a pending (`verified_at = NULL`)
    /// `FQMF2`-encrypted TOTP factor, generates 8 single-use hashed recovery codes, and returns the
    /// provisioning secret & `otpauth://` URI once.
    #[allow(clippy::too_many_arguments)]
    pub async fn begin_totp_enrollment(
        pool: &PgPool,
        master_key: &[u8],
        key_version: u16,
        store_id: StoreId,
        user_id: UserId,
        label: &str,
        request_id: RequestId,
    ) -> Result<TotpEnrollmentPendingOutcome, DomainError> {
        validate_master_key_entropy(master_key)?;
        let label_clean = label.trim();
        if label_clean.is_empty() || label_clean.len() > 80 {
            return Err(DomainError::Validation {
                code: "INVALID_MFA_FACTOR_LABEL",
                message: "MFA factor label must be between 1 and 80 characters".to_string(),
            });
        }

        let mut tx = pool.begin().await?;
        let user_row: Option<(String, String)> = sqlx::query_as(
            r#"
            SELECT u.email, u.status
              FROM users u
              JOIN staff_memberships sm ON sm.user_id = u.id AND sm.store_id = $2
             WHERE u.id = $1 AND sm.active = true
             FOR UPDATE OF u
            "#,
        )
        .bind(user_id.as_uuid())
        .bind(store_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;

        let (email, status) = user_row.ok_or_else(|| DomainError::NotFound {
            code: "STAFF_USER_NOT_FOUND",
            message: format!("Active staff user '{user_id}' not found in store scope"),
        })?;
        if status != "active" {
            return Err(DomainError::Forbidden {
                code: "ACCOUNT_NOT_ACTIVE",
                message: "Only active staff accounts may enroll MFA factors".to_string(),
            });
        }

        // Revoke any unverified stale pending factors before starting a fresh enrollment
        sqlx::query(
            r#"
            UPDATE mfa_factors
               SET revoked_at = now()
             WHERE user_id = $1
               AND factor_type = 'totp'
               AND verified_at IS NULL
               AND revoked_at IS NULL
            "#,
        )
        .bind(user_id.as_uuid())
        .execute(&mut *tx)
        .await?;

        let factor_id = Uuid::new_v4();
        let raw_secret = generate_totp_secret();
        let totp_secret_base32 = base32_encode(&raw_secret);
        let otpauth_uri = build_otpauth_uri("FERQORA", &email, &totp_secret_base32);
        let encrypted_secret = encrypt_totp_secret_for_factor(
            master_key,
            key_version,
            user_id,
            factor_id,
            &raw_secret,
        )?;

        // Temporarily revoke any existing active factor only if caller explicitly invoked
        // revoke_and_reenroll_totp; for initial enrollment no active factor exists.
        sqlx::query(
            r#"
            INSERT INTO mfa_factors (
                id, user_id, factor_type, secret_ciphertext, label,
                verified_at, encryption_key_version, secret_encryption_format
            ) VALUES ($1, $2, 'totp', $3, $4, NULL, $5, 'FQMF2')
            "#,
        )
        .bind(factor_id)
        .bind(user_id.as_uuid())
        .bind(&encrypted_secret)
        .bind(label_clean)
        .bind(i16::try_from(key_version).unwrap_or(1))
        .execute(&mut *tx)
        .await?;

        // Replace unused recovery codes with a fresh set of 8 single-use codes
        sqlx::query("DELETE FROM mfa_recovery_codes WHERE user_id = $1 AND used_at IS NULL")
            .bind(user_id.as_uuid())
            .execute(&mut *tx)
            .await?;

        let recovery_codes = generate_recovery_codes();
        for rc in &recovery_codes {
            let code_hash = hash_recovery_code(user_id, rc);
            sqlx::query(
                "INSERT INTO mfa_recovery_codes (id, user_id, code_sha256) VALUES ($1, $2, $3)",
            )
            .bind(Uuid::new_v4())
            .bind(user_id.as_uuid())
            .bind(code_hash)
            .execute(&mut *tx)
            .await?;
        }

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(store_id),
                actor_type: AuditActorType::Staff,
                actor_id: user_id.to_string(),
                action: "auth.mfa_enrollment_started".to_string(),
                target_type: "mfa_factor".to_string(),
                target_id: factor_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "label": label_clean,
                    "encryption_format": "FQMF2",
                    "recovery_codes_issued": recovery_codes.len()
                }),
            },
        )
        .await?;

        tx.commit().await?;
        Ok(TotpEnrollmentPendingOutcome {
            factor_id,
            totp_secret_base32,
            otpauth_uri,
            recovery_codes,
        })
    }

    /// Confirms and activates a pending TOTP factor by verifying a live 6-digit RFC 6238 code (`P4-02-00.D`).
    #[allow(clippy::too_many_arguments)]
    pub async fn confirm_totp_enrollment(
        pool: &PgPool,
        master_key: &[u8],
        key_version: u16,
        store_id: StoreId,
        user_id: UserId,
        factor_id: Uuid,
        totp_code: &str,
        request_id: RequestId,
    ) -> Result<TotpEnrollmentActivatedOutcome, DomainError> {
        validate_master_key_entropy(master_key)?;
        let now = Utc::now();
        let mut tx = pool.begin().await?;

        type PendingTotpFactorRow = (Vec<u8>, i16, Option<DateTime<Utc>>, Option<DateTime<Utc>>);
        let row: Option<PendingTotpFactorRow> = sqlx::query_as(
            r#"
                SELECT secret_ciphertext, encryption_key_version, verified_at, revoked_at
                  FROM mfa_factors
                 WHERE id = $1 AND user_id = $2 AND factor_type = 'totp'
                 FOR UPDATE
                "#,
        )
        .bind(factor_id)
        .bind(user_id.as_uuid())
        .fetch_optional(&mut *tx)
        .await?;

        let (ciphertext, enc_ver, verified_at, revoked_at) =
            row.ok_or_else(|| DomainError::NotFound {
                code: "MFA_FACTOR_NOT_FOUND",
                message: format!("MFA factor '{factor_id}' not found for user"),
            })?;

        if revoked_at.is_some() {
            return Err(DomainError::Conflict {
                code: "MFA_FACTOR_REVOKED",
                message: "Cannot confirm a revoked MFA factor".to_string(),
            });
        }
        if verified_at.is_some() {
            return Err(DomainError::Conflict {
                code: "MFA_FACTOR_ALREADY_VERIFIED",
                message: "MFA factor is already verified and active".to_string(),
            });
        }

        let expected_ver = u16::try_from(enc_ver).unwrap_or(key_version);
        let secret = decrypt_totp_secret_for_factor(
            master_key,
            expected_ver,
            user_id,
            factor_id,
            &ciphertext,
        )?;
        let accepted_step =
            verify_totp_code_with_replay_guard(&secret, totp_code, now.timestamp(), 1, None)?;

        sqlx::query(
            r#"
            UPDATE mfa_factors
               SET verified_at = $1,
                   last_accepted_time_step = $2,
                   last_used_at = $1
             WHERE id = $3
            "#,
        )
        .bind(now)
        .bind(accepted_step)
        .bind(factor_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query("UPDATE users SET mfa_enforced = true, updated_at = $1 WHERE id = $2")
            .bind(now)
            .bind(user_id.as_uuid())
            .execute(&mut *tx)
            .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(store_id),
                actor_type: AuditActorType::Staff,
                actor_id: user_id.to_string(),
                action: "auth.mfa_enrollment_activated".to_string(),
                target_type: "mfa_factor".to_string(),
                target_id: factor_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "verified_at": now,
                    "encryption_format": "FQMF2"
                }),
            },
        )
        .await?;

        tx.commit().await?;
        Ok(TotpEnrollmentActivatedOutcome {
            factor_id,
            verified_at: now,
        })
    }

    /// Lost-device recovery & factor revocation (`P4-02-00.D`): revokes existing TOTP factors,
    /// invalidates all active sessions for the user, and starts a clean `FQMF2` re-enrollment.
    #[allow(clippy::too_many_arguments)]
    pub async fn revoke_and_reenroll_totp(
        pool: &PgPool,
        master_key: &[u8],
        key_version: u16,
        store_id: StoreId,
        target_user_id: UserId,
        actor_user_id: UserId,
        reason: &str,
        request_id: RequestId,
    ) -> Result<TotpEnrollmentPendingOutcome, DomainError> {
        let mut tx = pool.begin().await?;
        let revoked_factors = sqlx::query(
            r#"
            UPDATE mfa_factors
               SET revoked_at = now()
             WHERE user_id = $1
               AND factor_type = 'totp'
               AND revoked_at IS NULL
            "#,
        )
        .bind(target_user_id.as_uuid())
        .execute(&mut *tx)
        .await?
        .rows_affected();

        let revoked_sessions = sqlx::query(
            r#"
            UPDATE sessions
               SET revoked_at = now(),
                   revocation_reason = 'mfa_factor_revoked_for_recovery'
             WHERE user_id = $1
               AND revoked_at IS NULL
            "#,
        )
        .bind(target_user_id.as_uuid())
        .execute(&mut *tx)
        .await?
        .rows_affected();

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(store_id),
                actor_type: AuditActorType::Staff,
                actor_id: actor_user_id.to_string(),
                action: "auth.mfa_factor_revoked_for_recovery".to_string(),
                target_type: "user".to_string(),
                target_id: target_user_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "reason": reason,
                    "revoked_factors": revoked_factors,
                    "revoked_sessions": revoked_sessions
                }),
            },
        )
        .await?;
        tx.commit().await?;

        Self::begin_totp_enrollment(
            pool,
            master_key,
            key_version,
            store_id,
            target_user_id,
            "Recovered Authenticator",
            request_id,
        )
        .await
    }
}

// =============================================================================
// PHASE 4-01 / 4-02-00: PASSWORD HASHING (PBKDF2-SHA256 v3 / 600K),
// RFC 6238 TOTP, RFC 8439 CHACHA20-POLY1305 AEAD (FQMF2) & MFA LIFECYCLE DTOs
// =============================================================================

pub const PASSWORD_HASH_VERSION_V1: i16 = 1;
pub const PASSWORD_HASH_VERSION_V2: i16 = 2;
pub const PASSWORD_HASH_VERSION_CURRENT: i16 = 3;
pub const PBKDF2_ITERATIONS_V1: u32 = 10_000;
pub const PBKDF2_ITERATIONS_V2: u32 = 60_000;
/// OWASP 2024 / NIST SP 800-132 FIPS-140-3 compliant PBKDF2-HMAC-SHA256 iteration count (`P4-02-00.B`).
pub const PBKDF2_ITERATIONS_V3: u32 = 600_000;

const DUMMY_PBKDF2_HASH: &str =
    "$pbkdf2-sha256$v=3$i=600000$00112233445566778899aabbccddeeff$0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const RECOVERY_ALPHABET: &[u8; 32] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
const FQMF1_LEGACY_MAGIC: &[u8; 5] = b"FQMF1";
const FQMF2_AEAD_MAGIC: &[u8; 5] = b"FQMF2";
const FQMF2_FORMAT_VERSION: u8 = 2;

/// Computes progressive cool-down lockout duration to resist both brute-force guessing and
/// attacker-induced permanent account denial-of-service (`P4-02-00.B`).
#[must_use]
pub const fn compute_progressive_lockout_duration(failed_attempts: i32) -> Option<Duration> {
    match failed_attempts {
        i32::MIN..=4 => None,
        5 => Some(Duration::seconds(60)),
        6 => Some(Duration::seconds(120)),
        7 => Some(Duration::seconds(300)),
        _ => Some(Duration::seconds(900)),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpEnrollmentPendingOutcome {
    pub factor_id: Uuid,
    pub totp_secret_base32: String,
    pub otpauth_uri: String,
    pub recovery_codes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpEnrollmentActivatedOutcome {
    pub factor_id: Uuid,
    pub verified_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PasswordVerifyOutcome {
    pub valid: bool,
    pub needs_rehash: bool,
}

#[derive(Debug, Clone)]
pub struct BootstrapInitialAdminInput {
    pub store_slug: String,
    pub store_name: String,
    pub default_currency: CurrencyCode,
    pub admin_email: String,
    pub admin_full_name: String,
    pub admin_password: String,
    pub bootstrap_method: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapInitialAdminOutcome {
    pub store_id: StoreId,
    pub channel_id: ChannelId,
    pub user_id: UserId,
    pub role_id: Uuid,
    pub totp_secret_base32: String,
    pub otpauth_uri: String,
    pub recovery_codes: Vec<String>,
    pub bootstrapped_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct ProvisionStaffUserInput {
    pub store_id: StoreId,
    pub email: String,
    pub full_name: String,
    pub password: String,
    pub role: SystemRole,
    pub status: String,
    pub email_verified: bool,
    pub mfa_enforced: bool,
    pub enroll_totp: bool,
    pub membership_active: bool,
    pub is_platform_admin: bool,
    pub legacy_v1_iterations: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvisionStaffUserOutcome {
    pub user_id: UserId,
    pub role_id: Uuid,
    pub totp_secret_base32: Option<String>,
    pub recovery_codes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminLoginInput {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub store_id: Option<StoreId>,
    #[serde(skip)]
    pub ip_hash: Option<String>,
    #[serde(skip)]
    pub user_agent: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminLoginChallengeResponse {
    pub session_id: Uuid,
    pub challenge_id: Uuid,
    pub mfa_required: bool,
    pub mfa_challenge_token: String,
    pub access_token: Option<String>,
    pub store_id: StoreId,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdminMfaVerifyInput {
    #[serde(default)]
    pub totp_code: Option<String>,
    #[serde(default)]
    pub recovery_code: Option<String>,
    #[serde(default)]
    pub rotate_session: Option<bool>,
    #[serde(default)]
    pub revoke_session: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminMfaVerifyResponse {
    pub session_id: SessionId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    pub mfa_verified: bool,
    pub step_up_verified_until: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub store_id: StoreId,
    pub user_id: UserId,
}

fn generic_login_failure() -> DomainError {
    DomainError::Unauthorized {
        code: "INVALID_ADMIN_CREDENTIALS",
        message:
            "Invalid email or password, or account is not authorized for administrative access"
                .to_string(),
    }
}

pub fn validate_master_key_entropy(master_key: &[u8]) -> Result<(), DomainError> {
    if master_key.len() < 32 {
        return Err(DomainError::Validation {
            code: "MASTER_KEY_UNAVAILABLE_OR_WEAK",
            message: "Encryption master key must be at least 32 bytes".to_string(),
        });
    }
    Ok(())
}

pub fn validate_admin_email(raw_email: &str) -> Result<String, DomainError> {
    let email = raw_email.trim().to_ascii_lowercase();
    let at_pos = email.find('@');
    if email.len() < 5
        || email.len() > 254
        || at_pos.is_none_or(|p| p == 0 || p + 1 >= email.len())
        || email.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(DomainError::Validation {
            code: "INVALID_EMAIL_ADDRESS",
            message: "A valid email address is required".to_string(),
        });
    }
    Ok(email)
}

pub fn validate_password_policy(raw_password: &str) -> Result<(), DomainError> {
    let char_count = raw_password.chars().count();
    if !(12..=128).contains(&char_count) || raw_password.chars().any(char::is_control) {
        return Err(DomainError::Validation {
            code: "INVALID_PASSWORD_POLICY",
            message: "Password must be between 12 and 128 characters without control characters"
                .to_string(),
        });
    }
    Ok(())
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let iters = iterations.max(1);

    // Pre-compute HMAC-SHA256 inner/outer pad states once per password (RFC 2104 / RFC 2898)
    let mut key_block = [0u8; 64];
    if password.len() > 64 {
        let digest = Sha256::digest(password);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..password.len()].copy_from_slice(password);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut ipad_state = Sha256::new();
    ipad_state.update(ipad);
    let mut opad_state = Sha256::new();
    opad_state.update(opad);

    // U_1 = HMAC(password, salt || INT_32_BE(1))
    let mut inner = ipad_state.clone();
    inner.update(salt);
    inner.update(1u32.to_be_bytes());
    let inner_digest = inner.finalize();

    let mut outer = opad_state.clone();
    outer.update(inner_digest);
    let mut u: [u8; 32] = outer.finalize().into();
    let mut out = u;

    for _ in 1..iters {
        let mut step_inner = ipad_state.clone();
        step_inner.update(u);
        let step_inner_digest = step_inner.finalize();

        let mut step_outer = opad_state.clone();
        step_outer.update(step_inner_digest);
        u = step_outer.finalize().into();

        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    out
}

pub fn hash_password(raw_password: &str) -> Result<String, DomainError> {
    validate_password_policy(raw_password)?;
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    Ok(hash_password_with_params(
        raw_password,
        PASSWORD_HASH_VERSION_CURRENT,
        PBKDF2_ITERATIONS_V3,
        &salt,
    ))
}

#[must_use]
pub fn hash_password_with_params(
    raw_password: &str,
    version: i16,
    iterations: u32,
    salt: &[u8; 16],
) -> String {
    let dk = pbkdf2_hmac_sha256(raw_password.as_bytes(), salt, iterations);
    format!(
        "$pbkdf2-sha256$v={version}$i={iterations}${}${}",
        hex::encode(salt),
        hex::encode(dk)
    )
}

#[must_use]
pub fn verify_password_constant_time(
    raw_password: &str,
    stored_hash: &str,
) -> PasswordVerifyOutcome {
    let parts: Vec<&str> = stored_hash.split('$').collect();
    if parts.len() == 6 && parts[1] == "pbkdf2-sha256" {
        let ver_opt = parts[2]
            .strip_prefix("v=")
            .and_then(|s| s.parse::<i16>().ok());
        let iter_opt = parts[3]
            .strip_prefix("i=")
            .and_then(|s| s.parse::<u32>().ok());
        let salt_opt = hex::decode(parts[4]).ok();
        let expected_opt = hex::decode(parts[5]).ok();

        if let (Some(ver), Some(iters), Some(salt), Some(expected)) =
            (ver_opt, iter_opt, salt_opt, expected_opt)
        {
            if (1_000..=2_000_000).contains(&iters) && expected.len() == 32 && !salt.is_empty() {
                let actual = pbkdf2_hmac_sha256(raw_password.as_bytes(), &salt, iters);
                let valid = bool::from(actual.as_slice().ct_eq(expected.as_slice()));
                let needs_rehash =
                    valid && (ver < PASSWORD_HASH_VERSION_CURRENT || iters < PBKDF2_ITERATIONS_V3);
                return PasswordVerifyOutcome {
                    valid,
                    needs_rehash,
                };
            }
        }
    }

    // Unrecognized or placeholder hash: run dummy PBKDF2 work matching current cost so timing never leaks
    let _ = pbkdf2_hmac_sha256(raw_password.as_bytes(), &[0u8; 16], PBKDF2_ITERATIONS_V3);
    PasswordVerifyOutcome {
        valid: false,
        needs_rehash: false,
    }
}

#[must_use]
pub fn generate_totp_secret() -> [u8; 20] {
    let mut secret = [0u8; 20];
    OsRng.fill_bytes(&mut secret);
    secret
}

#[must_use]
pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity((bytes.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;

    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1f) as usize;
            out.push(char::from(BASE32_ALPHABET[idx]));
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1f) as usize;
        out.push(char::from(BASE32_ALPHABET[idx]));
    }
    out
}

pub fn base32_decode(encoded: &str) -> Result<Vec<u8>, DomainError> {
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;
    let mut out = Vec::new();

    for ch in encoded.chars() {
        if ch == '=' || ch.is_whitespace() || ch == '-' {
            continue;
        }
        let upper = ch.to_ascii_uppercase();
        let val = match upper {
            'A'..='Z' => (upper as u8) - b'A',
            '2'..='7' => (upper as u8) - b'2' + 26,
            _ => {
                return Err(DomainError::Validation {
                    code: "INVALID_BASE32_SECRET",
                    message: "TOTP secret contains invalid Base32 character".to_string(),
                });
            }
        };
        buffer = (buffer << 5) | u32::from(val);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        return Err(DomainError::Validation {
            code: "EMPTY_BASE32_SECRET",
            message: "Decoded TOTP secret cannot be empty".to_string(),
        });
    }
    Ok(out)
}

#[must_use]
pub fn build_otpauth_uri(issuer: &str, email: &str, secret_base32: &str) -> String {
    format!(
        "otpauth://totp/{issuer}:{email}?secret={secret_base32}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"
    )
}

pub fn compute_totp_code(secret: &[u8], unix_timestamp_secs: i64) -> Result<String, DomainError> {
    let time_step = unix_timestamp_secs.div_euclid(30);
    compute_totp_for_step(secret, time_step)
}

pub fn compute_totp_for_step(secret: &[u8], time_step: i64) -> Result<String, DomainError> {
    if secret.len() < 10 {
        return Err(DomainError::Validation {
            code: "WEAK_TOTP_SECRET",
            message: "TOTP secret must be at least 80 bits".to_string(),
        });
    }
    let counter_bytes = (time_step as u64).to_be_bytes();
    let mut mac = HmacSha1::new_from_slice(secret).expect("HMAC accepts any key size");
    mac.update(&counter_bytes);
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let bin_code = u32::from_be_bytes([
        digest[offset] & 0x7f,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    let otp = bin_code % 1_000_000;
    Ok(format!("{otp:06}"))
}

pub fn verify_totp_code_with_replay_guard(
    secret: &[u8],
    raw_code: &str,
    now_secs: i64,
    max_skew_steps: i64,
    last_accepted_step: Option<i64>,
) -> Result<i64, DomainError> {
    let code = raw_code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DomainError::Validation {
            code: "INVALID_TOTP_FORMAT",
            message: "totp_code must be a 6-digit numeric string".to_string(),
        });
    }

    let current_step = now_secs.div_euclid(30);
    let skew = max_skew_steps.clamp(0, 2);
    let mut matched_step: Option<i64> = None;

    for step in (current_step - skew)..=(current_step + skew) {
        let candidate = compute_totp_for_step(secret, step)?;
        if bool::from(candidate.as_bytes().ct_eq(code.as_bytes())) {
            matched_step = Some(step);
        }
    }

    let Some(step) = matched_step else {
        return Err(DomainError::Unauthorized {
            code: "INVALID_MFA_CODE",
            message: "Invalid or expired TOTP verification code".to_string(),
        });
    };

    if last_accepted_step.is_some_and(|last| step <= last) {
        return Err(DomainError::Unauthorized {
            code: "MFA_CODE_REPLAYED",
            message: "TOTP code for this time step has already been used".to_string(),
        });
    }

    Ok(step)
}

// =============================================================================
// STANDARD IETF RFC 8439 CHACHA20-POLY1305 AEAD (`FQMF2`) & LEGACY `FQMF1` COMPAT
// =============================================================================

/// Associated Authenticated Data (AAD) binding context for `FQMF2` secret envelopes (`P4-02-00.C`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretAeadContext<'a> {
    pub purpose: &'a str,
    pub key_version: u16,
    pub owner_id: Uuid,
    pub subject_id: Uuid,
}

impl SecretAeadContext<'_> {
    fn to_canonical_aad_bytes(self) -> Vec<u8> {
        let mut aad = Vec::with_capacity(64 + self.purpose.len());
        aad.extend_from_slice(b"ferqora-fqmf2-aad|v=2|purpose=");
        aad.extend_from_slice(self.purpose.as_bytes());
        aad.extend_from_slice(b"|kv=");
        aad.extend_from_slice(&self.key_version.to_be_bytes());
        aad.extend_from_slice(b"|owner=");
        aad.extend_from_slice(self.owner_id.as_bytes());
        aad.extend_from_slice(b"|subject=");
        aad.extend_from_slice(self.subject_id.as_bytes());
        aad
    }
}

#[inline]
fn chacha20_quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// RFC 8439 Section 2.3 ChaCha20 block function (20 rounds, 256-bit key, 32-bit counter, 96-bit nonce).
#[must_use]
pub fn rfc8439_chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0] = 0x6170_7865;
    init[1] = 0x3320_646e;
    init[2] = 0x7962_2d32;
    init[3] = 0x6b20_6574;
    for i in 0..8 {
        let o = i * 4;
        init[4 + i] = u32::from_le_bytes([key[o], key[o + 1], key[o + 2], key[o + 3]]);
    }
    init[12] = counter;
    for i in 0..3 {
        let o = i * 4;
        init[13 + i] = u32::from_le_bytes([nonce[o], nonce[o + 1], nonce[o + 2], nonce[o + 3]]);
    }

    let mut working = init;
    for _ in 0..10 {
        // Column rounds
        chacha20_quarter_round(&mut working, 0, 4, 8, 12);
        chacha20_quarter_round(&mut working, 1, 5, 9, 13);
        chacha20_quarter_round(&mut working, 2, 6, 10, 14);
        chacha20_quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        chacha20_quarter_round(&mut working, 0, 5, 10, 15);
        chacha20_quarter_round(&mut working, 1, 6, 11, 12);
        chacha20_quarter_round(&mut working, 2, 7, 8, 13);
        chacha20_quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = working[i].wrapping_add(init[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&w);
    }
    out
}

fn rfc8439_chacha20_xor(
    key: &[u8; 32],
    initial_counter: u32,
    nonce: &[u8; 12],
    input: &[u8],
) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len());
    let mut counter = initial_counter;
    for chunk in input.chunks(64) {
        let block = rfc8439_chacha20_block(key, counter, nonce);
        for (&b, &k) in chunk.iter().zip(block.iter()) {
            output.push(b ^ k);
        }
        counter = counter.wrapping_add(1);
    }
    output
}

/// Constant-time RFC 8439 Section 2.5 Poly1305 one-time authenticator (26-bit limb arithmetic mod 2^130 - 5).
#[must_use]
pub fn rfc8439_poly1305_mac(one_time_key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&one_time_key[0..16]);
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;

    let r_u128 = u128::from_le_bytes(r_bytes);
    let r0 = (r_u128 & 0x03ff_ffff) as u64;
    let r1 = ((r_u128 >> 26) & 0x03ff_ffff) as u64;
    let r2 = ((r_u128 >> 52) & 0x03ff_ffff) as u64;
    let r3 = ((r_u128 >> 78) & 0x03ff_ffff) as u64;
    let r4 = ((r_u128 >> 104) & 0x03ff_ffff) as u64;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let mut h0: u64 = 0;
    let mut h1: u64 = 0;
    let mut h2: u64 = 0;
    let mut h3: u64 = 0;
    let mut h4: u64 = 0;

    for chunk in msg.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1;

        let mut lo_bytes = [0u8; 16];
        lo_bytes.copy_from_slice(&block[..16]);
        let n_lo = u128::from_le_bytes(lo_bytes);
        let n_hi = u64::from(block[16]);

        h0 += (n_lo & 0x03ff_ffff) as u64;
        h1 += ((n_lo >> 26) & 0x03ff_ffff) as u64;
        h2 += ((n_lo >> 52) & 0x03ff_ffff) as u64;
        h3 += ((n_lo >> 78) & 0x03ff_ffff) as u64;
        h4 += ((n_lo >> 104) as u64) | (n_hi << 24);

        let d0 = u128::from(h0) * u128::from(r0)
            + u128::from(h1) * u128::from(s4)
            + u128::from(h2) * u128::from(s3)
            + u128::from(h3) * u128::from(s2)
            + u128::from(h4) * u128::from(s1);
        let mut d1 = u128::from(h0) * u128::from(r1)
            + u128::from(h1) * u128::from(r0)
            + u128::from(h2) * u128::from(s4)
            + u128::from(h3) * u128::from(s3)
            + u128::from(h4) * u128::from(s2);
        let mut d2 = u128::from(h0) * u128::from(r2)
            + u128::from(h1) * u128::from(r1)
            + u128::from(h2) * u128::from(r0)
            + u128::from(h3) * u128::from(s4)
            + u128::from(h4) * u128::from(s3);
        let mut d3 = u128::from(h0) * u128::from(r3)
            + u128::from(h1) * u128::from(r2)
            + u128::from(h2) * u128::from(r1)
            + u128::from(h3) * u128::from(r0)
            + u128::from(h4) * u128::from(s4);
        let mut d4 = u128::from(h0) * u128::from(r4)
            + u128::from(h1) * u128::from(r3)
            + u128::from(h2) * u128::from(r2)
            + u128::from(h3) * u128::from(r1)
            + u128::from(h4) * u128::from(r0);

        let mut c = (d0 >> 26) as u64;
        h0 = (d0 & 0x03ff_ffff) as u64;
        d1 += u128::from(c);
        c = (d1 >> 26) as u64;
        h1 = (d1 & 0x03ff_ffff) as u64;
        d2 += u128::from(c);
        c = (d2 >> 26) as u64;
        h2 = (d2 & 0x03ff_ffff) as u64;
        d3 += u128::from(c);
        c = (d3 >> 26) as u64;
        h3 = (d3 & 0x03ff_ffff) as u64;
        d4 += u128::from(c);
        c = (d4 >> 26) as u64;
        h4 = (d4 & 0x03ff_ffff) as u64;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;
    }

    // Final full reduction modulo 2^130 - 5
    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    // Compute g = h + 5 - 2^130
    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    // Select h if h < p, or g if h >= p (constant-time mask)
    let mut mask = (g4 >> 63).wrapping_sub(1);
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    let g4_masked = g4 & mask;
    mask = !mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4_masked;

    let h_u128 = u128::from(h0)
        | (u128::from(h1) << 26)
        | (u128::from(h2) << 52)
        | (u128::from(h3) << 78)
        | (u128::from(h4) << 104);

    let mut s_bytes = [0u8; 16];
    s_bytes.copy_from_slice(&one_time_key[16..32]);
    let s_u128 = u128::from_le_bytes(s_bytes);
    h_u128.wrapping_add(s_u128).to_le_bytes()
}

fn build_rfc8439_poly1305_input(aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let aad_pad = (16 - (aad.len() % 16)) % 16;
    let ct_pad = (16 - (ciphertext.len() % 16)) % 16;
    let mut mac_data = Vec::with_capacity(aad.len() + aad_pad + ciphertext.len() + ct_pad + 16);
    mac_data.extend_from_slice(aad);
    mac_data.resize(mac_data.len() + aad_pad, 0);
    mac_data.extend_from_slice(ciphertext);
    mac_data.resize(mac_data.len() + ct_pad, 0);
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac_data
}

/// Standard IETF RFC 8439 Section 2.8 `AEAD_CHACHA20_POLY1305` encryption.
#[must_use]
pub fn rfc8439_aead_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let otk_block = rfc8439_chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    let ciphertext = rfc8439_chacha20_xor(key, 1, nonce, plaintext);
    let mac_input = build_rfc8439_poly1305_input(aad, &ciphertext);
    let tag = rfc8439_poly1305_mac(&otk, &mac_input);
    (ciphertext, tag)
}

/// Standard IETF RFC 8439 Section 2.8 `AEAD_CHACHA20_POLY1305` authenticated decryption (fails closed).
pub fn rfc8439_aead_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    provided_tag: &[u8; 16],
) -> Result<Vec<u8>, DomainError> {
    let otk_block = rfc8439_chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&otk_block[..32]);
    let mac_input = build_rfc8439_poly1305_input(aad, ciphertext);
    let expected_tag = rfc8439_poly1305_mac(&otk, &mac_input);
    if !bool::from(expected_tag.ct_eq(provided_tag)) {
        return Err(DomainError::Unauthorized {
            code: "AEAD_AUTHENTICATION_FAILED",
            message: "Secret authentication tag verification failed".to_string(),
        });
    }
    Ok(rfc8439_chacha20_xor(key, 1, nonce, ciphertext))
}

fn derive_fqmf2_aead_key(
    master_key: &[u8],
    purpose: &str,
    key_version: u16,
    hkdf_salt: &[u8; 16],
) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(hkdf_salt), master_key);
    let mut info = Vec::with_capacity(40 + purpose.len());
    info.extend_from_slice(b"ferqora-fqmf2-chacha20poly1305|");
    info.extend_from_slice(purpose.as_bytes());
    info.extend_from_slice(b"|");
    info.extend_from_slice(&key_version.to_be_bytes());
    let mut key = [0u8; 32];
    hk.expand(&info, &mut key)
        .expect("32-byte HKDF output is valid");
    key
}

/// Encrypts a secret into the standard `FQMF2` envelope (`RFC 8439 ChaCha20-Poly1305 AEAD` +
/// `HKDF-SHA256` per-record key derivation + canonical AAD binding `owner_id`, `subject_id`, `purpose`, `key_version`).
///
/// Binary layout:
/// `FQMF2` (5B) || `format_version=2` (1B) || `key_version:u16 BE` (2B) ||
/// `hkdf_salt` (16B) || `nonce` (12B) || `ciphertext` (NB) || `poly1305_tag` (16B).
pub fn encrypt_secret_aead_fqmf2(
    master_key: &[u8],
    ctx: SecretAeadContext<'_>,
    plaintext: &[u8],
) -> Result<Vec<u8>, DomainError> {
    validate_master_key_entropy(master_key)?;
    if ctx.key_version == 0 || ctx.purpose.is_empty() || plaintext.is_empty() {
        return Err(DomainError::Validation {
            code: "INVALID_AEAD_ENCRYPTION_INPUT",
            message: "Invalid key_version, purpose, or empty secret plaintext".to_string(),
        });
    }

    let mut hkdf_salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut hkdf_salt);
    OsRng.fill_bytes(&mut nonce);

    let aead_key = derive_fqmf2_aead_key(master_key, ctx.purpose, ctx.key_version, &hkdf_salt);
    let aad = ctx.to_canonical_aad_bytes();
    let (ciphertext, tag) = rfc8439_aead_encrypt(&aead_key, &nonce, &aad, plaintext);

    let mut blob = Vec::with_capacity(5 + 1 + 2 + 16 + 12 + ciphertext.len() + 16);
    blob.extend_from_slice(FQMF2_AEAD_MAGIC);
    blob.push(FQMF2_FORMAT_VERSION);
    blob.extend_from_slice(&ctx.key_version.to_be_bytes());
    blob.extend_from_slice(&hkdf_salt);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    blob.extend_from_slice(&tag);
    Ok(blob)
}

/// Decrypts and verifies a `FQMF2` AEAD envelope, failing closed on any tamper, AAD mismatch, or wrong key version.
pub fn decrypt_secret_aead_fqmf2(
    master_key: &[u8],
    expected_ctx: SecretAeadContext<'_>,
    blob: &[u8],
) -> Result<Vec<u8>, DomainError> {
    validate_master_key_entropy(master_key)?;
    let min_len = 5 + 1 + 2 + 16 + 12 + 1 + 16;
    if blob.len() < min_len || &blob[..5] != FQMF2_AEAD_MAGIC || blob[5] != FQMF2_FORMAT_VERSION {
        return Err(DomainError::Unauthorized {
            code: "MFA_SECRET_DECRYPTION_FAILED",
            message: "Malformed or unsupported FQMF2 secret envelope".to_string(),
        });
    }

    let key_version = u16::from_be_bytes([blob[6], blob[7]]);
    if key_version != expected_ctx.key_version {
        return Err(DomainError::Unauthorized {
            code: "MFA_KEY_VERSION_MISMATCH",
            message: "Secret envelope key version does not match active key version".to_string(),
        });
    }

    let mut hkdf_salt = [0u8; 16];
    hkdf_salt.copy_from_slice(&blob[8..24]);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&blob[24..36]);

    let tag_start = blob.len() - 16;
    let ciphertext = &blob[36..tag_start];
    let mut provided_tag = [0u8; 16];
    provided_tag.copy_from_slice(&blob[tag_start..]);

    let aead_key = derive_fqmf2_aead_key(master_key, expected_ctx.purpose, key_version, &hkdf_salt);
    let aad = expected_ctx.to_canonical_aad_bytes();
    rfc8439_aead_decrypt(&aead_key, &nonce, &aad, ciphertext, &provided_tag).map_err(|_| {
        DomainError::Unauthorized {
            code: "MFA_SECRET_DECRYPTION_FAILED",
            message: "Secret AEAD authentication tag verification failed".to_string(),
        }
    })
}

/// Returns `true` if `blob` is a legacy `FQMF1` envelope requiring upgrade to `FQMF2`.
#[must_use]
pub fn is_fqmf1_legacy_ciphertext(blob: &[u8]) -> bool {
    blob.len() >= 5 && &blob[..5] == FQMF1_LEGACY_MAGIC
}

/// Encrypts a TOTP secret using the standard `FQMF2` RFC 8439 ChaCha20-Poly1305 AEAD envelope
/// bound to `(user_id, factor_id, purpose="totp_secret", key_version)`.
pub fn encrypt_totp_secret_for_factor(
    master_key: &[u8],
    key_version: u16,
    user_id: UserId,
    factor_id: Uuid,
    plaintext_secret: &[u8],
) -> Result<Vec<u8>, DomainError> {
    encrypt_secret_aead_fqmf2(
        master_key,
        SecretAeadContext {
            purpose: "totp_secret",
            key_version,
            owner_id: user_id.as_uuid(),
            subject_id: factor_id,
        },
        plaintext_secret,
    )
}

/// Encrypts a TOTP secret using the standard `FQMF2` RFC 8439 ChaCha20-Poly1305 AEAD envelope.
pub fn encrypt_totp_secret(
    master_key: &[u8],
    key_version: u16,
    user_id: UserId,
    plaintext_secret: &[u8],
) -> Result<Vec<u8>, DomainError> {
    encrypt_totp_secret_for_factor(
        master_key,
        key_version,
        user_id,
        user_id.as_uuid(),
        plaintext_secret,
    )
}

/// Decrypts a TOTP secret from either `FQMF2` (preferred standard RFC 8439 AEAD) or legacy `FQMF1`
/// (for backward-compatible migration of existing records). Fails closed on any mismatch or tamper.
pub fn decrypt_totp_secret_for_factor(
    master_key: &[u8],
    expected_key_version: u16,
    user_id: UserId,
    factor_id: Uuid,
    blob: &[u8],
) -> Result<Vec<u8>, DomainError> {
    if blob.len() >= 5 && &blob[..5] == FQMF2_AEAD_MAGIC {
        let primary = decrypt_secret_aead_fqmf2(
            master_key,
            SecretAeadContext {
                purpose: "totp_secret",
                key_version: expected_key_version,
                owner_id: user_id.as_uuid(),
                subject_id: factor_id,
            },
            blob,
        );
        if primary.is_ok() || factor_id == user_id.as_uuid() {
            return primary;
        }
        // Fallback only for user-bound FQMF2 ciphertexts created via `encrypt_totp_secret`
        return decrypt_secret_aead_fqmf2(
            master_key,
            SecretAeadContext {
                purpose: "totp_secret",
                key_version: expected_key_version,
                owner_id: user_id.as_uuid(),
                subject_id: user_id.as_uuid(),
            },
            blob,
        );
    }

    decrypt_totp_secret_fqmf1_legacy(master_key, expected_key_version, user_id, blob)
}

/// Decrypts a TOTP secret (supports both `FQMF2` and legacy `FQMF1`).
pub fn decrypt_totp_secret(
    master_key: &[u8],
    expected_key_version: u16,
    user_id: UserId,
    blob: &[u8],
) -> Result<Vec<u8>, DomainError> {
    decrypt_totp_secret_for_factor(
        master_key,
        expected_key_version,
        user_id,
        user_id.as_uuid(),
        blob,
    )
}

/// Legacy `FQMF1` Encrypt-then-MAC producer retained solely for migration & backward-compatibility tests.
pub fn encrypt_totp_secret_fqmf1_legacy(
    master_key: &[u8],
    key_version: u16,
    user_id: UserId,
    plaintext_secret: &[u8],
) -> Result<Vec<u8>, DomainError> {
    validate_master_key_entropy(master_key)?;
    if key_version == 0 || plaintext_secret.is_empty() {
        return Err(DomainError::Validation {
            code: "INVALID_MFA_ENCRYPTION_INPUT",
            message: "Invalid key_version or empty TOTP secret".to_string(),
        });
    }

    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);

    let (enc_key, mac_key) = derive_totp_subkeys(master_key, key_version, &nonce);

    let mut keystream = vec![0u8; plaintext_secret.len()];
    let mut cipher_rng = ChaCha20Rng::from_seed(enc_key);
    cipher_rng.fill_bytes(&mut keystream);

    let ciphertext: Vec<u8> = plaintext_secret
        .iter()
        .zip(keystream.iter())
        .map(|(&p, &k)| p ^ k)
        .collect();

    let ver_bytes = key_version.to_be_bytes();
    let mut mac = HmacSha256::new_from_slice(&mac_key).expect("HMAC accepts any key size");
    mac.update(FQMF1_LEGACY_MAGIC);
    mac.update(&ver_bytes);
    mac.update(&nonce);
    mac.update(user_id.as_uuid().as_bytes());
    mac.update(&ciphertext);
    let tag = mac.finalize().into_bytes();

    let mut blob = Vec::with_capacity(5 + 2 + 24 + ciphertext.len() + 32);
    blob.extend_from_slice(FQMF1_LEGACY_MAGIC);
    blob.extend_from_slice(&ver_bytes);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    blob.extend_from_slice(&tag);
    Ok(blob)
}

fn decrypt_totp_secret_fqmf1_legacy(
    master_key: &[u8],
    expected_key_version: u16,
    user_id: UserId,
    blob: &[u8],
) -> Result<Vec<u8>, DomainError> {
    validate_master_key_entropy(master_key)?;
    let min_len = 5 + 2 + 24 + 1 + 32;
    if blob.len() < min_len || &blob[..5] != FQMF1_LEGACY_MAGIC {
        return Err(DomainError::Unauthorized {
            code: "MFA_SECRET_DECRYPTION_FAILED",
            message: "Malformed or unauthenticated TOTP secret ciphertext".to_string(),
        });
    }

    let ver_bytes: [u8; 2] = [blob[5], blob[6]];
    let key_version = u16::from_be_bytes(ver_bytes);
    if key_version != expected_key_version {
        return Err(DomainError::Unauthorized {
            code: "MFA_KEY_VERSION_MISMATCH",
            message: "TOTP ciphertext key version does not match active key version".to_string(),
        });
    }

    let nonce = &blob[7..31];
    let tag_start = blob.len() - 32;
    let ciphertext = &blob[31..tag_start];
    let provided_tag = &blob[tag_start..];

    let (enc_key, mac_key) = derive_totp_subkeys(master_key, key_version, nonce);

    let mut mac = HmacSha256::new_from_slice(&mac_key).expect("HMAC accepts any key size");
    mac.update(FQMF1_LEGACY_MAGIC);
    mac.update(&ver_bytes);
    mac.update(nonce);
    mac.update(user_id.as_uuid().as_bytes());
    mac.update(ciphertext);
    mac.verify_slice(provided_tag)
        .map_err(|_| DomainError::Unauthorized {
            code: "MFA_SECRET_DECRYPTION_FAILED",
            message: "TOTP secret authentication tag verification failed".to_string(),
        })?;

    let mut keystream = vec![0u8; ciphertext.len()];
    let mut cipher_rng = ChaCha20Rng::from_seed(enc_key);
    cipher_rng.fill_bytes(&mut keystream);

    let plaintext: Vec<u8> = ciphertext
        .iter()
        .zip(keystream.iter())
        .map(|(&c, &k)| c ^ k)
        .collect();
    Ok(plaintext)
}

/// Re-encrypts a TOTP secret from `(old_master_key, old_key_version)` into a fresh `FQMF2` envelope
/// under `(new_master_key, new_key_version)` (automatically upgrading legacy `FQMF1` ciphertexts).
pub fn rewrap_totp_secret(
    old_master_key: &[u8],
    old_key_version: u16,
    new_master_key: &[u8],
    new_key_version: u16,
    user_id: UserId,
    blob: &[u8],
) -> Result<Vec<u8>, DomainError> {
    let plaintext = decrypt_totp_secret(old_master_key, old_key_version, user_id, blob)?;
    encrypt_totp_secret(new_master_key, new_key_version, user_id, &plaintext)
}

/// Encrypts a webhook signing secret at rest using the standard `FQMF2` RFC 8439 ChaCha20-Poly1305 AEAD envelope
/// bound to `(store_id, subject_id, purpose="webhook_signing_secret", key_version)` (`P4-02-05`).
pub fn encrypt_webhook_signing_secret(
    master_key: &[u8],
    key_version: u16,
    store_id: StoreId,
    subject_id: Uuid,
    plaintext_secret: &[u8],
) -> Result<Vec<u8>, DomainError> {
    encrypt_secret_aead_fqmf2(
        master_key,
        SecretAeadContext {
            purpose: "webhook_signing_secret",
            key_version,
            owner_id: store_id.as_uuid(),
            subject_id,
        },
        plaintext_secret,
    )
}

/// Decrypts a webhook signing secret stored in a `FQMF2` AEAD envelope (`P4-02-05`).
pub fn decrypt_webhook_signing_secret(
    master_key: &[u8],
    expected_key_version: u16,
    store_id: StoreId,
    subject_id: Uuid,
    blob: &[u8],
) -> Result<Vec<u8>, DomainError> {
    decrypt_secret_aead_fqmf2(
        master_key,
        SecretAeadContext {
            purpose: "webhook_signing_secret",
            key_version: expected_key_version,
            owner_id: store_id.as_uuid(),
            subject_id,
        },
        blob,
    )
}

fn derive_totp_subkeys(master_key: &[u8], key_version: u16, nonce: &[u8]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha256>::new(Some(nonce), master_key);
    let ver = key_version.to_be_bytes();

    let mut enc_info = [0u8; 21];
    enc_info[..19].copy_from_slice(b"ferqora-totp-enc-v1");
    enc_info[19..].copy_from_slice(&ver);

    let mut mac_info = [0u8; 21];
    mac_info[..19].copy_from_slice(b"ferqora-totp-mac-v1");
    mac_info[19..].copy_from_slice(&ver);

    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    hk.expand(&enc_info, &mut enc_key)
        .expect("32-byte HKDF output is valid");
    hk.expand(&mac_info, &mut mac_key)
        .expect("32-byte HKDF output is valid");
    (enc_key, mac_key)
}

#[must_use]
pub fn generate_recovery_codes() -> Vec<String> {
    let mut codes = Vec::with_capacity(8);
    let mut rand_bytes = [0u8; 12];
    for _ in 0..8 {
        OsRng.fill_bytes(&mut rand_bytes);
        let mut chars = String::with_capacity(19);
        chars.push_str("FQRC-");
        for (idx, &b) in rand_bytes.iter().enumerate() {
            if idx == 4 || idx == 8 {
                chars.push('-');
            }
            chars.push(char::from(RECOVERY_ALPHABET[(b & 0x1f) as usize]));
        }
        codes.push(chars);
    }
    codes
}

#[must_use]
pub fn hash_recovery_code(user_id: UserId, raw_code: &str) -> String {
    let normalized: String = raw_code
        .trim()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_uppercase();
    let mut hasher = Sha256::new();
    hasher.update(b"ferqora-mfa-recovery-v1:");
    hasher.update(user_id.as_uuid().as_bytes());
    hasher.update(b":");
    hasher.update(normalized.as_bytes());
    hex::encode(hasher.finalize())
}

#[must_use]
pub fn generate_prefixed_token(prefix: &str) -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("{prefix}{}", hex::encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rbac_enforces_deny_by_default_mfa_step_up_and_store_isolation() {
        let store_a = StoreId::new();
        let store_b = StoreId::new();
        let now = Utc::now();

        // CatalogManager has CatalogWrite but NOT RefundsApprove
        let catalog_mgr = PrincipalContext::StaffSession {
            session_id: SessionId::new(),
            user_id: UserId::new(),
            store_id: store_a,
            mfa_verified: true,
            step_up_verified_until: Some(now + Duration::minutes(10)),
            permissions: SystemRole::CatalogManager.default_permissions(),
        };

        assert!(RbacPolicyEnforcer::authorize_staff(
            &catalog_mgr,
            store_a,
            PermissionScope::CatalogWrite,
            now
        )
        .is_ok());

        // Cross-store access blocked
        assert!(matches!(
            RbacPolicyEnforcer::authorize_staff(
                &catalog_mgr,
                store_b,
                PermissionScope::CatalogRead,
                now
            ),
            Err(DomainError::Forbidden {
                code: "CROSS_STORE_ACCESS_DENIED",
                ..
            })
        ));

        // RefundsApprove denied to CatalogManager
        assert!(matches!(
            RbacPolicyEnforcer::authorize_staff(
                &catalog_mgr,
                store_a,
                PermissionScope::RefundsApprove,
                now
            ),
            Err(DomainError::Forbidden {
                code: "INSUFFICIENT_PERMISSION_SCOPE",
                ..
            })
        ));

        // Owner without step-up MFA is denied RefundsApprove
        let owner_no_step_up = PrincipalContext::StaffSession {
            session_id: SessionId::new(),
            user_id: UserId::new(),
            store_id: store_a,
            mfa_verified: true,
            step_up_verified_until: None,
            permissions: SystemRole::Owner.default_permissions(),
        };
        assert!(matches!(
            RbacPolicyEnforcer::authorize_staff(
                &owner_no_step_up,
                store_a,
                PermissionScope::RefundsApprove,
                now
            ),
            Err(DomainError::Forbidden {
                code: "STEP_UP_MFA_REQUIRED",
                ..
            })
        ));
    }

    #[test]
    fn password_hashing_totp_rfc6238_and_etm_secret_encryption_roundtrip() {
        // 1. Password hashing & legacy v1 rehash detection
        let pw = "CorrectHorseBatteryStaple!2026";
        let h2 = hash_password(pw).unwrap();
        let out2 = verify_password_constant_time(pw, &h2);
        assert!(out2.valid);
        assert!(!out2.needs_rehash);
        assert!(!verify_password_constant_time("WrongPassword!2026", &h2).valid);

        let salt = [7u8; 16];
        let h1 =
            hash_password_with_params(pw, PASSWORD_HASH_VERSION_V1, PBKDF2_ITERATIONS_V1, &salt);
        let out1 = verify_password_constant_time(pw, &h1);
        assert!(out1.valid);
        assert!(out1.needs_rehash);

        // 2. RFC 6238 TOTP & replay protection
        let secret = generate_totp_secret();
        let b32 = base32_encode(&secret);
        let decoded = base32_decode(&b32).unwrap();
        assert_eq!(decoded, secret);

        let ts = 1_700_000_000_i64;
        let code = compute_totp_code(&secret, ts).unwrap();
        let step = verify_totp_code_with_replay_guard(&secret, &code, ts + 10, 1, None).unwrap();
        assert_eq!(step, ts.div_euclid(30));

        // Replay of the same or earlier time step must fail
        assert!(matches!(
            verify_totp_code_with_replay_guard(&secret, &code, ts + 15, 1, Some(step)),
            Err(DomainError::Unauthorized {
                code: "MFA_CODE_REPLAYED",
                ..
            })
        ));

        // 3. Authenticated TOTP secret encryption at rest + key rotation + tamper/AAD rejection
        let master_v1 = b"master_key_v1_with_at_least_32_bytes_entropy!!";
        let master_v2 = b"master_key_v2_rotated_with_32_bytes_entropy!!!";
        let user_a = UserId::new();
        let user_b = UserId::new();

        let blob_v1 = encrypt_totp_secret(master_v1, 1, user_a, &secret).unwrap();
        assert!(!blob_v1.windows(secret.len()).any(|w| w == secret));
        let dec_v1 = decrypt_totp_secret(master_v1, 1, user_a, &blob_v1).unwrap();
        assert_eq!(dec_v1, secret);

        // Cross-user AAD substitution rejected
        assert!(decrypt_totp_secret(master_v1, 1, user_b, &blob_v1).is_err());
        // Wrong key rejected
        assert!(decrypt_totp_secret(master_v2, 1, user_a, &blob_v1).is_err());

        // Key rotation rewrap v1 -> v2 (produces FQMF2)
        let blob_v2 = rewrap_totp_secret(master_v1, 1, master_v2, 2, user_a, &blob_v1).unwrap();
        assert_eq!(&blob_v2[..5], b"FQMF2");
        let dec_v2 = decrypt_totp_secret(master_v2, 2, user_a, &blob_v2).unwrap();
        assert_eq!(dec_v2, secret);

        // Legacy FQMF1 backward compatibility & upgrade to FQMF2
        let legacy_fqmf1 = encrypt_totp_secret_fqmf1_legacy(master_v1, 1, user_a, &secret).unwrap();
        assert!(is_fqmf1_legacy_ciphertext(&legacy_fqmf1));
        assert_eq!(
            decrypt_totp_secret(master_v1, 1, user_a, &legacy_fqmf1).unwrap(),
            secret
        );
        let migrated_fqmf2 =
            rewrap_totp_secret(master_v1, 1, master_v1, 1, user_a, &legacy_fqmf1).unwrap();
        assert_eq!(&migrated_fqmf2[..5], b"FQMF2");
        assert_eq!(
            decrypt_totp_secret(master_v1, 1, user_a, &migrated_fqmf2).unwrap(),
            secret
        );
    }

    #[test]
    fn rfc8439_chacha20_poly1305_matches_official_ietf_test_vectors() {
        // Official IETF RFC 8439 Section 2.8.2 AEAD_CHACHA20_POLY1305 test vector
        let key: [u8; 32] =
            hex::decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .unwrap()
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = hex::decode("070000004041424344454647")
            .unwrap()
            .try_into()
            .unwrap();
        let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
        let plaintext =
            b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

        let expected_ct = hex::decode(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b6116",
        )
        .unwrap();
        let expected_tag: [u8; 16] = hex::decode("1ae10b594f09e26a7e902ecbd0600691")
            .unwrap()
            .try_into()
            .unwrap();

        let (ct, tag) = rfc8439_aead_encrypt(&key, &nonce, &aad, plaintext);
        assert_eq!(ct, expected_ct);
        assert_eq!(tag, expected_tag);

        let dec = rfc8439_aead_decrypt(&key, &nonce, &aad, &ct, &tag).unwrap();
        assert_eq!(dec, plaintext);

        // Tampered ciphertext byte must fail authentication
        let mut tampered_ct = ct.clone();
        tampered_ct[0] ^= 0x01;
        assert!(rfc8439_aead_decrypt(&key, &nonce, &aad, &tampered_ct, &tag).is_err());

        // Modified AAD must fail authentication
        let mut bad_aad = aad.clone();
        bad_aad[0] ^= 0x80;
        assert!(rfc8439_aead_decrypt(&key, &nonce, &bad_aad, &ct, &tag).is_err());
    }
}
