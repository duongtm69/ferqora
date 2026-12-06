//! Wave 3 M3.6: Enterprise OIDC/SAML SSO Providers & SCIM 2.0 User Provisioning (`enterprise_sso.rs`).

use chrono::{DateTime, Utc};
use ferqora_foundation::{DomainError, RequestId, StoreId, UserId};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use ferqora_store::StoreScopeGuard;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use uuid::Uuid;

use crate::{decrypt_secret_aead_fqmf2, encrypt_secret_aead_fqmf2, SecretAeadContext};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnterpriseSsoProviderView {
    pub id: Uuid,
    pub store_id: StoreId,
    pub provider_kind: String,
    pub slug: String,
    pub issuer_url: String,
    pub client_id: String,
    pub has_secret: bool,
    pub secret_hint: Option<String>,
    pub enabled: bool,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScimUserView {
    pub id: Uuid,
    pub external_id: String,
    pub email: String,
    pub full_name: String,
    pub role_slug: String,
    pub active: bool,
    pub linked_user_id: Option<UserId>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertSsoProviderInput {
    pub provider_kind: String,
    pub slug: String,
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ScimUpsertUserInput {
    pub external_id: String,
    pub email: String,
    pub full_name: String,
    pub role_slug: String,
    pub active: bool,
}

pub struct PgEnterpriseIdentityRepository;

impl PgEnterpriseIdentityRepository {
    pub async fn upsert_sso_provider(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        master_key: &[u8],
        input: &UpsertSsoProviderInput,
    ) -> Result<EnterpriseSsoProviderView, DomainError> {
        let kind = input.provider_kind.trim().to_ascii_lowercase();
        if !matches!(kind.as_str(), "oidc" | "saml") {
            return Err(DomainError::Validation {
                code: "INVALID_SSO_PROVIDER_KIND",
                message: "provider_kind must be oidc or saml".to_string(),
            });
        }
        let issuer = input.issuer_url.trim();
        if !issuer.starts_with("https://")
            || issuer.len() < 12
            || issuer.contains(char::is_whitespace)
        {
            return Err(DomainError::Validation {
                code: "SSO_HTTPS_REQUIRED",
                message: "SSO issuer_url must be a valid https:// URL".to_string(),
            });
        }
        let slug = input.slug.trim().to_ascii_lowercase();
        let store_uuid = scope.store_id().as_uuid();

        let (ct_opt, hint_opt): (Option<Vec<u8>>, Option<String>) = if let Some(sec) = input
            .client_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let ct = encrypt_secret_aead_fqmf2(
                master_key,
                SecretAeadContext {
                    purpose: "enterprise_sso_secret_v1",
                    key_version: 1,
                    owner_id: store_uuid,
                    subject_id: store_uuid,
                },
                sec.as_bytes(),
            )?;
            let suffix: String = sec
                .chars()
                .rev()
                .take(4)
                .collect::<String>()
                .chars()
                .rev()
                .collect();
            (Some(ct), Some(format!("****{suffix}")))
        } else {
            (None, None)
        };

        let mut tx = pool.begin().await?;
        let (pid, has_secret, ret_hint, updated_at): (Uuid, bool, Option<String>, DateTime<Utc>) =
            sqlx::query_as(
                r#"
                INSERT INTO enterprise_sso_providers (
                    id, store_id, provider_kind, slug, issuer_url, client_id,
                    client_secret_ciphertext, secret_hint, enabled, updated_by, updated_at
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())
                ON CONFLICT (store_id, slug) DO UPDATE SET
                    provider_kind = EXCLUDED.provider_kind,
                    issuer_url = EXCLUDED.issuer_url,
                    client_id = EXCLUDED.client_id,
                    client_secret_ciphertext = COALESCE(EXCLUDED.client_secret_ciphertext, enterprise_sso_providers.client_secret_ciphertext),
                    secret_hint = COALESCE(EXCLUDED.secret_hint, enterprise_sso_providers.secret_hint),
                    enabled = EXCLUDED.enabled,
                    updated_by = EXCLUDED.updated_by,
                    updated_at = now()
                RETURNING id, (client_secret_ciphertext IS NOT NULL), secret_hint, updated_at
                "#,
            )
            .bind(Uuid::new_v4())
            .bind(store_uuid)
            .bind(&kind)
            .bind(&slug)
            .bind(input.issuer_url.trim())
            .bind(input.client_id.trim())
            .bind(ct_opt.as_deref())
            .bind(hint_opt.as_deref())
            .bind(input.enabled)
            .bind(actor_id.as_uuid())
            .fetch_one(&mut *tx)
            .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: "enterprise.sso.upserted".to_string(),
                target_type: "enterprise_sso_provider".to_string(),
                target_id: pid.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({ "provider_kind": kind, "slug": slug, "enabled": input.enabled }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(EnterpriseSsoProviderView {
            id: pid,
            store_id: scope.store_id(),
            provider_kind: kind,
            slug,
            issuer_url: input.issuer_url.trim().to_string(),
            client_id: input.client_id.trim().to_string(),
            has_secret,
            secret_hint: ret_hint,
            enabled: input.enabled,
            updated_at,
        })
    }

    pub async fn decrypt_sso_secret(
        pool: &PgPool,
        scope: StoreScopeGuard,
        master_key: &[u8],
        slug: &str,
    ) -> Result<Option<String>, DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let row: Option<(Vec<u8>,)> = sqlx::query_as(
            "SELECT client_secret_ciphertext FROM enterprise_sso_providers WHERE store_id = $1 AND slug = $2 AND client_secret_ciphertext IS NOT NULL",
        )
        .bind(store_uuid)
        .bind(slug.trim().to_ascii_lowercase())
        .fetch_optional(pool)
        .await?;
        let Some((blob,)) = row else {
            return Ok(None);
        };
        let plain = decrypt_secret_aead_fqmf2(
            master_key,
            SecretAeadContext {
                purpose: "enterprise_sso_secret_v1",
                key_version: 1,
                owner_id: store_uuid,
                subject_id: store_uuid,
            },
            &blob,
        )?;
        Ok(Some(String::from_utf8_lossy(&plain).to_string()))
    }

    pub async fn scim_upsert_user(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &ScimUpsertUserInput,
    ) -> Result<ScimUserView, DomainError> {
        let role = input.role_slug.trim();
        if !matches!(
            role,
            "owner"
                | "store_admin"
                | "catalog_manager"
                | "orders_agent"
                | "finance_auditor"
                | "support_agent"
        ) {
            return Err(DomainError::Validation {
                code: "INVALID_SCIM_ROLE",
                message: format!("Unsupported SCIM role_slug '{role}'"),
            });
        }
        let email = input.email.trim().to_ascii_lowercase();
        let store_uuid = scope.store_id().as_uuid();
        let mut tx = pool.begin().await?;

        // Link existing user or provision federated staff user
        let existing_uid: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM users WHERE email = $1 FOR UPDATE")
                .bind(&email)
                .fetch_optional(&mut *tx)
                .await?;
        let user_id = if let Some((uid,)) = existing_uid {
            let next_status = if input.active { "active" } else { "disabled" };
            sqlx::query(
                "UPDATE users SET full_name = $1, status = $2, updated_at = now() WHERE id = $3",
            )
            .bind(input.full_name.trim())
            .bind(next_status)
            .bind(uid)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "UPDATE staff_memberships SET active = $1 WHERE store_id = $2 AND user_id = $3",
            )
            .bind(input.active)
            .bind(store_uuid)
            .bind(uid)
            .execute(&mut *tx)
            .await?;
            if !input.active {
                sqlx::query(
                    "UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL",
                )
                .bind(uid)
                .execute(&mut *tx)
                .await?;
            }
            uid
        } else {
            let uid = Uuid::new_v4();
            let next_status = if input.active { "active" } else { "disabled" };
            sqlx::query(
                "INSERT INTO users (id, email, password_hash, full_name, status, mfa_enforced) VALUES ($1, $2, '$sso-federated$disabled', $3, $4, true)",
            )
            .bind(uid)
            .bind(&email)
            .bind(input.full_name.trim())
            .bind(next_status)
            .execute(&mut *tx)
            .await?;
            uid
        };

        let (scim_id, updated_at): (Uuid, DateTime<Utc>) = sqlx::query_as(
            r#"
            INSERT INTO scim_directory_users (
                id, store_id, external_id, email, full_name, role_slug, active, linked_user_id, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now())
            ON CONFLICT (store_id, external_id) DO UPDATE SET
                email = EXCLUDED.email,
                full_name = EXCLUDED.full_name,
                role_slug = EXCLUDED.role_slug,
                active = EXCLUDED.active,
                linked_user_id = EXCLUDED.linked_user_id,
                updated_at = now()
            RETURNING id, updated_at
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(store_uuid)
        .bind(input.external_id.trim())
        .bind(&email)
        .bind(input.full_name.trim())
        .bind(role)
        .bind(input.active)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.as_uuid().to_string(),
                action: if input.active {
                    "scim.user.provisioned"
                } else {
                    "scim.user.deactivated"
                }
                .to_string(),
                target_type: "scim_user".to_string(),
                target_id: scim_id.to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({ "email": email, "active": input.active }),
            },
        )
        .await?;
        tx.commit().await?;

        Ok(ScimUserView {
            id: scim_id,
            external_id: input.external_id.trim().to_string(),
            email,
            full_name: input.full_name.trim().to_string(),
            role_slug: role.to_string(),
            active: input.active,
            linked_user_id: Some(UserId::from_uuid(user_id)),
            updated_at,
        })
    }
}
