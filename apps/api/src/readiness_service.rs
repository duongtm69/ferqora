//! Read-Only Cross-Domain Global Market Readiness Aggregation Service (`apps/api`, L4).
//!
//! Architecture & DAG Invariants (`P5-12G-02` / `P5-12G-03` / `P5-12G-00-R1`):
//! - Lives in L4 (`apps/api`) so `ferqora-store` (L1) NEVER depends on L2/L3 domain crates.
//! - Executes every query strictly inside an explicit PostgreSQL `READ ONLY` transaction
//!   (`SET TRANSACTION READ ONLY`). Any accidental write fails immediately at the DB driver level.
//! - Reads ONLY existing authoritative tables; NEVER writes audit rows, NEVER mutates
//!   `readiness_evidence_records`, `owner_approval_records`, or `platform_country_readiness`.
//! - NEVER selects credential ciphertext columns (`secret_key_ciphertext`, `webhook_secret_ciphertext`,
//!   `encrypted_credentials_b64`, `credentials_encrypted`) or customer PII.
//! - Delegates 100% of readiness evaluation logic to pure L0 `GlobalMarketReadinessEvaluator`.
//! - Derives `ReleaseGovernancePosture` strictly server-side from verified DB governance state
//!   (fail-closed when unverified; NEVER from client HTTP query parameters or headers).

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, NaiveDate, Utc};
use ferqora_foundation::{
    CountryCode, CountryPromotionGate, CountryReadinessState, CountryRegistrySnapshot,
    CurrencySettlementMode, DomainError, EvidenceRecordSnapshot, FulfillmentMode,
    FxProviderSnapshot, GlobalMarketReadinessEvaluation, GlobalMarketReadinessEvaluator,
    MerchantDefaultRegionPolicy, MerchantSalesRegionPolicy, OwnerApprovalSnapshot,
    ParityDisclosures, PaymentProviderSnapshot, PaymentRailMode, PlatformCountryEvaluationInput,
    PlatformCountryReadinessSnapshot, PlatformHardBlockSnapshot, PlatformReleaseGovernanceInput,
    PrivacyRegionPolicySnapshot, PrivacyRetentionPolicySnapshot, ProductKind,
    ProductMarketRestriction, ReadinessDomain, ReadinessStatus, ReleaseAction,
    SanctionsAdapterSnapshot, ShippingCoverageSnapshot, StoreFxPolicySnapshot, StoreId,
    StoreLocalizationSnapshot, StoreMarketConfigSnapshot, StoreMarketEvaluationInput,
    StripeConfigSnapshot, TaxJurisdictionSnapshot, TaxProviderSnapshot, UserId,
};
use serde::Serialize;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

pub const READINESS_API_CONTRACT_VERSION: &str = "p5-12g-03.v1";
pub const READINESS_MATRIX_MAX_LIMIT: u32 = 50;
pub const READINESS_LIST_MAX_LIMIT: u32 = 100;

/// Explicit typed request for evaluating Scope B (`StoreMarket`) from live PostgreSQL state.
#[derive(Debug, Clone)]
pub struct StoreMarketReadinessRequest {
    pub store_id: StoreId,
    pub country_code: String,
    pub subdivision_code: Option<String>,
    pub product_kinds: Vec<ProductKind>,
    pub fulfillment_mode: FulfillmentMode,
    pub payment_rail_mode: PaymentRailMode,
    pub currency_settlement_mode: CurrencySettlementMode,
}

/// Explicit factual GitHub/release posture passed into Scope C (`PlatformReleaseGovernance`).
/// Defaults strictly to FERQORA's current quarantined private-Free posture.
#[derive(Debug, Clone, Copy)]
pub struct ReleaseGovernancePosture {
    pub has_server_side_branch_protection: bool,
    pub has_server_side_env_protection: bool,
    pub release_workflow_quarantined: bool,
}

impl Default for ReleaseGovernancePosture {
    fn default() -> Self {
        Self {
            has_server_side_branch_protection: false,
            has_server_side_env_protection: false,
            release_workflow_quarantined: true,
        }
    }
}

pub struct GlobalReadinessAggregationService;

impl GlobalReadinessAggregationService {
    /// Evaluates Scope A (`PlatformCountry`) in a strict PostgreSQL `READ ONLY` transaction.
    pub async fn evaluate_platform_country(
        pool: &PgPool,
        country_code: &str,
        subdivision_code: Option<&str>,
        evaluated_at: DateTime<Utc>,
    ) -> Result<GlobalMarketReadinessEvaluation, DomainError> {
        let mut tx = begin_read_only_tx(pool).await?;
        let input = load_platform_country_input_in_tx(
            &mut tx,
            country_code,
            subdivision_code,
            evaluated_at,
        )
        .await?;
        tx.rollback().await?;
        Ok(GlobalMarketReadinessEvaluator::evaluate_platform_country(
            &input,
        ))
    }

    /// Evaluates Scope B (`StoreMarket`) in a strict PostgreSQL `READ ONLY` transaction.
    pub async fn evaluate_store_market(
        pool: &PgPool,
        request: &StoreMarketReadinessRequest,
        evaluated_at: DateTime<Utc>,
    ) -> Result<GlobalMarketReadinessEvaluation, DomainError> {
        let mut tx = begin_read_only_tx(pool).await?;
        let platform_country_input = load_platform_country_input_in_tx(
            &mut tx,
            &request.country_code,
            request.subdivision_code.as_deref(),
            evaluated_at,
        )
        .await?;
        let store_snapshot =
            load_store_market_snapshot_in_tx(&mut tx, request.store_id, &request.country_code)
                .await?;
        tx.rollback().await?;

        let eval_input = StoreMarketEvaluationInput {
            evaluated_at,
            store_id: request.store_id,
            country_code: request.country_code.trim().to_ascii_uppercase(),
            subdivision_code: request.subdivision_code.clone(),
            product_kinds: request.product_kinds.clone(),
            fulfillment_mode: request.fulfillment_mode,
            payment_rail_mode: request.payment_rail_mode,
            currency_settlement_mode: request.currency_settlement_mode.clone(),
            platform_country_input,
            store_snapshot,
        };
        Ok(GlobalMarketReadinessEvaluator::evaluate_store_market(
            &eval_input,
        ))
    }

    /// Evaluates Scope C (`PlatformReleaseGovernance`) in a strict PostgreSQL `READ ONLY` transaction.
    pub async fn evaluate_release_governance(
        pool: &PgPool,
        release_action: ReleaseAction,
        posture: ReleaseGovernancePosture,
        evaluated_at: DateTime<Utc>,
    ) -> Result<GlobalMarketReadinessEvaluation, DomainError> {
        let mut tx = begin_read_only_tx(pool).await?;
        let owner_approvals = load_owner_approvals_in_tx(&mut tx).await?;
        let evidence_records =
            load_evidence_records_in_tx(&mut tx, "platform_release_governance", None, None).await?;
        tx.rollback().await?;

        let eval_input = PlatformReleaseGovernanceInput {
            evaluated_at,
            release_action,
            owner_approvals,
            evidence_records,
            has_server_side_branch_protection: posture.has_server_side_branch_protection,
            has_server_side_env_protection: posture.has_server_side_env_protection,
            release_workflow_quarantined: posture.release_workflow_quarantined,
        };
        Ok(GlobalMarketReadinessEvaluator::evaluate_release_governance(
            &eval_input,
        ))
    }
}

async fn begin_read_only_tx(pool: &PgPool) -> Result<Transaction<'_, Postgres>, DomainError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION READ ONLY")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

async fn load_owner_approvals_in_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<OwnerApprovalSnapshot>, DomainError> {
    let rows = sqlx::query(
        r#"
        SELECT
            r.id,
            r.decision_id,
            r.auth_id,
            CASE WHEN r.country_code IS NULL THEN NULL ELSE trim(r.country_code) END AS country_code,
            r.scope_code,
            r.event_kind,
            r.status,
            r.permitted_actions_json,
            r.prohibited_actions_json,
            r.approver_ref,
            r.approved_on,
            r.approved_at,
            r.expires_at,
            r.source_doc_path,
            trim(r.source_commit_sha) AS source_commit_sha,
            trim(r.source_doc_sha256) AS source_doc_sha256,
            EXISTS (
                SELECT 1
                  FROM owner_approval_records s
                 WHERE s.supersedes_record_id = r.id
            ) AS is_superseded_by_child
          FROM owner_approval_records r
         ORDER BY r.recorded_at ASC, r.id ASC
        "#,
    )
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let permitted_json: serde_json::Value = row.try_get("permitted_actions_json")?;
        let prohibited_json: serde_json::Value = row.try_get("prohibited_actions_json")?;
        out.push(OwnerApprovalSnapshot {
            id: row.try_get("id")?,
            decision_id: row.try_get("decision_id")?,
            auth_id: row.try_get("auth_id")?,
            country_code: row.try_get("country_code")?,
            scope_code: row.try_get("scope_code")?,
            event_kind: row.try_get("event_kind")?,
            status: row.try_get("status")?,
            permitted_actions: serde_json::from_value(permitted_json).unwrap_or_default(),
            prohibited_actions: serde_json::from_value(prohibited_json).unwrap_or_default(),
            approver_ref: row.try_get("approver_ref")?,
            approved_on: row.try_get("approved_on")?,
            approved_at: row.try_get("approved_at")?,
            expires_at: row.try_get("expires_at")?,
            source_doc_path: row.try_get("source_doc_path")?,
            source_commit_sha: row.try_get("source_commit_sha")?,
            source_doc_sha256: row.try_get("source_doc_sha256")?,
            is_superseded_by_child: row.try_get("is_superseded_by_child")?,
        });
    }
    Ok(out)
}

async fn load_evidence_records_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    scope: &str,
    store_id: Option<StoreId>,
    country_code: Option<&str>,
) -> Result<Vec<EvidenceRecordSnapshot>, DomainError> {
    let rows = sqlx::query(
        r#"
        SELECT
            e.id,
            e.evidence_code,
            e.readiness_scope,
            e.store_id,
            e.domain_id,
            CASE WHEN e.country_code IS NULL THEN NULL ELSE trim(e.country_code) END AS country_code,
            e.gate_id,
            e.external_gate_id,
            e.evidence_kind,
            e.status,
            e.reviewer_role,
            e.reviewer_identifier,
            e.artifact_uri_or_ref,
            CASE WHEN e.artifact_sha256 IS NULL THEN NULL ELSE trim(e.artifact_sha256) END AS artifact_sha256,
            e.conditions_json,
            e.verified_at,
            e.expires_at,
            e.revoked_at,
            e.superseded_at,
            EXISTS (
                SELECT 1
                  FROM readiness_evidence_records s
                 WHERE s.supersedes_evidence_id = e.id
            ) AS is_superseded_by_child
          FROM readiness_evidence_records e
         WHERE e.readiness_scope = $1
           AND ($2::uuid IS NULL OR e.store_id = $2)
           AND ($3::text IS NULL OR trim(e.country_code) = $3)
         ORDER BY e.created_at ASC, e.id ASC
        "#,
    )
    .bind(scope)
    .bind(store_id.map(StoreId::as_uuid))
    .bind(country_code)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let store_uuid: Option<Uuid> = row.try_get("store_id")?;
        let conditions_json: serde_json::Value = row.try_get("conditions_json")?;
        out.push(EvidenceRecordSnapshot {
            id: row.try_get("id")?,
            evidence_code: row.try_get("evidence_code")?,
            readiness_scope: row.try_get("readiness_scope")?,
            store_id: store_uuid.map(StoreId::from_uuid),
            domain_id: row.try_get("domain_id")?,
            country_code: row.try_get("country_code")?,
            gate_id: row.try_get("gate_id")?,
            external_gate_id: row.try_get("external_gate_id")?,
            evidence_kind: row.try_get("evidence_kind")?,
            status: row.try_get("status")?,
            reviewer_role: row.try_get("reviewer_role")?,
            reviewer_identifier: row.try_get("reviewer_identifier")?,
            artifact_uri_or_ref: row.try_get("artifact_uri_or_ref")?,
            artifact_sha256: row.try_get("artifact_sha256")?,
            conditions: serde_json::from_value(conditions_json).unwrap_or_default(),
            verified_at: row.try_get("verified_at")?,
            expires_at: row.try_get("expires_at")?,
            revoked_at: row.try_get("revoked_at")?,
            superseded_at: row.try_get("superseded_at")?,
            is_superseded_by_child: row.try_get("is_superseded_by_child")?,
        });
    }
    Ok(out)
}

async fn load_platform_country_input_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    raw_country_code: &str,
    subdivision_code: Option<&str>,
    evaluated_at: DateTime<Utc>,
) -> Result<PlatformCountryEvaluationInput, DomainError> {
    let cc = raw_country_code.trim().to_ascii_uppercase();

    // 1. Country registry row (+ optional subdivision lookup)
    let reg_row: Option<(String, String, bool, String)> = sqlx::query_as(
        r#"
        SELECT trim(code), lifecycle_status, has_iso3166_2_subdivisions, dataset_version
          FROM countries
         WHERE trim(code) = $1
        "#,
    )
    .bind(&cc)
    .fetch_optional(&mut **tx)
    .await?;

    let subdivision_known = if let Some(sub) = subdivision_code {
        let sub_norm = sub.trim().to_ascii_uppercase();
        let (exists,): (bool,) = sqlx::query_as(
            r#"
            SELECT EXISTS (
                SELECT 1
                  FROM country_subdivisions
                 WHERE trim(country_code) = $1
                   AND upper(code) = $2
            )
            "#,
        )
        .bind(&cc)
        .bind(&sub_norm)
        .fetch_one(&mut **tx)
        .await?;
        Some(exists)
    } else {
        None
    };

    let country_registry =
        reg_row.map(
            |(code, lifecycle_status, has_sub, dataset_version)| CountryRegistrySnapshot {
                country_code: code,
                lifecycle_status,
                has_iso3166_2_subdivisions: has_sub,
                subdivision_known,
                dataset_version,
            },
        );

    // 2. Platform hard blocks
    type HardBlockRow = (
        String,
        Option<String>,
        String,
        bool,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
    );
    let hb_rows: Vec<HardBlockRow> = sqlx::query_as(
        r#"
        SELECT trim(country_code), subdivision_code, reason_code, active, effective_from, effective_until
          FROM platform_hard_blocks
         WHERE trim(country_code) = $1
         ORDER BY created_at ASC, id ASC
        "#,
    )
    .bind(&cc)
    .fetch_all(&mut **tx)
    .await?;
    let hard_blocks = hb_rows
        .into_iter()
        .map(
            |(
                country_code,
                subdivision_code,
                reason_code,
                active,
                effective_from,
                effective_until,
            )| {
                PlatformHardBlockSnapshot {
                    country_code,
                    subdivision_code,
                    reason_code,
                    active,
                    effective_from,
                    effective_until,
                }
            },
        )
        .collect();

    // 3. Stored `platform_country_readiness` (read-only; never mutated by evaluation)
    type StoredReadinessRow = (
        String,
        String,
        Option<Uuid>,
        Option<String>,
        serde_json::Value,
    );
    let pr_row: Option<StoredReadinessRow> = sqlx::query_as(
        r#"
        SELECT
            trim(country_code), readiness_state, owner_approval_id,
            owner_authorization_ref, required_conditions
          FROM platform_country_readiness
         WHERE trim(country_code) = $1
        "#,
    )
    .bind(&cc)
    .fetch_optional(&mut **tx)
    .await?;
    let stored_readiness = match pr_row {
        Some((code, state_str, owner_approval_id, owner_authorization_ref, req_cond_json)) => {
            Some(PlatformCountryReadinessSnapshot {
                country_code: code,
                stored_readiness_state: CountryReadinessState::parse(&state_str)?,
                owner_approval_id,
                owner_authorization_ref,
                required_conditions: serde_json::from_value(req_cond_json).unwrap_or_default(),
            })
        }
        None => None,
    };

    // 4. Platform-country evidence records (STRICTLY excludes store_market records)
    let evidence_records =
        load_evidence_records_in_tx(tx, "platform_country", None, Some(&cc)).await?;

    // 5. Owner approval records
    let owner_approvals = load_owner_approvals_in_tx(tx).await?;

    Ok(PlatformCountryEvaluationInput {
        evaluated_at,
        country_code: cc,
        subdivision_code: subdivision_code.map(str::to_string),
        country_registry,
        hard_blocks,
        stored_readiness,
        sanctions_adapter: SanctionsAdapterSnapshot::unconfigured_offline(),
        evidence_records,
        owner_approvals,
        // GAP-06: dedicated `payment_disputes` lifecycle table is a separate future workstream
        has_payment_dispute_lifecycle_ops: false,
    })
}

async fn load_store_market_snapshot_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    store_id: StoreId,
    raw_country_code: &str,
) -> Result<StoreMarketConfigSnapshot, DomainError> {
    let store_uuid = store_id.as_uuid();
    let cc = raw_country_code.trim().to_ascii_uppercase();

    // 1. Store base currency
    let (store_base_currency,): (String,) =
        sqlx::query_as("SELECT trim(default_currency) FROM stores WHERE id = $1")
            .bind(store_uuid)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(|| DomainError::NotFound {
                code: "STORE_NOT_FOUND",
                message: format!("Store '{store_uuid}' not found"),
            })?;

    // 2. Merchant sales-region policy
    type MerchantPolicyRow = (
        String,
        Vec<String>,
        Vec<String>,
        serde_json::Value,
        serde_json::Value,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
        i64,
        DateTime<Utc>,
    );
    let mp_row: Option<MerchantPolicyRow> = sqlx::query_as(
        r#"
        SELECT
            default_policy, allowed_countries, blocked_countries,
            subdivision_restrictions_json, required_conditions,
            effective_from, effective_until, policy_version, updated_at
          FROM store_market_access_policies
         WHERE store_id = $1
        "#,
    )
    .bind(store_uuid)
    .fetch_optional(&mut **tx)
    .await?;
    let merchant_policy = match mp_row {
        Some((
            def_str,
            allowed,
            blocked,
            sub_json,
            req_cond_json,
            eff_from,
            eff_until,
            policy_version,
            updated_at,
        )) => Some(MerchantSalesRegionPolicy {
            store_id,
            policy_version,
            default_policy: MerchantDefaultRegionPolicy::parse(&def_str)?,
            allowed_countries: allowed,
            blocked_countries: blocked,
            subdivision_restrictions: serde_json::from_value(sub_json).unwrap_or_default(),
            required_conditions: serde_json::from_value(req_cond_json).unwrap_or_default(),
            effective_from: eff_from,
            effective_until: eff_until,
            updated_at,
        }),
        None => None,
    };

    // 3. Product market restrictions
    type ProdRestrRow = (
        Uuid,
        Uuid,
        Option<Uuid>,
        String,
        Vec<String>,
        Vec<String>,
        Vec<String>,
        serde_json::Value,
        bool,
        i64,
    );
    let prod_rows: Vec<ProdRestrRow> = sqlx::query_as(
        r#"
        SELECT
            id, product_id, variant_id, product_kind,
            allowed_countries, blocked_countries, blocked_subdivisions,
            required_conditions, active, policy_version
          FROM product_market_restrictions
         WHERE store_id = $1 AND active = true
         ORDER BY created_at ASC, id ASC
        "#,
    )
    .bind(store_uuid)
    .fetch_all(&mut **tx)
    .await?;
    let mut product_restrictions = Vec::with_capacity(prod_rows.len());
    for (
        id,
        product_id,
        variant_id,
        kind_str,
        allowed,
        blocked,
        blocked_subs,
        req_cond,
        active,
        policy_version,
    ) in prod_rows
    {
        product_restrictions.push(ProductMarketRestriction {
            id,
            store_id,
            product_id,
            variant_id,
            product_kind: ProductKind::parse(&kind_str)?,
            allowed_countries: allowed,
            blocked_countries: blocked,
            blocked_subdivisions: blocked_subs,
            required_conditions: serde_json::from_value(req_cond).unwrap_or_default(),
            active,
            policy_version,
        });
    }

    // 4. Tax jurisdiction & tax provider configs (ZERO credential columns selected)
    type TaxJurRow = (
        Uuid,
        String,
        String,
        String,
        String,
        String,
        bool,
        Option<Uuid>,
        Option<Uuid>,
    );
    let tax_jur_rows: Vec<TaxJurRow> = sqlx::query_as(
        r#"
        SELECT
            id, trim(country_code), region_code, status, tax_regime,
            provider_id, supports_b2b_reverse_charge,
            specialist_evidence_id, owner_approval_id
          FROM tax_jurisdiction_configs
         WHERE store_id = $1 AND trim(country_code) = $2
         ORDER BY created_at ASC, id ASC
        "#,
    )
    .bind(store_uuid)
    .bind(&cc)
    .fetch_all(&mut **tx)
    .await?;
    let tax_jurisdictions = tax_jur_rows
        .into_iter()
        .map(
            |(
                id,
                country_code,
                region_code,
                status,
                tax_regime,
                provider_id,
                supports_b2b_reverse_charge,
                specialist_evidence_id,
                owner_approval_id,
            )| TaxJurisdictionSnapshot {
                id,
                country_code,
                region_code,
                status,
                tax_regime,
                provider_id,
                supports_b2b_reverse_charge,
                specialist_evidence_id,
                owner_approval_id,
            },
        )
        .collect();

    type TaxProvRow = (
        Uuid,
        String,
        String,
        String,
        bool,
        Vec<String>,
        Option<Uuid>,
        Option<Uuid>,
    );
    let tax_prov_rows: Vec<TaxProvRow> = sqlx::query_as(
        r#"
        SELECT
            id, provider_id, lifecycle_state, health_status, fail_closed_on_outage,
            supported_countries, specialist_evidence_id, owner_approval_id
          FROM tax_provider_configs
         WHERE store_id = $1
         ORDER BY created_at ASC, id ASC
        "#,
    )
    .bind(store_uuid)
    .fetch_all(&mut **tx)
    .await?;
    let tax_providers = tax_prov_rows
        .into_iter()
        .map(
            |(
                id,
                provider_id,
                lifecycle_state,
                health_status,
                fail_closed_on_outage,
                supported_countries,
                specialist_evidence_id,
                owner_approval_id,
            )| TaxProviderSnapshot {
                id,
                provider_id,
                lifecycle_state,
                health_status,
                fail_closed_on_outage,
                supported_countries,
                specialist_evidence_id,
                owner_approval_id,
            },
        )
        .collect();

    // 5. Payment provider & Stripe configs (ZERO ciphertext/secret columns selected)
    type PayProvRow = (
        Uuid,
        String,
        String,
        Option<String>,
        Option<String>,
        Vec<String>,
        String,
        String,
        Option<Uuid>,
        Option<Uuid>,
    );
    let pay_prov_rows: Vec<PayProvRow> = sqlx::query_as(
        r#"
        SELECT
            id, provider_id, lifecycle_state,
            CASE WHEN account_country_code IS NULL THEN NULL ELSE trim(account_country_code) END,
            CASE WHEN settlement_currency IS NULL THEN NULL ELSE trim(settlement_currency) END,
            allowed_countries, capability_version, health_status,
            specialist_evidence_id, owner_approval_id
          FROM payment_provider_configs
         WHERE store_id = $1
         ORDER BY created_at ASC, id ASC
        "#,
    )
    .bind(store_uuid)
    .fetch_all(&mut **tx)
    .await?;
    let payment_providers = pay_prov_rows
        .into_iter()
        .map(
            |(
                id,
                provider_id,
                lifecycle_state,
                account_country_code,
                settlement_currency,
                allowed_countries,
                capability_version,
                health_status,
                specialist_evidence_id,
                owner_approval_id,
            )| PaymentProviderSnapshot {
                id,
                provider_id,
                lifecycle_state,
                account_country_code,
                settlement_currency,
                allowed_countries,
                capability_version,
                health_status,
                specialist_evidence_id,
                owner_approval_id,
            },
        )
        .collect();

    let stripe_rows: Vec<(String, bool, String, Option<DateTime<Utc>>)> = sqlx::query_as(
        r#"
        SELECT mode, enabled, status, verified_at
          FROM store_stripe_configs
         WHERE store_id = $1
         ORDER BY mode ASC
        "#,
    )
    .bind(store_uuid)
    .fetch_all(&mut **tx)
    .await?;
    let stripe_configs = stripe_rows
        .into_iter()
        .map(
            |(mode, enabled, status, verified_at)| StripeConfigSnapshot {
                mode,
                enabled,
                status,
                verified_at,
            },
        )
        .collect();

    // 6. Privacy region & retention policies
    type PrivRegionRow = (
        Uuid,
        String,
        Option<String>,
        String,
        String,
        Option<Uuid>,
        Option<Uuid>,
    );
    let priv_reg_rows: Vec<PrivRegionRow> = sqlx::query_as(
        r#"
        SELECT
            id, region_code,
            CASE WHEN country_code IS NULL THEN NULL ELSE trim(country_code) END,
            residency_constraint, transfer_status,
            specialist_evidence_id, owner_approval_id
          FROM privacy_data_region_policies
         WHERE store_id = $1 OR store_id IS NULL
         ORDER BY created_at ASC, id ASC
        "#,
    )
    .bind(store_uuid)
    .fetch_all(&mut **tx)
    .await?;
    let privacy_region_policies = priv_reg_rows
        .into_iter()
        .map(
            |(
                id,
                region_code,
                country_code,
                residency_constraint,
                transfer_status,
                specialist_evidence_id,
                owner_approval_id,
            )| PrivacyRegionPolicySnapshot {
                id,
                region_code,
                country_code,
                residency_constraint,
                transfer_status,
                specialist_evidence_id,
                owner_approval_id,
            },
        )
        .collect();

    type PrivRetRow = (
        String,
        String,
        bool,
        Option<DateTime<Utc>>,
        Option<DateTime<Utc>>,
    );
    let priv_ret_rows: Vec<PrivRetRow> = sqlx::query_as(
        r#"
        SELECT data_category, record_type, active, effective_from, effective_until
          FROM privacy_retention_policies
         WHERE store_id = $1 OR store_id IS NULL
         ORDER BY created_at ASC, id ASC
        "#,
    )
    .bind(store_uuid)
    .fetch_all(&mut **tx)
    .await?;
    let privacy_retention_policies = priv_ret_rows
        .into_iter()
        .map(
            |(data_category, record_type, active, effective_from, effective_until)| {
                PrivacyRetentionPolicySnapshot {
                    data_category,
                    record_type,
                    active,
                    effective_from,
                    effective_until,
                }
            },
        )
        .collect();

    // 7. Store localization settings
    let loc_row: Option<(String, String, Vec<String>, String)> = sqlx::query_as(
        r#"
        SELECT default_locale, fallback_locale, enabled_locales, default_timezone
          FROM store_localization_settings
         WHERE store_id = $1
        "#,
    )
    .bind(store_uuid)
    .fetch_optional(&mut **tx)
    .await?;
    let localization_settings = loc_row.map(
        |(default_locale, fallback_locale, enabled_locales, default_timezone)| {
            StoreLocalizationSnapshot {
                default_locale,
                fallback_locale,
                enabled_locales,
                default_timezone,
            }
        },
    );

    // 8. Shipping coverage (zones, methods, rates)
    let (has_zone, has_method, has_rate, has_digital, country_restricted): (
        bool,
        bool,
        bool,
        bool,
        bool,
    ) = sqlx::query_as(
        r#"
        SELECT
            EXISTS (
                SELECT 1 FROM shipping_zones z
                 WHERE z.store_id = $1 AND z.active = true
                   AND ($2 = ANY(z.country_codes) OR z.is_fallback = true)
            ) AS has_zone,
            EXISTS (
                SELECT 1
                  FROM shipping_methods m
                  JOIN shipping_zones z ON z.id = m.zone_id AND z.store_id = m.store_id
                 WHERE m.store_id = $1 AND m.active = true AND z.active = true
                   AND ($2 = ANY(z.country_codes) OR z.is_fallback = true)
                   AND NOT ($2 = ANY(m.restricted_countries))
            ) AS has_method,
            EXISTS (
                SELECT 1
                  FROM shipping_rates r
                  JOIN shipping_methods m ON m.id = r.method_id AND m.store_id = r.store_id
                  JOIN shipping_zones z ON z.id = m.zone_id AND z.store_id = m.store_id
                 WHERE r.store_id = $1 AND r.active = true AND m.active = true AND z.active = true
                   AND ($2 = ANY(z.country_codes) OR z.is_fallback = true)
                   AND NOT ($2 = ANY(m.restricted_countries))
            ) AS has_rate,
            EXISTS (
                SELECT 1 FROM shipping_methods m
                 WHERE m.store_id = $1 AND m.active = true AND m.allows_digital_goods = true
            ) AS has_digital,
            (
                EXISTS (
                    SELECT 1 FROM shipping_methods m
                     WHERE m.store_id = $1 AND m.active = true
                       AND $2 = ANY(m.restricted_countries)
                )
                AND NOT EXISTS (
                    SELECT 1
                      FROM shipping_methods m
                      JOIN shipping_zones z ON z.id = m.zone_id AND z.store_id = m.store_id
                     WHERE m.store_id = $1 AND m.active = true AND z.active = true
                       AND ($2 = ANY(z.country_codes) OR z.is_fallback = true)
                       AND NOT ($2 = ANY(m.restricted_countries))
                )
            ) AS country_restricted
        "#,
    )
    .bind(store_uuid)
    .bind(&cc)
    .fetch_one(&mut **tx)
    .await?;

    let shipping_coverage = ShippingCoverageSnapshot {
        has_active_zone_for_country: has_zone,
        has_active_method_for_country: has_method,
        has_active_rate_for_country: has_rate,
        has_digital_capable_method: has_digital,
        country_restricted_by_methods: country_restricted,
    };

    // 9. FX provider configs & store FX policy (ZERO credentials_encrypted selected)
    type FxProvRow = (
        Uuid,
        String,
        String,
        String,
        String,
        bool,
        Option<Uuid>,
        Option<Uuid>,
    );
    let fx_prov_rows: Vec<FxProvRow> = sqlx::query_as(
        r#"
        SELECT
            id, provider_code, rate_type, lifecycle_state, health_status,
            is_synthetic_test_only, specialist_evidence_id, owner_approval_id
          FROM fx_provider_configs
         WHERE store_id = $1 OR store_id IS NULL
         ORDER BY created_at ASC, id ASC
        "#,
    )
    .bind(store_uuid)
    .fetch_all(&mut **tx)
    .await?;
    let fx_providers = fx_prov_rows
        .into_iter()
        .map(
            |(
                id,
                provider_code,
                rate_type,
                lifecycle_state,
                health_status,
                is_synthetic_test_only,
                specialist_evidence_id,
                owner_approval_id,
            )| FxProviderSnapshot {
                id,
                provider_code,
                rate_type,
                lifecycle_state,
                health_status,
                is_synthetic_test_only,
                specialist_evidence_id,
                owner_approval_id,
            },
        )
        .collect();

    type FxPolicyRow = (String, Vec<String>, Vec<String>, bool, bool);
    let fx_pol_row: Option<FxPolicyRow> = sqlx::query_as(
        r#"
        SELECT
            base_currency, allowed_display_currencies, allowed_transaction_currencies,
            display_conversion_enabled, transaction_conversion_enabled
          FROM store_fx_policies
         WHERE store_id = $1
        "#,
    )
    .bind(store_uuid)
    .fetch_optional(&mut **tx)
    .await?;
    let fx_policy = fx_pol_row.map(
        |(
            base_currency,
            allowed_display_currencies,
            allowed_transaction_currencies,
            display_conversion_enabled,
            transaction_conversion_enabled,
        )| StoreFxPolicySnapshot {
            base_currency,
            allowed_display_currencies,
            allowed_transaction_currencies,
            display_conversion_enabled,
            transaction_conversion_enabled,
        },
    );

    // 10. Store-scoped readiness evidence records (strictly store_market + store_id)
    let store_evidence_records =
        load_evidence_records_in_tx(tx, "store_market", Some(store_id), Some(&cc)).await?;

    Ok(StoreMarketConfigSnapshot {
        store_id,
        store_base_currency,
        merchant_policy,
        product_restrictions,
        tax_jurisdictions,
        tax_providers,
        payment_providers,
        stripe_configs,
        privacy_region_policies,
        privacy_retention_policies,
        localization_settings,
        shipping_coverage,
        fx_providers,
        fx_policy,
        store_evidence_records,
        has_payment_dispute_lifecycle_ops: false,
        has_verified_b2b_tax_id_integration: false,
        has_statutory_e_invoicing_integration: false,
        requested_not_applicable_subchecks: vec![],
    })
}

// =============================================================================
// P5-12G-03 READ-ONLY API QUERY MODELS, PARSERS & AGGREGATION RESPONSES
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessApiScopeFilter {
    PlatformCountry,
    StoreMarket,
    PlatformReleaseGovernance,
}

impl ReadinessApiScopeFilter {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PlatformCountry => "platform_country",
            Self::StoreMarket => "store_market",
            Self::PlatformReleaseGovernance => "platform_release_governance",
        }
    }
}

pub fn parse_readiness_scope_filter(raw: &str) -> Result<ReadinessApiScopeFilter, DomainError> {
    match raw.trim() {
        "platform_country" => Ok(ReadinessApiScopeFilter::PlatformCountry),
        "store_market" => Ok(ReadinessApiScopeFilter::StoreMarket),
        "platform_release_governance" => Ok(ReadinessApiScopeFilter::PlatformReleaseGovernance),
        other => Err(DomainError::Validation {
            code: "INVALID_SCOPE_FILTER",
            message: format!(
                "Invalid scope '{other}'; expected platform_country, store_market, or platform_release_governance"
            ),
        }),
    }
}

pub fn parse_readiness_status(raw: &str) -> Result<ReadinessStatus, DomainError> {
    match raw.trim() {
        "READY" => Ok(ReadinessStatus::Ready),
        "CONDITIONAL" => Ok(ReadinessStatus::Conditional),
        "BLOCKED" => Ok(ReadinessStatus::Blocked),
        "PENDING_REVIEW" => Ok(ReadinessStatus::PendingReview),
        "UNKNOWN" => Ok(ReadinessStatus::Unknown),
        "EXPIRED" => Ok(ReadinessStatus::Expired),
        "NOT_APPLICABLE" => Ok(ReadinessStatus::NotApplicable),
        other => Err(DomainError::Validation {
            code: "INVALID_STATUS_FILTER",
            message: format!(
                "Invalid readiness status '{other}'; expected READY, CONDITIONAL, BLOCKED, PENDING_REVIEW, UNKNOWN, EXPIRED, or NOT_APPLICABLE"
            ),
        }),
    }
}

pub fn parse_readiness_domain_id(raw: &str) -> Result<ReadinessDomain, DomainError> {
    let trimmed = raw.trim();
    for domain in ReadinessDomain::ALL {
        if domain.domain_id() == trimmed {
            return Ok(domain);
        }
    }
    Err(DomainError::Validation {
        code: "INVALID_DOMAIN_FILTER",
        message: format!("Invalid readiness domain_id '{trimmed}'"),
    })
}

pub fn parse_release_action(raw: &str) -> Result<ReleaseAction, DomainError> {
    let trimmed = raw.trim();
    for action in ReleaseAction::ALL {
        if action.as_str() == trimmed {
            return Ok(action);
        }
    }
    Err(DomainError::Validation {
        code: "INVALID_RELEASE_ACTION",
        message: format!(
            "Invalid release_action '{trimmed}'; expected remote_ci, oidc_signing, rekor_disclosure, github_release, oci_publication, or public_beta"
        ),
    })
}

pub fn parse_evidence_status(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    const ALLOWED: [&str; 7] = [
        "pending",
        "verified",
        "conditional",
        "expired",
        "revoked",
        "rejected",
        "superseded",
    ];
    if ALLOWED.contains(&trimmed) {
        Ok(trimmed.to_string())
    } else {
        Err(DomainError::Validation {
            code: "INVALID_EVIDENCE_STATUS",
            message: format!("Invalid evidence status '{trimmed}'"),
        })
    }
}

pub fn parse_evidence_kind(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    const ALLOWED: [&str; 7] = [
        "country_promotion_gate",
        "external_specialist_opinion",
        "external_pentest_report",
        "provider_live_verification",
        "technical_verification",
        "sanctions_feed_attestation",
        "release_governance_evidence",
    ];
    if ALLOWED.contains(&trimmed) {
        Ok(trimmed.to_string())
    } else {
        Err(DomainError::Validation {
            code: "INVALID_EVIDENCE_KIND",
            message: format!("Invalid evidence_kind '{trimmed}'"),
        })
    }
}

pub fn parse_evidence_classification(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    const ALLOWED: [&str; 8] = [
        "current",
        "missing",
        "expired",
        "revoked",
        "superseded",
        "pending",
        "conditional",
        "rejected",
    ];
    if ALLOWED.contains(&trimmed) {
        Ok(trimmed.to_string())
    } else {
        Err(DomainError::Validation {
            code: "INVALID_EVIDENCE_CLASSIFICATION",
            message: format!("Invalid evidence classification '{trimmed}'"),
        })
    }
}

pub fn parse_owner_approval_status(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    const ALLOWED: [&str; 8] = [
        "not_authorized",
        "pending_owner_approval",
        "pending_country_readiness",
        "owner_direction_confirmed",
        "owner_approved",
        "superseded",
        "revoked",
        "expired",
    ];
    if ALLOWED.contains(&trimmed) {
        Ok(trimmed.to_string())
    } else {
        Err(DomainError::Validation {
            code: "INVALID_APPROVAL_STATUS",
            message: format!("Invalid owner approval status '{trimmed}'"),
        })
    }
}

pub fn parse_readiness_audit_event_kind(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    const ALLOWED: [&str; 15] = [
        "evidence_recorded",
        "evidence_verified",
        "evidence_conditional",
        "evidence_expired",
        "evidence_revoked",
        "evidence_rejected",
        "evidence_superseded",
        "approval_projected",
        "approval_recorded",
        "approval_superseded",
        "approval_revoked",
        "approval_expired",
        "country_promotion_attempted",
        "country_promotion_rejected",
        "country_promotion_succeeded",
    ];
    if ALLOWED.contains(&trimmed) {
        Ok(trimmed.to_string())
    } else {
        Err(DomainError::Validation {
            code: "INVALID_EVENT_KIND",
            message: format!("Invalid audit event_kind '{trimmed}'"),
        })
    }
}

pub fn validate_auth_id(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    const ALLOWED: [&str; 9] = [
        "AUTH-01", "AUTH-02", "AUTH-03", "AUTH-04", "AUTH-05", "AUTH-06", "AUTH-07", "AUTH-08",
        "AUTH-09",
    ];
    if ALLOWED.contains(&trimmed) {
        Ok(trimmed.to_string())
    } else {
        Err(DomainError::Validation {
            code: "INVALID_AUTH_ID",
            message: format!("Invalid auth_id '{trimmed}'; expected AUTH-01 through AUTH-09"),
        })
    }
}

pub fn validate_subdivision_format(raw: &str) -> Result<String, DomainError> {
    let trimmed = raw.trim();
    if trimmed.len() < 2
        || trimmed.len() > 32
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
        || trimmed.starts_with('-')
        || trimmed.ends_with('-')
        || trimmed.contains("--")
    {
        return Err(DomainError::Validation {
            code: "INVALID_SUBDIVISION_CODE",
            message: "subdivision must be 2..=32 canonical uppercase ASCII alphanumeric/hyphen characters (e.g. US-CA)".to_string(),
        });
    }
    Ok(trimmed.to_string())
}

fn gate_to_domain_id(gate: CountryPromotionGate) -> &'static str {
    match gate {
        CountryPromotionGate::SanctionsAndExportClearance => "domain_02_country_sanctions",
        CountryPromotionGate::TaxAndInvoicingClearance => "domain_04_tax_invoicing",
        CountryPromotionGate::PrivacyConsumerLawAndLegalClearance => "domain_07_privacy_data",
        CountryPromotionGate::CurrencyAndPrecisionVerification => "domain_06_currency_fx",
        CountryPromotionGate::PaymentRailAvailability => "domain_03_payment_rails",
        CountryPromotionGate::ShippingAddressAndLocalizationBaseline => {
            "domain_05_shipping_fulfillment"
        }
        CountryPromotionGate::SecurityAndOperationalReadiness => "domain_10_security_operations",
    }
}

fn classify_evidence_at(
    status: &str,
    expires_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    superseded_at: Option<DateTime<Utc>>,
    is_superseded_by_child: bool,
    evaluated_at: DateTime<Utc>,
) -> &'static str {
    if status == "revoked" || revoked_at.is_some() {
        "revoked"
    } else if status == "superseded" || superseded_at.is_some() || is_superseded_by_child {
        "superseded"
    } else if status == "expired" || expires_at.is_some_and(|exp| exp <= evaluated_at) {
        "expired"
    } else if status == "rejected" {
        "rejected"
    } else if status == "pending" {
        "pending"
    } else if status == "conditional" {
        "conditional"
    } else {
        "current"
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ReadinessStatusCounts {
    pub ready: usize,
    pub conditional: usize,
    pub blocked: usize,
    pub pending_review: usize,
    pub unknown: usize,
    pub expired: usize,
    pub not_applicable: usize,
}

impl ReadinessStatusCounts {
    fn increment(&mut self, status: ReadinessStatus) {
        match status {
            ReadinessStatus::Ready => self.ready += 1,
            ReadinessStatus::Conditional => self.conditional += 1,
            ReadinessStatus::Blocked => self.blocked += 1,
            ReadinessStatus::PendingReview => self.pending_review += 1,
            ReadinessStatus::Unknown => self.unknown += 1,
            ReadinessStatus::Expired => self.expired += 1,
            ReadinessStatus::NotApplicable => self.not_applicable += 1,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PagePaginationMeta {
    pub page: u32,
    pub limit: u32,
    pub total_items: usize,
    pub total_pages: u32,
    pub has_next_page: bool,
    pub has_prev_page: bool,
}

impl PagePaginationMeta {
    fn from_counts(page: u32, limit: u32, total_items: usize) -> Self {
        let total_pages = if total_items == 0 {
            0
        } else {
            let lim = usize::try_from(limit).unwrap_or(1).max(1);
            u32::try_from(total_items.div_ceil(lim)).unwrap_or(u32::MAX)
        };
        Self {
            page,
            limit,
            total_items,
            total_pages,
            has_next_page: page < total_pages,
            has_prev_page: page > 1 && total_pages > 0,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CountryReadinessOverviewSummary {
    pub total_active_countries: usize,
    pub stored_supported_count: usize,
    pub stored_conditional_count: usize,
    pub stored_pending_review_count: usize,
    pub stored_blocked_count: usize,
    pub active_hard_blocked_countries_count: usize,
    pub evaluated_status_counts: ReadinessStatusCounts,
}

#[derive(Debug, Clone, Serialize)]
pub struct DomainOverviewSummary {
    pub domain: ReadinessDomain,
    pub domain_id: String,
    pub ordinal: u8,
    pub status_counts: ReadinessStatusCounts,
    pub evidence_total: usize,
    pub evidence_current_count: usize,
    pub evidence_expired_count: usize,
    pub evidence_revoked_count: usize,
    pub evidence_superseded_count: usize,
    pub evidence_pending_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopeCoverageSummary {
    pub scope: ReadinessApiScopeFilter,
    pub evidence_total: usize,
    pub current_verified_count: usize,
    pub conditional_count: usize,
    pub pending_count: usize,
    pub expired_count: usize,
    pub revoked_count: usize,
    pub superseded_count: usize,
    pub rejected_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct EvidenceLedgerSummary {
    pub total_records: usize,
    pub current_verified_count: usize,
    pub conditional_count: usize,
    pub pending_count: usize,
    pub expired_count: usize,
    pub revoked_count: usize,
    pub rejected_count: usize,
    pub superseded_count: usize,
    pub missing_platform_country_gates_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct OwnerAuthStatusSummary {
    pub auth_id: String,
    pub decision_id: String,
    pub scope_code: String,
    pub status: String,
    pub effective_active: bool,
    pub approved_on: Option<NaiveDate>,
    pub approved_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct OwnerApprovalsOverviewSummary {
    pub total_records: usize,
    pub active_approved_count: usize,
    pub owner_direction_confirmed_count: usize,
    pub pending_count: usize,
    pub not_authorized_count: usize,
    pub revoked_count: usize,
    pub superseded_count: usize,
    pub expired_count: usize,
    pub a6_b_approved_countries_count: usize,
    pub auth_01_to_09_statuses: Vec<OwnerAuthStatusSummary>,
    pub does_not_imply_authorization: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseActionReadinessSummary {
    pub release_action: ReleaseAction,
    pub overall_status: ReadinessStatus,
    pub commercial_authorization_granted: bool,
    pub blocker_count: usize,
    pub blocker_codes: Vec<String>,
    pub condition_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseGovernanceOverview {
    pub posture_source: String,
    pub has_server_side_branch_protection: bool,
    pub has_server_side_env_protection: bool,
    pub release_workflow_quarantined: bool,
    pub overall_status: ReadinessStatus,
    pub actions: Vec<ReleaseActionReadinessSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct NonActivationIndicators {
    pub countries_marked_supported: usize,
    pub live_payment_providers_active: usize,
    pub external_tax_providers_active: usize,
    pub live_fx_providers_active: usize,
    pub active_data_residency_regions: usize,
    pub external_specialist_reviews_verified: usize,
    pub commercial_activation_permitted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminReadinessOverviewResponse {
    pub contract_version: String,
    pub evaluated_at: DateTime<Utc>,
    pub read_only_projection: bool,
    pub commercial_authorization_granted: bool,
    pub overall_status: ReadinessStatus,
    pub overall_country_readiness_status: ReadinessStatus,
    pub overall_release_governance_status: ReadinessStatus,
    pub status_counts: ReadinessStatusCounts,
    pub country_summary: CountryReadinessOverviewSummary,
    pub domain_summaries: Vec<DomainOverviewSummary>,
    pub scope_coverage: Vec<ScopeCoverageSummary>,
    pub evidence_summary: EvidenceLedgerSummary,
    pub owner_approvals_summary: OwnerApprovalsOverviewSummary,
    pub release_governance: ReleaseGovernanceOverview,
    pub non_activation_indicators: NonActivationIndicators,
    pub parity_disclosures: ParityDisclosures,
}

#[derive(Debug, Clone)]
pub struct ReadinessCountryDetailOptions {
    pub country_code: String,
    pub subdivision_code: Option<String>,
    pub scope: ReadinessApiScopeFilter,
    pub authorized_store_id: Option<StoreId>,
    pub include_owner_approvals: bool,
    pub fulfillment_mode: FulfillmentMode,
    pub payment_rail_mode: PaymentRailMode,
    pub product_kind: ProductKind,
}

#[derive(Debug, Clone, Serialize)]
pub struct CountryReadinessMetadata {
    pub country_code: String,
    pub alpha3: Option<String>,
    pub numeric_code: Option<String>,
    pub official_name_en: String,
    pub entity_type: String,
    pub lifecycle_status: String,
    pub has_iso3166_2_subdivisions: bool,
    pub dataset_version: String,
    pub stored_readiness_state: String,
    pub hard_blocked: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct OwnerApprovalRecordView {
    pub id: Uuid,
    pub decision_id: String,
    pub auth_id: Option<String>,
    pub country_code: Option<String>,
    pub scope_code: String,
    pub event_kind: String,
    pub status: String,
    pub effective_active: bool,
    pub permitted_actions: Vec<String>,
    pub prohibited_actions: Vec<String>,
    pub approver_ref: Option<String>,
    pub approved_on: Option<NaiveDate>,
    pub approved_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub source_doc_path: String,
    pub source_commit_sha: String,
    pub source_doc_sha256: String,
    pub supersedes_record_id: Option<Uuid>,
    pub is_superseded_by_child: bool,
    pub recorded_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminReadinessCountryDetailResponse {
    pub contract_version: String,
    pub evaluated_at: DateTime<Utc>,
    pub read_only_projection: bool,
    pub does_not_activate_country: bool,
    pub country: CountryReadinessMetadata,
    pub evaluation: GlobalMarketReadinessEvaluation,
    pub owner_approval_refs: Vec<OwnerApprovalRecordView>,
}

#[derive(Debug, Clone)]
pub struct ReadinessMatrixFilter {
    pub scope: ReadinessApiScopeFilter,
    pub authorized_store_id: Option<StoreId>,
    pub country_code: Option<String>,
    pub status: Option<ReadinessStatus>,
    pub domain: Option<ReadinessDomain>,
    pub fulfillment_mode: FulfillmentMode,
    pub payment_rail_mode: PaymentRailMode,
    pub product_kind: ProductKind,
    pub page: u32,
    pub limit: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadinessMatrixDomainCell {
    pub domain: ReadinessDomain,
    pub domain_id: String,
    pub ordinal: u8,
    pub status: ReadinessStatus,
    pub blocker_count: usize,
    pub condition_count: usize,
    pub evidence_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadinessMatrixRow {
    pub scope_kind: ReadinessApiScopeFilter,
    pub country_code: String,
    pub official_name_en: String,
    pub store_id: Option<Uuid>,
    pub overall_status: ReadinessStatus,
    pub platform_country_ceiling: Option<ReadinessStatus>,
    pub commercial_authorization_granted: bool,
    pub blocker_count: usize,
    pub condition_count: usize,
    pub domains: Vec<ReadinessMatrixDomainCell>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadinessMatrixAppliedFilters {
    pub scope: ReadinessApiScopeFilter,
    pub country_code: Option<String>,
    pub status: Option<ReadinessStatus>,
    pub domain_id: Option<String>,
    pub store_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminReadinessMatrixResponse {
    pub contract_version: String,
    pub evaluated_at: DateTime<Utc>,
    pub read_only_projection: bool,
    pub does_not_activate_country: bool,
    pub filters: ReadinessMatrixAppliedFilters,
    pub pagination: PagePaginationMeta,
    pub items: Vec<ReadinessMatrixRow>,
    pub parity_disclosures: ParityDisclosures,
}

#[derive(Debug, Clone)]
pub struct ReadinessEvidenceFilter {
    pub scope: Option<ReadinessApiScopeFilter>,
    pub authorized_store_id: Option<StoreId>,
    pub domain_id: Option<String>,
    pub country_code: Option<String>,
    pub status: Option<String>,
    pub evidence_kind: Option<String>,
    pub classification: Option<String>,
    pub page: u32,
    pub limit: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadinessEvidenceItemView {
    pub id: Uuid,
    pub evidence_code: String,
    pub readiness_scope: String,
    pub store_id: Option<Uuid>,
    pub domain_id: String,
    pub country_code: Option<String>,
    pub gate_id: Option<String>,
    pub external_gate_id: Option<String>,
    pub evidence_kind: String,
    pub status: String,
    pub effective_classification: String,
    pub is_superseded_by_child: bool,
    pub reviewer_role: String,
    pub reviewer_identifier: String,
    pub artifact_uri_or_ref: String,
    pub artifact_sha256: Option<String>,
    pub conditions: Vec<String>,
    pub verified_at: Option<DateTime<Utc>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub superseded_at: Option<DateTime<Utc>>,
    pub supersedes_evidence_id: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MissingEvidenceRequirement {
    pub readiness_scope: String,
    pub domain_id: String,
    pub country_code: Option<String>,
    pub gate_id: Option<String>,
    pub external_gate_id: Option<String>,
    pub evidence_kind: String,
    pub classification: String,
    pub reason_code: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminReadinessEvidenceResponse {
    pub contract_version: String,
    pub evaluated_at: DateTime<Utc>,
    pub read_only_projection: bool,
    pub pagination: PagePaginationMeta,
    pub items: Vec<ReadinessEvidenceItemView>,
    pub total_missing_requirements: usize,
    pub missing_requirements: Vec<MissingEvidenceRequirement>,
}

#[derive(Debug, Clone)]
pub struct ReadinessOwnerApprovalsFilter {
    pub decision_id: Option<String>,
    pub auth_id: Option<String>,
    pub country_code: Option<String>,
    pub status: Option<String>,
    pub scope_code: Option<String>,
    pub page: u32,
    pub limit: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminReadinessApprovalsResponse {
    pub contract_version: String,
    pub evaluated_at: DateTime<Utc>,
    pub read_only_projection: bool,
    pub does_not_imply_authorization: bool,
    pub non_implication_notices: Vec<String>,
    pub pagination: PagePaginationMeta,
    pub items: Vec<OwnerApprovalRecordView>,
}

#[derive(Debug, Clone)]
pub struct ReadinessAuditsFilter {
    pub event_kind: Option<String>,
    pub scope: Option<ReadinessApiScopeFilter>,
    pub authorized_store_id: Option<StoreId>,
    pub country_code: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
    pub page: u32,
    pub limit: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadinessAuditMetadataEntry {
    pub key: String,
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ReadinessAuditMetadataView {
    pub decision_id: Option<String>,
    pub auth_id: Option<String>,
    pub scope_code: Option<String>,
    pub evidence_code: Option<String>,
    pub readiness_scope: Option<String>,
    pub domain_id: Option<String>,
    pub gate_id: Option<String>,
    pub previous_status: Option<String>,
    pub new_status: Option<String>,
    pub extra_entries: Vec<ReadinessAuditMetadataEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReadinessAuditEventView {
    pub id: Uuid,
    pub event_kind: String,
    pub evidence_id: Option<Uuid>,
    pub owner_approval_id: Option<Uuid>,
    pub store_id: Option<Uuid>,
    pub country_code: Option<String>,
    pub actor_type: String,
    pub actor_ref: String,
    pub outcome: String,
    pub reason_code: Option<String>,
    pub correlation_id: Uuid,
    pub metadata: ReadinessAuditMetadataView,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminReadinessAuditsResponse {
    pub contract_version: String,
    pub evaluated_at: DateTime<Utc>,
    pub read_only_projection: bool,
    pub pagination: PagePaginationMeta,
    pub items: Vec<ReadinessAuditEventView>,
}

#[derive(Debug, Clone)]
struct CountryTableRow {
    code: String,
    alpha3: Option<String>,
    numeric_code: Option<String>,
    official_name_en: String,
    entity_type: String,
    lifecycle_status: String,
    has_iso3166_2_subdivisions: bool,
    dataset_version: String,
}

#[derive(Debug, Clone)]
struct OwnerApprovalFullRow {
    snapshot: OwnerApprovalSnapshot,
    supersedes_record_id: Option<Uuid>,
    recorded_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct EvidenceFullRow {
    snapshot: EvidenceRecordSnapshot,
    supersedes_evidence_id: Option<Uuid>,
    created_at: DateTime<Utc>,
    updated_at: DateTime<Utc>,
}

fn is_owner_approval_effective_active(
    row: &OwnerApprovalSnapshot,
    evaluated_at: DateTime<Utc>,
) -> bool {
    matches!(
        row.status.as_str(),
        "owner_approved" | "owner_direction_confirmed"
    ) && !row.is_superseded_by_child
        && row.expires_at.is_none_or(|exp| exp > evaluated_at)
}

fn owner_approval_row_to_view(
    full: OwnerApprovalFullRow,
    evaluated_at: DateTime<Utc>,
) -> OwnerApprovalRecordView {
    let effective_active = is_owner_approval_effective_active(&full.snapshot, evaluated_at);
    OwnerApprovalRecordView {
        id: full.snapshot.id,
        decision_id: full.snapshot.decision_id,
        auth_id: full.snapshot.auth_id,
        country_code: full.snapshot.country_code,
        scope_code: full.snapshot.scope_code,
        event_kind: full.snapshot.event_kind,
        status: full.snapshot.status,
        effective_active,
        permitted_actions: full.snapshot.permitted_actions,
        prohibited_actions: full.snapshot.prohibited_actions,
        approver_ref: full.snapshot.approver_ref,
        approved_on: full.snapshot.approved_on,
        approved_at: full.snapshot.approved_at,
        expires_at: full.snapshot.expires_at,
        source_doc_path: full.snapshot.source_doc_path,
        source_commit_sha: full.snapshot.source_commit_sha,
        source_doc_sha256: full.snapshot.source_doc_sha256,
        supersedes_record_id: full.supersedes_record_id,
        is_superseded_by_child: full.snapshot.is_superseded_by_child,
        recorded_at: full.recorded_at,
    }
}

fn resolve_server_side_release_governance_posture(
    release_evidence: &[EvidenceRecordSnapshot],
    evaluated_at: DateTime<Utc>,
) -> ReleaseGovernancePosture {
    let mut posture = ReleaseGovernancePosture::default();
    for ev in release_evidence {
        if ev.readiness_scope != "platform_release_governance"
            || ev.evidence_kind != "release_governance_evidence"
        {
            continue;
        }
        let class = classify_evidence_at(
            &ev.status,
            ev.expires_at,
            ev.revoked_at,
            ev.superseded_at,
            ev.is_superseded_by_child,
            evaluated_at,
        );
        if class != "current" {
            continue;
        }
        match ev.external_gate_id.as_deref() {
            Some("GITHUB-BRANCH-PROTECTION") => {
                posture.has_server_side_branch_protection = true;
            }
            Some("GITHUB-ENV-PROTECTION") => {
                posture.has_server_side_env_protection = true;
            }
            Some("RELEASE-WORKFLOW-UNQUARANTINED") => {
                posture.release_workflow_quarantined = false;
            }
            _ => {}
        }
    }
    posture
}

fn project_audit_metadata(raw: serde_json::Value) -> ReadinessAuditMetadataView {
    let mut view = ReadinessAuditMetadataView::default();
    let Some(map) = raw.as_object() else {
        return view;
    };
    let mut sorted: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in map {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "email"
                | "customer_email"
                | "phone"
                | "phone_number"
                | "street"
                | "address"
                | "recipient_name"
                | "customer_name"
                | "full_name"
                | "password"
                | "password_hash"
                | "secret"
                | "client_secret"
                | "webhook_secret"
                | "token"
                | "access_token"
                | "refresh_token"
                | "api_key"
                | "private_key"
                | "authorization"
                | "cookie"
        ) {
            continue;
        }
        let str_val = match v {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Null => continue,
            other => other.to_string(),
        };
        match k.as_str() {
            "decision_id" => view.decision_id = Some(str_val),
            "auth_id" => view.auth_id = Some(str_val),
            "scope_code" => view.scope_code = Some(str_val),
            "evidence_code" => view.evidence_code = Some(str_val),
            "readiness_scope" => view.readiness_scope = Some(str_val),
            "domain_id" => view.domain_id = Some(str_val),
            "gate_id" => view.gate_id = Some(str_val),
            "previous_status" => view.previous_status = Some(str_val),
            "new_status" => view.new_status = Some(str_val),
            _ => {
                sorted.insert(k.clone(), str_val);
            }
        }
    }
    view.extra_entries = sorted
        .into_iter()
        .map(|(key, value)| ReadinessAuditMetadataEntry { key, value })
        .collect();
    view
}

async fn load_owner_approvals_full_in_tx(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<Vec<OwnerApprovalFullRow>, DomainError> {
    let rows = sqlx::query(
        r#"
        SELECT
            r.id,
            r.decision_id,
            r.auth_id,
            CASE WHEN r.country_code IS NULL THEN NULL ELSE trim(r.country_code) END AS country_code,
            r.scope_code,
            r.event_kind,
            r.status,
            r.permitted_actions_json,
            r.prohibited_actions_json,
            r.approver_ref,
            r.approved_on,
            r.approved_at,
            r.expires_at,
            r.source_doc_path,
            trim(r.source_commit_sha) AS source_commit_sha,
            trim(r.source_doc_sha256) AS source_doc_sha256,
            r.supersedes_record_id,
            r.recorded_at,
            EXISTS (
                SELECT 1
                  FROM owner_approval_records s
                 WHERE s.supersedes_record_id = r.id
            ) AS is_superseded_by_child
          FROM owner_approval_records r
         ORDER BY r.decision_id ASC,
                  r.auth_id ASC NULLS FIRST,
                  r.country_code ASC NULLS FIRST,
                  r.recorded_at DESC,
                  r.id ASC
        "#,
    )
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let permitted_json: serde_json::Value = row.try_get("permitted_actions_json")?;
        let prohibited_json: serde_json::Value = row.try_get("prohibited_actions_json")?;
        out.push(OwnerApprovalFullRow {
            snapshot: OwnerApprovalSnapshot {
                id: row.try_get("id")?,
                decision_id: row.try_get("decision_id")?,
                auth_id: row.try_get("auth_id")?,
                country_code: row.try_get("country_code")?,
                scope_code: row.try_get("scope_code")?,
                event_kind: row.try_get("event_kind")?,
                status: row.try_get("status")?,
                permitted_actions: serde_json::from_value(permitted_json).unwrap_or_default(),
                prohibited_actions: serde_json::from_value(prohibited_json).unwrap_or_default(),
                approver_ref: row.try_get("approver_ref")?,
                approved_on: row.try_get("approved_on")?,
                approved_at: row.try_get("approved_at")?,
                expires_at: row.try_get("expires_at")?,
                source_doc_path: row.try_get("source_doc_path")?,
                source_commit_sha: row.try_get("source_commit_sha")?,
                source_doc_sha256: row.try_get("source_doc_sha256")?,
                is_superseded_by_child: row.try_get("is_superseded_by_child")?,
            },
            supersedes_record_id: row.try_get("supersedes_record_id")?,
            recorded_at: row.try_get("recorded_at")?,
        });
    }
    Ok(out)
}

async fn load_all_evidence_full_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    scope: Option<&str>,
    store_id: Option<StoreId>,
    domain_id: Option<&str>,
    country_code: Option<&str>,
    status: Option<&str>,
    evidence_kind: Option<&str>,
) -> Result<Vec<EvidenceFullRow>, DomainError> {
    let rows = sqlx::query(
        r#"
        SELECT
            e.id,
            e.evidence_code,
            e.readiness_scope,
            e.store_id,
            e.domain_id,
            CASE WHEN e.country_code IS NULL THEN NULL ELSE trim(e.country_code) END AS country_code,
            e.gate_id,
            e.external_gate_id,
            e.evidence_kind,
            e.status,
            e.reviewer_role,
            e.reviewer_identifier,
            e.artifact_uri_or_ref,
            CASE WHEN e.artifact_sha256 IS NULL THEN NULL ELSE trim(e.artifact_sha256) END AS artifact_sha256,
            e.conditions_json,
            e.verified_at,
            e.expires_at,
            e.revoked_at,
            e.superseded_at,
            e.supersedes_evidence_id,
            e.created_at,
            e.updated_at,
            EXISTS (
                SELECT 1
                  FROM readiness_evidence_records s
                 WHERE s.supersedes_evidence_id = e.id
            ) AS is_superseded_by_child
          FROM readiness_evidence_records e
         WHERE ($1::text IS NULL OR e.readiness_scope = $1)
           AND ($2::uuid IS NULL OR e.store_id = $2)
           AND ($3::text IS NULL OR e.domain_id = $3)
           AND ($4::text IS NULL OR trim(e.country_code) = $4)
           AND ($5::text IS NULL OR e.status = $5)
           AND ($6::text IS NULL OR e.evidence_kind = $6)
         ORDER BY e.created_at DESC, e.id ASC
        "#,
    )
    .bind(scope)
    .bind(store_id.map(StoreId::as_uuid))
    .bind(domain_id)
    .bind(country_code)
    .bind(status)
    .bind(evidence_kind)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let store_uuid: Option<Uuid> = row.try_get("store_id")?;
        let conditions_json: serde_json::Value = row.try_get("conditions_json")?;
        out.push(EvidenceFullRow {
            snapshot: EvidenceRecordSnapshot {
                id: row.try_get("id")?,
                evidence_code: row.try_get("evidence_code")?,
                readiness_scope: row.try_get("readiness_scope")?,
                store_id: store_uuid.map(StoreId::from_uuid),
                domain_id: row.try_get("domain_id")?,
                country_code: row.try_get("country_code")?,
                gate_id: row.try_get("gate_id")?,
                external_gate_id: row.try_get("external_gate_id")?,
                evidence_kind: row.try_get("evidence_kind")?,
                status: row.try_get("status")?,
                reviewer_role: row.try_get("reviewer_role")?,
                reviewer_identifier: row.try_get("reviewer_identifier")?,
                artifact_uri_or_ref: row.try_get("artifact_uri_or_ref")?,
                artifact_sha256: row.try_get("artifact_sha256")?,
                conditions: serde_json::from_value(conditions_json).unwrap_or_default(),
                verified_at: row.try_get("verified_at")?,
                expires_at: row.try_get("expires_at")?,
                revoked_at: row.try_get("revoked_at")?,
                superseded_at: row.try_get("superseded_at")?,
                is_superseded_by_child: row.try_get("is_superseded_by_child")?,
            },
            supersedes_evidence_id: row.try_get("supersedes_evidence_id")?,
            created_at: row.try_get("created_at")?,
            updated_at: row.try_get("updated_at")?,
        });
    }
    Ok(out)
}

async fn load_countries_batch_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    country_code: Option<&str>,
    limit: Option<i64>,
    offset: Option<i64>,
) -> Result<Vec<CountryTableRow>, DomainError> {
    let rows = sqlx::query(
        r#"
        SELECT
            trim(code) AS code,
            CASE WHEN alpha3 IS NULL THEN NULL ELSE trim(alpha3) END AS alpha3,
            CASE WHEN numeric_code IS NULL THEN NULL ELSE trim(numeric_code) END AS numeric_code,
            official_name_en,
            entity_type,
            lifecycle_status,
            has_iso3166_2_subdivisions,
            dataset_version
          FROM countries
         WHERE lifecycle_status = 'officially_assigned'
           AND ($1::text IS NULL OR trim(code) = $1)
         ORDER BY trim(code) ASC
         LIMIT COALESCE($2::bigint, 1000)
        OFFSET COALESCE($3::bigint, 0)
        "#,
    )
    .bind(country_code)
    .bind(limit)
    .bind(offset)
    .fetch_all(&mut **tx)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(CountryTableRow {
            code: row.try_get("code")?,
            alpha3: row.try_get("alpha3")?,
            numeric_code: row.try_get("numeric_code")?,
            official_name_en: row.try_get("official_name_en")?,
            entity_type: row.try_get("entity_type")?,
            lifecycle_status: row.try_get("lifecycle_status")?,
            has_iso3166_2_subdivisions: row.try_get("has_iso3166_2_subdivisions")?,
            dataset_version: row.try_get("dataset_version")?,
        });
    }
    Ok(out)
}

async fn load_hard_blocks_for_countries_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    country_codes: &[String],
) -> Result<HashMap<String, Vec<PlatformHardBlockSnapshot>>, DomainError> {
    if country_codes.is_empty() {
        return Ok(HashMap::new());
    }
    type HardBlockRow = (
        String,
        Option<String>,
        String,
        bool,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
    );
    let rows: Vec<HardBlockRow> = sqlx::query_as(
        r#"
        SELECT trim(country_code), subdivision_code, reason_code, active, effective_from, effective_until
          FROM platform_hard_blocks
         WHERE trim(country_code) = ANY($1)
         ORDER BY trim(country_code) ASC, created_at ASC, id ASC
        "#,
    )
    .bind(country_codes)
    .fetch_all(&mut **tx)
    .await?;

    let mut map: HashMap<String, Vec<PlatformHardBlockSnapshot>> = HashMap::new();
    for (cc, subdivision_code, reason_code, active, effective_from, effective_until) in rows {
        map.entry(cc.clone())
            .or_default()
            .push(PlatformHardBlockSnapshot {
                country_code: cc,
                subdivision_code,
                reason_code,
                active,
                effective_from,
                effective_until,
            });
    }
    Ok(map)
}

async fn load_stored_readiness_for_countries_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    country_codes: &[String],
) -> Result<HashMap<String, PlatformCountryReadinessSnapshot>, DomainError> {
    if country_codes.is_empty() {
        return Ok(HashMap::new());
    }
    type StoredReadinessRow = (
        String,
        String,
        Option<Uuid>,
        Option<String>,
        serde_json::Value,
    );
    let rows: Vec<StoredReadinessRow> = sqlx::query_as(
        r#"
        SELECT
            trim(country_code), readiness_state, owner_approval_id,
            owner_authorization_ref, required_conditions
          FROM platform_country_readiness
         WHERE trim(country_code) = ANY($1)
        "#,
    )
    .bind(country_codes)
    .fetch_all(&mut **tx)
    .await?;

    let mut map = HashMap::with_capacity(rows.len());
    for (code, state_str, owner_approval_id, owner_authorization_ref, req_cond_json) in rows {
        map.insert(
            code.clone(),
            PlatformCountryReadinessSnapshot {
                country_code: code,
                stored_readiness_state: CountryReadinessState::parse(&state_str)?,
                owner_approval_id,
                owner_authorization_ref,
                required_conditions: serde_json::from_value(req_cond_json).unwrap_or_default(),
            },
        );
    }
    Ok(map)
}

async fn load_platform_evidence_for_countries_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    country_codes: &[String],
) -> Result<HashMap<String, Vec<EvidenceRecordSnapshot>>, DomainError> {
    if country_codes.is_empty() {
        return Ok(HashMap::new());
    }
    let rows = sqlx::query(
        r#"
        SELECT
            e.id,
            e.evidence_code,
            e.readiness_scope,
            e.store_id,
            e.domain_id,
            trim(e.country_code) AS country_code,
            e.gate_id,
            e.external_gate_id,
            e.evidence_kind,
            e.status,
            e.reviewer_role,
            e.reviewer_identifier,
            e.artifact_uri_or_ref,
            CASE WHEN e.artifact_sha256 IS NULL THEN NULL ELSE trim(e.artifact_sha256) END AS artifact_sha256,
            e.conditions_json,
            e.verified_at,
            e.expires_at,
            e.revoked_at,
            e.superseded_at,
            EXISTS (
                SELECT 1
                  FROM readiness_evidence_records s
                 WHERE s.supersedes_evidence_id = e.id
            ) AS is_superseded_by_child
          FROM readiness_evidence_records e
         WHERE e.readiness_scope = 'platform_country'
           AND trim(e.country_code) = ANY($1)
         ORDER BY e.created_at ASC, e.id ASC
        "#,
    )
    .bind(country_codes)
    .fetch_all(&mut **tx)
    .await?;

    let mut map: HashMap<String, Vec<EvidenceRecordSnapshot>> = HashMap::new();
    for row in rows {
        let cc: String = row.try_get("country_code")?;
        let conditions_json: serde_json::Value = row.try_get("conditions_json")?;
        map.entry(cc.clone())
            .or_default()
            .push(EvidenceRecordSnapshot {
                id: row.try_get("id")?,
                evidence_code: row.try_get("evidence_code")?,
                readiness_scope: row.try_get("readiness_scope")?,
                store_id: None,
                domain_id: row.try_get("domain_id")?,
                country_code: Some(cc),
                gate_id: row.try_get("gate_id")?,
                external_gate_id: row.try_get("external_gate_id")?,
                evidence_kind: row.try_get("evidence_kind")?,
                status: row.try_get("status")?,
                reviewer_role: row.try_get("reviewer_role")?,
                reviewer_identifier: row.try_get("reviewer_identifier")?,
                artifact_uri_or_ref: row.try_get("artifact_uri_or_ref")?,
                artifact_sha256: row.try_get("artifact_sha256")?,
                conditions: serde_json::from_value(conditions_json).unwrap_or_default(),
                verified_at: row.try_get("verified_at")?,
                expires_at: row.try_get("expires_at")?,
                revoked_at: row.try_get("revoked_at")?,
                superseded_at: row.try_get("superseded_at")?,
                is_superseded_by_child: row.try_get("is_superseded_by_child")?,
            });
    }
    Ok(map)
}

fn build_platform_country_input_from_batch(
    country: &CountryTableRow,
    hard_blocks_map: &HashMap<String, Vec<PlatformHardBlockSnapshot>>,
    stored_readiness_map: &HashMap<String, PlatformCountryReadinessSnapshot>,
    evidence_map: &HashMap<String, Vec<EvidenceRecordSnapshot>>,
    owner_approvals: &[OwnerApprovalSnapshot],
    evaluated_at: DateTime<Utc>,
) -> PlatformCountryEvaluationInput {
    PlatformCountryEvaluationInput {
        evaluated_at,
        country_code: country.code.clone(),
        subdivision_code: None,
        country_registry: Some(CountryRegistrySnapshot {
            country_code: country.code.clone(),
            lifecycle_status: country.lifecycle_status.clone(),
            has_iso3166_2_subdivisions: country.has_iso3166_2_subdivisions,
            subdivision_known: None,
            dataset_version: country.dataset_version.clone(),
        }),
        hard_blocks: hard_blocks_map
            .get(&country.code)
            .cloned()
            .unwrap_or_default(),
        stored_readiness: stored_readiness_map.get(&country.code).cloned(),
        sanctions_adapter: SanctionsAdapterSnapshot::unconfigured_offline(),
        evidence_records: evidence_map.get(&country.code).cloned().unwrap_or_default(),
        owner_approvals: owner_approvals.to_vec(),
        has_payment_dispute_lifecycle_ops: false,
    }
}

impl GlobalReadinessAggregationService {
    /// Checks `users.is_platform_admin` inside an explicit `SET TRANSACTION READ ONLY` transaction.
    pub async fn is_active_platform_admin(
        pool: &PgPool,
        user_id: UserId,
    ) -> Result<bool, DomainError> {
        let mut tx = begin_read_only_tx(pool).await?;
        let (is_admin,): (bool,) = sqlx::query_as(
            r#"
            SELECT COALESCE(
                (SELECT is_platform_admin FROM users WHERE id = $1 AND status = 'active'),
                false
            )
            "#,
        )
        .bind(user_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;
        tx.rollback().await?;
        Ok(is_admin)
    }

    /// `GET /api/v1/admin/readiness/overview`
    pub async fn get_readiness_overview(
        pool: &PgPool,
        release_action_filter: Option<ReleaseAction>,
        evaluated_at: DateTime<Utc>,
    ) -> Result<AdminReadinessOverviewResponse, DomainError> {
        let mut tx = begin_read_only_tx(pool).await?;

        let countries = load_countries_batch_in_tx(&mut tx, None, None, None).await?;
        let all_codes: Vec<String> = countries.iter().map(|c| c.code.clone()).collect();
        let hard_blocks_map = load_hard_blocks_for_countries_in_tx(&mut tx, &all_codes).await?;
        let stored_readiness_map =
            load_stored_readiness_for_countries_in_tx(&mut tx, &all_codes).await?;
        let all_evidence_full =
            load_all_evidence_full_in_tx(&mut tx, None, None, None, None, None, None).await?;
        let owner_approvals_full = load_owner_approvals_full_in_tx(&mut tx).await?;

        let (
            live_payment_providers_active,
            external_tax_providers_active,
            live_fx_providers_active,
            active_data_residency_regions,
        ): (i64, i64, i64, i64) = sqlx::query_as(
            r#"
            SELECT
                (SELECT COUNT(*) FROM payment_provider_configs WHERE lifecycle_state = 'active'),
                (SELECT COUNT(*) FROM tax_provider_configs WHERE lifecycle_state = 'active' AND provider_id <> 'manual_v1'),
                (SELECT COUNT(*) FROM fx_provider_configs WHERE lifecycle_state = 'active' AND is_synthetic_test_only = false),
                (SELECT COUNT(*) FROM privacy_data_region_policies WHERE transfer_status = 'approved')
            "#,
        )
        .fetch_one(&mut *tx)
        .await?;

        tx.rollback().await?;

        let owner_approvals: Vec<OwnerApprovalSnapshot> = owner_approvals_full
            .iter()
            .map(|r| r.snapshot.clone())
            .collect();

        let mut platform_evidence_by_country: HashMap<String, Vec<EvidenceRecordSnapshot>> =
            HashMap::new();
        let mut release_evidence: Vec<EvidenceRecordSnapshot> = Vec::new();
        let mut scope_counts: HashMap<ReadinessApiScopeFilter, ScopeCoverageSummary> =
            HashMap::new();
        for sc in [
            ReadinessApiScopeFilter::PlatformCountry,
            ReadinessApiScopeFilter::StoreMarket,
            ReadinessApiScopeFilter::PlatformReleaseGovernance,
        ] {
            scope_counts.insert(
                sc,
                ScopeCoverageSummary {
                    scope: sc,
                    evidence_total: 0,
                    current_verified_count: 0,
                    conditional_count: 0,
                    pending_count: 0,
                    expired_count: 0,
                    revoked_count: 0,
                    superseded_count: 0,
                    rejected_count: 0,
                },
            );
        }

        let mut domain_ev_counts: HashMap<String, (usize, usize, usize, usize, usize, usize)> =
            HashMap::new();
        let mut total_ev_current = 0usize;
        let mut total_ev_conditional = 0usize;
        let mut total_ev_pending = 0usize;
        let mut total_ev_expired = 0usize;
        let mut total_ev_revoked = 0usize;
        let mut total_ev_rejected = 0usize;
        let mut total_ev_superseded = 0usize;
        let mut external_specialist_reviews_verified = 0usize;
        let mut current_platform_gates_present: HashMap<(String, String), bool> = HashMap::new();

        for full in &all_evidence_full {
            let ev = &full.snapshot;
            let class = classify_evidence_at(
                &ev.status,
                ev.expires_at,
                ev.revoked_at,
                ev.superseded_at,
                ev.is_superseded_by_child,
                evaluated_at,
            );
            match class {
                "current" => total_ev_current += 1,
                "conditional" => total_ev_conditional += 1,
                "pending" => total_ev_pending += 1,
                "expired" => total_ev_expired += 1,
                "revoked" => total_ev_revoked += 1,
                "rejected" => total_ev_rejected += 1,
                "superseded" => total_ev_superseded += 1,
                _ => {}
            }
            if class == "current"
                && matches!(
                    ev.evidence_kind.as_str(),
                    "external_specialist_opinion" | "external_pentest_report"
                )
            {
                external_specialist_reviews_verified += 1;
            }
            let scope_key = match ev.readiness_scope.as_str() {
                "platform_country" => ReadinessApiScopeFilter::PlatformCountry,
                "store_market" => ReadinessApiScopeFilter::StoreMarket,
                _ => ReadinessApiScopeFilter::PlatformReleaseGovernance,
            };
            if let Some(sc) = scope_counts.get_mut(&scope_key) {
                sc.evidence_total += 1;
                match class {
                    "current" => sc.current_verified_count += 1,
                    "conditional" => sc.conditional_count += 1,
                    "pending" => sc.pending_count += 1,
                    "expired" => sc.expired_count += 1,
                    "revoked" => sc.revoked_count += 1,
                    "superseded" => sc.superseded_count += 1,
                    "rejected" => sc.rejected_count += 1,
                    _ => {}
                }
            }
            let d_entry = domain_ev_counts.entry(ev.domain_id.clone()).or_default();
            d_entry.0 += 1;
            match class {
                "current" => d_entry.1 += 1,
                "expired" => d_entry.2 += 1,
                "revoked" => d_entry.3 += 1,
                "superseded" => d_entry.4 += 1,
                "pending" => d_entry.5 += 1,
                _ => {}
            }

            if ev.readiness_scope == "platform_country" {
                if let Some(ref cc) = ev.country_code {
                    platform_evidence_by_country
                        .entry(cc.clone())
                        .or_default()
                        .push(ev.clone());
                    if class == "current" {
                        if let Some(ref g) = ev.gate_id {
                            current_platform_gates_present.insert((cc.clone(), g.clone()), true);
                        }
                    }
                }
            } else if ev.readiness_scope == "platform_release_governance" {
                release_evidence.push(ev.clone());
            }
        }

        let mut evaluated_country_counts = ReadinessStatusCounts::default();
        let mut domain_status_counts: BTreeMap<ReadinessDomain, ReadinessStatusCounts> =
            BTreeMap::new();
        for d in ReadinessDomain::ALL {
            domain_status_counts.insert(d, ReadinessStatusCounts::default());
        }

        let mut stored_supported_count = 0usize;
        let mut stored_conditional_count = 0usize;
        let mut stored_pending_review_count = 0usize;
        let mut stored_blocked_count = 0usize;
        let mut active_hard_blocked_countries_count = 0usize;
        let mut overall_country_status = ReadinessStatus::Ready;
        let mut any_country_commercial_granted = false;

        for country in &countries {
            if let Some(sr) = stored_readiness_map.get(&country.code) {
                match sr.stored_readiness_state {
                    CountryReadinessState::Supported => stored_supported_count += 1,
                    CountryReadinessState::Conditional => stored_conditional_count += 1,
                    CountryReadinessState::PendingReview => stored_pending_review_count += 1,
                    CountryReadinessState::Blocked => stored_blocked_count += 1,
                }
            } else {
                stored_pending_review_count += 1;
            }
            let has_active_hb = hard_blocks_map.get(&country.code).is_some_and(|hbs| {
                hbs.iter().any(|hb| {
                    hb.active
                        && hb.effective_from <= evaluated_at
                        && hb.effective_until.is_none_or(|u| u > evaluated_at)
                })
            });
            if has_active_hb {
                active_hard_blocked_countries_count += 1;
            }

            let eval_input = build_platform_country_input_from_batch(
                country,
                &hard_blocks_map,
                &stored_readiness_map,
                &platform_evidence_by_country,
                &owner_approvals,
                evaluated_at,
            );
            let eval = GlobalMarketReadinessEvaluator::evaluate_platform_country(&eval_input);
            evaluated_country_counts.increment(eval.overall_status);
            overall_country_status = overall_country_status.combine(eval.overall_status);
            if eval.commercial_authorization_granted {
                any_country_commercial_granted = true;
            }
            for dom in &eval.domains {
                if let Some(cnt) = domain_status_counts.get_mut(&dom.domain) {
                    cnt.increment(dom.status);
                }
            }
        }

        let missing_platform_country_gates_count = countries
            .len()
            .saturating_mul(CountryPromotionGate::ALL.len())
            .saturating_sub(current_platform_gates_present.len());

        // Server-side derived Release Governance Posture (NEVER client-controlled)
        let posture =
            resolve_server_side_release_governance_posture(&release_evidence, evaluated_at);
        let actions_to_eval: Vec<ReleaseAction> = match release_action_filter {
            Some(a) => vec![a],
            None => ReleaseAction::ALL.to_vec(),
        };
        let mut release_actions_summary = Vec::with_capacity(actions_to_eval.len());
        let mut overall_release_status = ReadinessStatus::Ready;
        for action in actions_to_eval {
            let rel_eval = GlobalMarketReadinessEvaluator::evaluate_release_governance(
                &PlatformReleaseGovernanceInput {
                    evaluated_at,
                    release_action: action,
                    owner_approvals: owner_approvals.clone(),
                    evidence_records: release_evidence.clone(),
                    has_server_side_branch_protection: posture.has_server_side_branch_protection,
                    has_server_side_env_protection: posture.has_server_side_env_protection,
                    release_workflow_quarantined: posture.release_workflow_quarantined,
                },
            );
            overall_release_status = overall_release_status.combine(rel_eval.overall_status);
            release_actions_summary.push(ReleaseActionReadinessSummary {
                release_action: action,
                overall_status: rel_eval.overall_status,
                commercial_authorization_granted: rel_eval.commercial_authorization_granted,
                blocker_count: rel_eval.blockers.len(),
                blocker_codes: rel_eval.blockers.iter().map(|b| b.code.clone()).collect(),
                condition_count: rel_eval.conditions.len(),
            });
        }

        let mut active_approved_count = 0usize;
        let mut owner_direction_confirmed_count = 0usize;
        let mut pending_approval_count = 0usize;
        let mut not_authorized_count = 0usize;
        let mut revoked_approval_count = 0usize;
        let mut superseded_approval_count = 0usize;
        let mut expired_approval_count = 0usize;
        let mut a6_b_approved_countries_count = 0usize;
        let mut auth_latest_map: BTreeMap<String, OwnerAuthStatusSummary> = BTreeMap::new();

        for full in &owner_approvals_full {
            let ap = &full.snapshot;
            let active = is_owner_approval_effective_active(ap, evaluated_at);
            match ap.status.as_str() {
                "owner_approved" if active => {
                    active_approved_count += 1;
                    if ap.decision_id == "A6-B" && ap.country_code.is_some() {
                        a6_b_approved_countries_count += 1;
                    }
                }
                "owner_direction_confirmed" if active => owner_direction_confirmed_count += 1,
                "pending_owner_approval" | "pending_country_readiness" => {
                    pending_approval_count += 1
                }
                "not_authorized" => not_authorized_count += 1,
                "revoked" => revoked_approval_count += 1,
                "superseded" => superseded_approval_count += 1,
                "expired" => expired_approval_count += 1,
                _ => {
                    if ap.is_superseded_by_child {
                        superseded_approval_count += 1;
                    } else if ap.expires_at.is_some_and(|e| e <= evaluated_at) {
                        expired_approval_count += 1;
                    }
                }
            }
            if let Some(ref auth_id) = ap.auth_id {
                if !ap.is_superseded_by_child {
                    auth_latest_map.entry(auth_id.clone()).or_insert_with(|| {
                        OwnerAuthStatusSummary {
                            auth_id: auth_id.clone(),
                            decision_id: ap.decision_id.clone(),
                            scope_code: ap.scope_code.clone(),
                            status: ap.status.clone(),
                            effective_active: active,
                            approved_on: ap.approved_on,
                            approved_at: ap.approved_at,
                        }
                    });
                }
            }
        }

        let domain_summaries: Vec<DomainOverviewSummary> = ReadinessDomain::ALL
            .iter()
            .map(|&dom| {
                let d_id = dom.domain_id().to_string();
                let ev_tuple = domain_ev_counts.get(&d_id).copied().unwrap_or_default();
                DomainOverviewSummary {
                    domain: dom,
                    domain_id: d_id,
                    ordinal: dom.ordinal(),
                    status_counts: domain_status_counts.remove(&dom).unwrap_or_default(),
                    evidence_total: ev_tuple.0,
                    evidence_current_count: ev_tuple.1,
                    evidence_expired_count: ev_tuple.2,
                    evidence_revoked_count: ev_tuple.3,
                    evidence_superseded_count: ev_tuple.4,
                    evidence_pending_count: ev_tuple.5,
                }
            })
            .collect();

        let scope_coverage = [
            ReadinessApiScopeFilter::PlatformCountry,
            ReadinessApiScopeFilter::StoreMarket,
            ReadinessApiScopeFilter::PlatformReleaseGovernance,
        ]
        .into_iter()
        .filter_map(|sc| scope_counts.remove(&sc))
        .collect();

        let overall_status = overall_country_status.combine(overall_release_status);
        let commercial_authorization_granted =
            any_country_commercial_granted && stored_supported_count > 0;

        Ok(AdminReadinessOverviewResponse {
            contract_version: READINESS_API_CONTRACT_VERSION.to_string(),
            evaluated_at,
            read_only_projection: true,
            commercial_authorization_granted,
            overall_status,
            overall_country_readiness_status: overall_country_status,
            overall_release_governance_status: overall_release_status,
            status_counts: evaluated_country_counts.clone(),
            country_summary: CountryReadinessOverviewSummary {
                total_active_countries: countries.len(),
                stored_supported_count,
                stored_conditional_count,
                stored_pending_review_count,
                stored_blocked_count,
                active_hard_blocked_countries_count,
                evaluated_status_counts: evaluated_country_counts,
            },
            domain_summaries,
            scope_coverage,
            evidence_summary: EvidenceLedgerSummary {
                total_records: all_evidence_full.len(),
                current_verified_count: total_ev_current,
                conditional_count: total_ev_conditional,
                pending_count: total_ev_pending,
                expired_count: total_ev_expired,
                revoked_count: total_ev_revoked,
                rejected_count: total_ev_rejected,
                superseded_count: total_ev_superseded,
                missing_platform_country_gates_count,
            },
            owner_approvals_summary: OwnerApprovalsOverviewSummary {
                total_records: owner_approvals_full.len(),
                active_approved_count,
                owner_direction_confirmed_count,
                pending_count: pending_approval_count,
                not_authorized_count,
                revoked_count: revoked_approval_count,
                superseded_count: superseded_approval_count,
                expired_count: expired_approval_count,
                a6_b_approved_countries_count,
                auth_01_to_09_statuses: auth_latest_map.into_values().collect(),
                does_not_imply_authorization: true,
            },
            release_governance: ReleaseGovernanceOverview {
                posture_source: "server_side_verified_state".to_string(),
                has_server_side_branch_protection: posture.has_server_side_branch_protection,
                has_server_side_env_protection: posture.has_server_side_env_protection,
                release_workflow_quarantined: posture.release_workflow_quarantined,
                overall_status: overall_release_status,
                actions: release_actions_summary,
            },
            non_activation_indicators: NonActivationIndicators {
                countries_marked_supported: stored_supported_count,
                live_payment_providers_active: usize::try_from(live_payment_providers_active)
                    .unwrap_or(0),
                external_tax_providers_active: usize::try_from(external_tax_providers_active)
                    .unwrap_or(0),
                live_fx_providers_active: usize::try_from(live_fx_providers_active).unwrap_or(0),
                active_data_residency_regions: usize::try_from(active_data_residency_regions)
                    .unwrap_or(0),
                external_specialist_reviews_verified,
                commercial_activation_permitted: commercial_authorization_granted,
            },
            parity_disclosures: ParityDisclosures::default(),
        })
    }

    /// `GET /api/v1/admin/readiness/countries/{country_code}`
    pub async fn get_readiness_country_detail(
        pool: &PgPool,
        options: &ReadinessCountryDetailOptions,
        evaluated_at: DateTime<Utc>,
    ) -> Result<AdminReadinessCountryDetailResponse, DomainError> {
        let canonical = CountryCode::parse_canonical(&options.country_code)?;
        let cc = canonical.as_str().to_string();

        let mut tx = begin_read_only_tx(pool).await?;
        let country_rows = load_countries_batch_in_tx(&mut tx, Some(&cc), Some(1), Some(0)).await?;
        let country_row = country_rows
            .into_iter()
            .next()
            .ok_or_else(|| DomainError::NotFound {
                code: "COUNTRY_NOT_FOUND",
                message: format!("Active country '{cc}' not found in geography registry"),
            })?;

        let platform_input = load_platform_country_input_in_tx(
            &mut tx,
            &cc,
            options.subdivision_code.as_deref(),
            evaluated_at,
        )
        .await?;

        let stored_state_str = platform_input
            .stored_readiness
            .as_ref()
            .map(|r| r.stored_readiness_state.as_str().to_string())
            .unwrap_or_else(|| "pending_review".to_string());
        let hard_blocked = platform_input.hard_blocks.iter().any(|hb| {
            hb.active
                && hb.effective_from <= evaluated_at
                && hb.effective_until.is_none_or(|u| u > evaluated_at)
        });

        let owner_approval_refs = if options.include_owner_approvals {
            load_owner_approvals_full_in_tx(&mut tx)
                .await?
                .into_iter()
                .filter(|r| {
                    r.snapshot.country_code.as_deref() == Some(cc.as_str())
                        || matches!(r.snapshot.decision_id.as_str(), "A6-A" | "A6-B")
                })
                .map(|r| owner_approval_row_to_view(r, evaluated_at))
                .collect()
        } else {
            Vec::new()
        };

        let evaluation = match options.scope {
            ReadinessApiScopeFilter::PlatformCountry => {
                GlobalMarketReadinessEvaluator::evaluate_platform_country(&platform_input)
            }
            ReadinessApiScopeFilter::StoreMarket => {
                let store_id =
                    options
                        .authorized_store_id
                        .ok_or_else(|| DomainError::Forbidden {
                            code: "STORE_SCOPE_REQUIRED",
                            message:
                                "Authorized store scope is required for store_market evaluation"
                                    .to_string(),
                        })?;
                let store_snapshot =
                    load_store_market_snapshot_in_tx(&mut tx, store_id, &cc).await?;
                let currency_settlement_mode =
                    CurrencySettlementMode::SingleCurrencySameSettlement {
                        currency: store_snapshot.store_base_currency.clone(),
                    };
                GlobalMarketReadinessEvaluator::evaluate_store_market(&StoreMarketEvaluationInput {
                    evaluated_at,
                    store_id,
                    country_code: cc.clone(),
                    subdivision_code: options.subdivision_code.clone(),
                    product_kinds: vec![options.product_kind],
                    fulfillment_mode: options.fulfillment_mode,
                    payment_rail_mode: options.payment_rail_mode,
                    currency_settlement_mode,
                    platform_country_input: platform_input,
                    store_snapshot,
                })
            }
            ReadinessApiScopeFilter::PlatformReleaseGovernance => {
                return Err(DomainError::Validation {
                    code: "INVALID_SCOPE_FILTER",
                    message: "Country detail does not support platform_release_governance scope"
                        .to_string(),
                });
            }
        };

        tx.rollback().await?;

        Ok(AdminReadinessCountryDetailResponse {
            contract_version: READINESS_API_CONTRACT_VERSION.to_string(),
            evaluated_at,
            read_only_projection: true,
            does_not_activate_country: true,
            country: CountryReadinessMetadata {
                country_code: country_row.code,
                alpha3: country_row.alpha3,
                numeric_code: country_row.numeric_code,
                official_name_en: country_row.official_name_en,
                entity_type: country_row.entity_type,
                lifecycle_status: country_row.lifecycle_status,
                has_iso3166_2_subdivisions: country_row.has_iso3166_2_subdivisions,
                dataset_version: country_row.dataset_version,
                stored_readiness_state: stored_state_str,
                hard_blocked,
            },
            evaluation,
            owner_approval_refs,
        })
    }

    /// `GET /api/v1/admin/readiness/matrix`
    pub async fn list_readiness_matrix(
        pool: &PgPool,
        filter: &ReadinessMatrixFilter,
        evaluated_at: DateTime<Utc>,
    ) -> Result<AdminReadinessMatrixResponse, DomainError> {
        let mut tx = begin_read_only_tx(pool).await?;

        let (total_items, page_countries): (usize, Vec<CountryTableRow>) =
            if filter.status.is_none() {
                // Fast SQL pagination path: NEVER load all 249 countries when paginating without status filter
                let (total_count,): (i64,) = sqlx::query_as(
                    r#"
                SELECT COUNT(*)
                  FROM countries
                 WHERE lifecycle_status = 'officially_assigned'
                   AND ($1::text IS NULL OR trim(code) = $1)
                "#,
                )
                .bind(filter.country_code.as_deref())
                .fetch_one(&mut *tx)
                .await?;
                let offset = i64::from(filter.page.saturating_sub(1)) * i64::from(filter.limit);
                let rows = load_countries_batch_in_tx(
                    &mut tx,
                    filter.country_code.as_deref(),
                    Some(i64::from(filter.limit)),
                    Some(offset),
                )
                .await?;
                (usize::try_from(total_count).unwrap_or(0), rows)
            } else {
                let rows =
                    load_countries_batch_in_tx(&mut tx, filter.country_code.as_deref(), None, None)
                        .await?;
                (rows.len(), rows)
            };

        let codes: Vec<String> = page_countries.iter().map(|c| c.code.clone()).collect();
        let hard_blocks_map = load_hard_blocks_for_countries_in_tx(&mut tx, &codes).await?;
        let stored_readiness_map =
            load_stored_readiness_for_countries_in_tx(&mut tx, &codes).await?;
        let platform_evidence_map =
            load_platform_evidence_for_countries_in_tx(&mut tx, &codes).await?;
        let owner_approvals = load_owner_approvals_in_tx(&mut tx).await?;

        let mut evaluated_rows = Vec::with_capacity(page_countries.len());
        for country in &page_countries {
            let platform_input = build_platform_country_input_from_batch(
                country,
                &hard_blocks_map,
                &stored_readiness_map,
                &platform_evidence_map,
                &owner_approvals,
                evaluated_at,
            );
            let eval = match filter.scope {
                ReadinessApiScopeFilter::PlatformCountry => {
                    GlobalMarketReadinessEvaluator::evaluate_platform_country(&platform_input)
                }
                ReadinessApiScopeFilter::StoreMarket => {
                    let store_id =
                        filter
                            .authorized_store_id
                            .ok_or_else(|| DomainError::Forbidden {
                                code: "STORE_SCOPE_REQUIRED",
                                message:
                                    "Authorized store scope is required for store_market matrix"
                                        .to_string(),
                            })?;
                    let store_snapshot =
                        load_store_market_snapshot_in_tx(&mut tx, store_id, &country.code).await?;
                    let currency_settlement_mode =
                        CurrencySettlementMode::SingleCurrencySameSettlement {
                            currency: store_snapshot.store_base_currency.clone(),
                        };
                    GlobalMarketReadinessEvaluator::evaluate_store_market(
                        &StoreMarketEvaluationInput {
                            evaluated_at,
                            store_id,
                            country_code: country.code.clone(),
                            subdivision_code: None,
                            product_kinds: vec![filter.product_kind],
                            fulfillment_mode: filter.fulfillment_mode,
                            payment_rail_mode: filter.payment_rail_mode,
                            currency_settlement_mode,
                            platform_country_input: platform_input,
                            store_snapshot,
                        },
                    )
                }
                ReadinessApiScopeFilter::PlatformReleaseGovernance => {
                    return Err(DomainError::Validation {
                        code: "INVALID_SCOPE_FILTER",
                        message: "Matrix does not support platform_release_governance scope"
                            .to_string(),
                    });
                }
            };

            if let Some(target_status) = filter.status {
                let matched = match filter.domain {
                    Some(dom) => eval
                        .domains
                        .iter()
                        .find(|d| d.domain == dom)
                        .is_some_and(|d| d.status == target_status),
                    None => eval.overall_status == target_status,
                };
                if !matched {
                    continue;
                }
            }

            let domain_cells: Vec<ReadinessMatrixDomainCell> = eval
                .domains
                .iter()
                .filter(|d| filter.domain.is_none_or(|target| d.domain == target))
                .map(|d| ReadinessMatrixDomainCell {
                    domain: d.domain,
                    domain_id: d.domain.domain_id().to_string(),
                    ordinal: d.domain.ordinal(),
                    status: d.status,
                    blocker_count: d.blockers.len(),
                    condition_count: d.conditions.len(),
                    evidence_count: d.evidence_refs.len(),
                })
                .collect();

            evaluated_rows.push(ReadinessMatrixRow {
                scope_kind: filter.scope,
                country_code: country.code.clone(),
                official_name_en: country.official_name_en.clone(),
                store_id: filter.authorized_store_id.map(StoreId::as_uuid),
                overall_status: eval.overall_status,
                platform_country_ceiling: eval.platform_country_ceiling,
                commercial_authorization_granted: eval.commercial_authorization_granted,
                blocker_count: eval.blockers.len(),
                condition_count: eval.conditions.len(),
                domains: domain_cells,
            });
        }

        tx.rollback().await?;

        // Deterministic sort by country_code ASC
        evaluated_rows.sort_by(|a, b| a.country_code.cmp(&b.country_code));

        let (final_total, final_items) = if filter.status.is_some() {
            let total = evaluated_rows.len();
            let start = usize::try_from(filter.page.saturating_sub(1))
                .unwrap_or(0)
                .saturating_mul(usize::try_from(filter.limit).unwrap_or(20));
            let lim = usize::try_from(filter.limit).unwrap_or(20);
            let slice = if start >= total {
                Vec::new()
            } else {
                evaluated_rows.into_iter().skip(start).take(lim).collect()
            };
            (total, slice)
        } else {
            (total_items, evaluated_rows)
        };

        Ok(AdminReadinessMatrixResponse {
            contract_version: READINESS_API_CONTRACT_VERSION.to_string(),
            evaluated_at,
            read_only_projection: true,
            does_not_activate_country: true,
            filters: ReadinessMatrixAppliedFilters {
                scope: filter.scope,
                country_code: filter.country_code.clone(),
                status: filter.status,
                domain_id: filter.domain.map(|d| d.domain_id().to_string()),
                store_id: filter.authorized_store_id.map(StoreId::as_uuid),
            },
            pagination: PagePaginationMeta::from_counts(filter.page, filter.limit, final_total),
            items: final_items,
            parity_disclosures: ParityDisclosures::default(),
        })
    }

    /// `GET /api/v1/admin/readiness/evidence`
    pub async fn list_readiness_evidence(
        pool: &PgPool,
        filter: &ReadinessEvidenceFilter,
        evaluated_at: DateTime<Utc>,
    ) -> Result<AdminReadinessEvidenceResponse, DomainError> {
        let mut tx = begin_read_only_tx(pool).await?;

        let all_matching = load_all_evidence_full_in_tx(
            &mut tx,
            filter.scope.map(ReadinessApiScopeFilter::as_str),
            filter.authorized_store_id,
            filter.domain_id.as_deref(),
            filter.country_code.as_deref(),
            filter.status.as_deref(),
            filter.evidence_kind.as_deref(),
        )
        .await?;

        // Build missing requirements for platform_country gates when requested or country-filtered
        let mut missing_requirements = Vec::new();
        let include_platform_missing = matches!(
            filter.scope,
            None | Some(ReadinessApiScopeFilter::PlatformCountry)
        ) && (filter.country_code.is_some()
            || filter.classification.as_deref() == Some("missing"));

        if include_platform_missing {
            let target_countries: Vec<String> = if let Some(ref cc) = filter.country_code {
                vec![cc.clone()]
            } else {
                load_countries_batch_in_tx(&mut tx, None, Some(25), Some(0))
                    .await?
                    .into_iter()
                    .map(|c| c.code)
                    .collect()
            };
            let current_map =
                load_platform_evidence_for_countries_in_tx(&mut tx, &target_countries).await?;
            for cc in target_countries {
                let evs = current_map.get(&cc);
                for gate in CountryPromotionGate::ALL {
                    let dom_id = gate_to_domain_id(gate);
                    if let Some(ref filter_dom) = filter.domain_id {
                        if filter_dom != dom_id {
                            continue;
                        }
                    }
                    if let Some(ref filter_kind) = filter.evidence_kind {
                        if filter_kind != "country_promotion_gate" {
                            continue;
                        }
                    }
                    let has_current = evs.is_some_and(|list| {
                        list.iter().any(|e| {
                            e.gate_id.as_deref() == Some(gate.as_str())
                                && classify_evidence_at(
                                    &e.status,
                                    e.expires_at,
                                    e.revoked_at,
                                    e.superseded_at,
                                    e.is_superseded_by_child,
                                    evaluated_at,
                                ) == "current"
                        })
                    });
                    if !has_current {
                        missing_requirements.push(MissingEvidenceRequirement {
                            readiness_scope: "platform_country".to_string(),
                            domain_id: dom_id.to_string(),
                            country_code: Some(cc.clone()),
                            gate_id: Some(gate.as_str().to_string()),
                            external_gate_id: None,
                            evidence_kind: "country_promotion_gate".to_string(),
                            classification: "missing".to_string(),
                            reason_code: "MISSING_VERIFIED_PROMOTION_GATE_EVIDENCE".to_string(),
                        });
                    }
                }
            }
        }

        tx.rollback().await?;

        let mut projected: Vec<ReadinessEvidenceItemView> = Vec::with_capacity(all_matching.len());
        for full in all_matching {
            let ev = full.snapshot;
            let eff = classify_evidence_at(
                &ev.status,
                ev.expires_at,
                ev.revoked_at,
                ev.superseded_at,
                ev.is_superseded_by_child,
                evaluated_at,
            );
            if let Some(ref target_class) = filter.classification {
                if target_class == "missing" || target_class != eff {
                    continue;
                }
            }
            projected.push(ReadinessEvidenceItemView {
                id: ev.id,
                evidence_code: ev.evidence_code,
                readiness_scope: ev.readiness_scope,
                store_id: ev.store_id.map(StoreId::as_uuid),
                domain_id: ev.domain_id,
                country_code: ev.country_code,
                gate_id: ev.gate_id,
                external_gate_id: ev.external_gate_id,
                evidence_kind: ev.evidence_kind,
                status: ev.status,
                effective_classification: eff.to_string(),
                is_superseded_by_child: ev.is_superseded_by_child,
                reviewer_role: ev.reviewer_role,
                reviewer_identifier: ev.reviewer_identifier,
                artifact_uri_or_ref: ev.artifact_uri_or_ref,
                artifact_sha256: ev.artifact_sha256,
                conditions: ev.conditions,
                verified_at: ev.verified_at,
                expires_at: ev.expires_at,
                revoked_at: ev.revoked_at,
                superseded_at: ev.superseded_at,
                supersedes_evidence_id: full.supersedes_evidence_id,
                created_at: full.created_at,
                updated_at: full.updated_at,
            });
        }

        let total_items = projected.len();
        let start = usize::try_from(filter.page.saturating_sub(1))
            .unwrap_or(0)
            .saturating_mul(usize::try_from(filter.limit).unwrap_or(25));
        let lim = usize::try_from(filter.limit).unwrap_or(25);
        let items = if start >= total_items {
            Vec::new()
        } else {
            projected.into_iter().skip(start).take(lim).collect()
        };

        let total_missing_requirements = missing_requirements.len();
        Ok(AdminReadinessEvidenceResponse {
            contract_version: READINESS_API_CONTRACT_VERSION.to_string(),
            evaluated_at,
            read_only_projection: true,
            pagination: PagePaginationMeta::from_counts(filter.page, filter.limit, total_items),
            items,
            total_missing_requirements,
            missing_requirements,
        })
    }

    /// `GET /api/v1/admin/readiness/approvals`
    pub async fn list_owner_approvals(
        pool: &PgPool,
        filter: &ReadinessOwnerApprovalsFilter,
        evaluated_at: DateTime<Utc>,
    ) -> Result<AdminReadinessApprovalsResponse, DomainError> {
        let mut tx = begin_read_only_tx(pool).await?;

        let (total_count,): (i64,) = sqlx::query_as(
            r#"
            SELECT COUNT(*)
              FROM owner_approval_records r
             WHERE ($1::text IS NULL OR r.decision_id = $1)
               AND ($2::text IS NULL OR r.auth_id = $2)
               AND ($3::text IS NULL OR trim(r.country_code) = $3)
               AND ($4::text IS NULL OR r.status = $4)
               AND ($5::text IS NULL OR r.scope_code = $5)
            "#,
        )
        .bind(filter.decision_id.as_deref())
        .bind(filter.auth_id.as_deref())
        .bind(filter.country_code.as_deref())
        .bind(filter.status.as_deref())
        .bind(filter.scope_code.as_deref())
        .fetch_one(&mut *tx)
        .await?;

        let offset = i64::from(filter.page.saturating_sub(1)) * i64::from(filter.limit);
        let rows = sqlx::query(
            r#"
            SELECT
                r.id,
                r.decision_id,
                r.auth_id,
                CASE WHEN r.country_code IS NULL THEN NULL ELSE trim(r.country_code) END AS country_code,
                r.scope_code,
                r.event_kind,
                r.status,
                r.permitted_actions_json,
                r.prohibited_actions_json,
                r.approver_ref,
                r.approved_on,
                r.approved_at,
                r.expires_at,
                r.source_doc_path,
                trim(r.source_commit_sha) AS source_commit_sha,
                trim(r.source_doc_sha256) AS source_doc_sha256,
                r.supersedes_record_id,
                r.recorded_at,
                EXISTS (
                    SELECT 1
                      FROM owner_approval_records s
                     WHERE s.supersedes_record_id = r.id
                ) AS is_superseded_by_child
              FROM owner_approval_records r
             WHERE ($1::text IS NULL OR r.decision_id = $1)
               AND ($2::text IS NULL OR r.auth_id = $2)
               AND ($3::text IS NULL OR trim(r.country_code) = $3)
               AND ($4::text IS NULL OR r.status = $4)
               AND ($5::text IS NULL OR r.scope_code = $5)
             ORDER BY r.decision_id ASC,
                      r.auth_id ASC NULLS FIRST,
                      r.country_code ASC NULLS FIRST,
                      r.recorded_at DESC,
                      r.id ASC
             LIMIT $6
            OFFSET $7
            "#,
        )
        .bind(filter.decision_id.as_deref())
        .bind(filter.auth_id.as_deref())
        .bind(filter.country_code.as_deref())
        .bind(filter.status.as_deref())
        .bind(filter.scope_code.as_deref())
        .bind(i64::from(filter.limit))
        .bind(offset)
        .fetch_all(&mut *tx)
        .await?;

        tx.rollback().await?;

        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let permitted_json: serde_json::Value = row.try_get("permitted_actions_json")?;
            let prohibited_json: serde_json::Value = row.try_get("prohibited_actions_json")?;
            let full = OwnerApprovalFullRow {
                snapshot: OwnerApprovalSnapshot {
                    id: row.try_get("id")?,
                    decision_id: row.try_get("decision_id")?,
                    auth_id: row.try_get("auth_id")?,
                    country_code: row.try_get("country_code")?,
                    scope_code: row.try_get("scope_code")?,
                    event_kind: row.try_get("event_kind")?,
                    status: row.try_get("status")?,
                    permitted_actions: serde_json::from_value(permitted_json).unwrap_or_default(),
                    prohibited_actions: serde_json::from_value(prohibited_json).unwrap_or_default(),
                    approver_ref: row.try_get("approver_ref")?,
                    approved_on: row.try_get("approved_on")?,
                    approved_at: row.try_get("approved_at")?,
                    expires_at: row.try_get("expires_at")?,
                    source_doc_path: row.try_get("source_doc_path")?,
                    source_commit_sha: row.try_get("source_commit_sha")?,
                    source_doc_sha256: row.try_get("source_doc_sha256")?,
                    is_superseded_by_child: row.try_get("is_superseded_by_child")?,
                },
                supersedes_record_id: row.try_get("supersedes_record_id")?,
                recorded_at: row.try_get("recorded_at")?,
            };
            items.push(owner_approval_row_to_view(full, evaluated_at));
        }

        let total_items = usize::try_from(total_count).unwrap_or(0);
        Ok(AdminReadinessApprovalsResponse {
            contract_version: READINESS_API_CONTRACT_VERSION.to_string(),
            evaluated_at,
            read_only_projection: true,
            does_not_imply_authorization: true,
            non_implication_notices: vec![
                "A4_OPTION_A_DOES_NOT_GRANT_AUTH_01_THROUGH_AUTH_09".to_string(),
                "A6_A_GLOBAL_FIRST_STRATEGY_DOES_NOT_GRANT_A6_B_COUNTRY_ACTIVATION".to_string(),
                "AUTH_01_THROUGH_AUTH_09_ARE_STRICTLY_INDEPENDENT_OWNER_GATES".to_string(),
            ],
            pagination: PagePaginationMeta::from_counts(filter.page, filter.limit, total_items),
            items,
        })
    }

    /// `GET /api/v1/admin/readiness/audits`
    /// Strictly read-only: NEVER inserts rows into `readiness_evidence_audits`.
    pub async fn list_readiness_audits(
        pool: &PgPool,
        filter: &ReadinessAuditsFilter,
        evaluated_at: DateTime<Utc>,
    ) -> Result<AdminReadinessAuditsResponse, DomainError> {
        let mut tx = begin_read_only_tx(pool).await?;

        let scope_str = filter.scope.map(ReadinessApiScopeFilter::as_str);
        let store_uuid = filter.authorized_store_id.map(StoreId::as_uuid);

        let (total_count,): (i64,) = sqlx::query_as(
            r#"
            SELECT COUNT(*)
              FROM readiness_evidence_audits a
             WHERE ($1::text IS NULL OR a.event_kind = $1)
               AND ($2::text IS NULL OR trim(a.country_code) = $2)
               AND ($3::timestamptz IS NULL OR a.occurred_at >= $3)
               AND ($4::timestamptz IS NULL OR a.occurred_at <= $4)
               AND (
                   $5::text IS NULL
                   OR ($5 = 'store_market' AND a.store_id = $6)
                   OR ($5 = 'platform_country' AND a.store_id IS NULL AND a.country_code IS NOT NULL)
                   OR ($5 = 'platform_release_governance' AND a.store_id IS NULL AND a.country_code IS NULL)
               )
            "#,
        )
        .bind(filter.event_kind.as_deref())
        .bind(filter.country_code.as_deref())
        .bind(filter.from)
        .bind(filter.to)
        .bind(scope_str)
        .bind(store_uuid)
        .fetch_one(&mut *tx)
        .await?;

        let offset = i64::from(filter.page.saturating_sub(1)) * i64::from(filter.limit);
        let rows = sqlx::query(
            r#"
            SELECT
                a.id,
                a.event_kind,
                a.evidence_id,
                a.owner_approval_id,
                a.store_id,
                CASE WHEN a.country_code IS NULL THEN NULL ELSE trim(a.country_code) END AS country_code,
                a.actor_type,
                a.actor_ref,
                a.outcome,
                a.reason_code,
                a.correlation_id,
                a.metadata_json,
                a.occurred_at
              FROM readiness_evidence_audits a
             WHERE ($1::text IS NULL OR a.event_kind = $1)
               AND ($2::text IS NULL OR trim(a.country_code) = $2)
               AND ($3::timestamptz IS NULL OR a.occurred_at >= $3)
               AND ($4::timestamptz IS NULL OR a.occurred_at <= $4)
               AND (
                   $5::text IS NULL
                   OR ($5 = 'store_market' AND a.store_id = $6)
                   OR ($5 = 'platform_country' AND a.store_id IS NULL AND a.country_code IS NOT NULL)
                   OR ($5 = 'platform_release_governance' AND a.store_id IS NULL AND a.country_code IS NULL)
               )
             ORDER BY a.occurred_at DESC, a.id DESC
             LIMIT $7
            OFFSET $8
            "#,
        )
        .bind(filter.event_kind.as_deref())
        .bind(filter.country_code.as_deref())
        .bind(filter.from)
        .bind(filter.to)
        .bind(scope_str)
        .bind(store_uuid)
        .bind(i64::from(filter.limit))
        .bind(offset)
        .fetch_all(&mut *tx)
        .await?;

        tx.rollback().await?;

        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            let meta_val: serde_json::Value = row.try_get("metadata_json")?;
            items.push(ReadinessAuditEventView {
                id: row.try_get("id")?,
                event_kind: row.try_get("event_kind")?,
                evidence_id: row.try_get("evidence_id")?,
                owner_approval_id: row.try_get("owner_approval_id")?,
                store_id: row.try_get("store_id")?,
                country_code: row.try_get("country_code")?,
                actor_type: row.try_get("actor_type")?,
                actor_ref: row.try_get("actor_ref")?,
                outcome: row.try_get("outcome")?,
                reason_code: row.try_get("reason_code")?,
                correlation_id: row.try_get("correlation_id")?,
                metadata: project_audit_metadata(meta_val),
                occurred_at: row.try_get("occurred_at")?,
            });
        }

        let total_items = usize::try_from(total_count).unwrap_or(0);
        Ok(AdminReadinessAuditsResponse {
            contract_version: READINESS_API_CONTRACT_VERSION.to_string(),
            evaluated_at,
            read_only_projection: true,
            pagination: PagePaginationMeta::from_counts(filter.page, filter.limit, total_items),
            items,
        })
    }
}
