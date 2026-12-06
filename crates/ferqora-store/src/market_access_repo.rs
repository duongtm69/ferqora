//! PostgreSQL-backed Central Market-Access Policy Repository & Enforcement Service (`ferqora-store`).
//!
//! All server-side trust boundaries (catalog availability, cart, shipping quote, checkout quote,
//! checkout confirm, order creation, payment-intent creation, admin config, worker validation)
//! call this central service which delegates exclusively to `ferqora_foundation::MarketAccessPolicyEngine`.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use ferqora_foundation::{
    lookup_country, resolve_subdivision_for_country, ConfiguredGeographyBoundaryAdapter,
    CountryCode, CountryGateEvidence, CountryReadinessState, DomainError, MarketAccessDecision,
    MarketAccessEvaluationInput, MarketAccessPolicyContext, MarketAccessPolicyEngine,
    MarketEvaluationMode, MerchantDefaultRegionPolicy, MerchantSalesRegionPolicy,
    PlatformCountryReadinessRecord, ProductKind, ProductMarketRestriction, RequestId, StoreId,
    SubdivisionResolution, SubdivisionRestrictionRule, UserId,
};
use ferqora_observability::{AuditActorType, NewAuditEvent, PgAuditRepository};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::StoreScopeGuard;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformReadinessSummaryView {
    pub total_countries: usize,
    pub supported_count: usize,
    pub conditional_count: usize,
    pub pending_review_count: usize,
    pub blocked_count: usize,
    pub items: Vec<PlatformCountryReadinessItemView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformCountryReadinessItemView {
    pub country_code: String,
    pub alpha3: String,
    pub numeric_code: String,
    pub stable_id: String,
    pub official_name_en: String,
    pub entity_type: String,
    pub readiness_state: CountryReadinessState,
    pub policy_version: i64,
    pub policy_source: String,
    pub required_conditions: Vec<String>,
    pub gate_evidence: Vec<CountryGateEvidence>,
    pub owner_authorization_ref: Option<String>,
    pub notes: Option<String>,
    pub has_platform_hard_block: bool,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertMerchantMarketPolicyInput {
    pub default_policy: MerchantDefaultRegionPolicy,
    #[serde(default)]
    pub allowed_countries: Vec<String>,
    #[serde(default)]
    pub blocked_countries: Vec<String>,
    #[serde(default)]
    pub subdivision_restrictions: Vec<SubdivisionRestrictionRule>,
    #[serde(default)]
    pub required_conditions: Vec<String>,
    #[serde(default)]
    pub effective_from: Option<DateTime<Utc>>,
    #[serde(default)]
    pub effective_until: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertProductMarketRestrictionInput {
    pub product_id: Uuid,
    #[serde(default)]
    pub variant_id: Option<Uuid>,
    pub product_kind: ProductKind,
    #[serde(default)]
    pub allowed_countries: Vec<String>,
    #[serde(default)]
    pub blocked_countries: Vec<String>,
    #[serde(default)]
    pub blocked_subdivisions: Vec<String>,
    #[serde(default)]
    pub required_conditions: Vec<String>,
    #[serde(default = "default_true")]
    pub active: bool,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MarketAccessAuditView {
    pub id: Uuid,
    pub store_id: StoreId,
    pub event_kind: String,
    pub cart_id: Option<Uuid>,
    pub checkout_session_id: Option<Uuid>,
    pub order_id: Option<Uuid>,
    pub product_id: Option<Uuid>,
    pub variant_id: Option<Uuid>,
    pub country_code: Option<String>,
    pub subdivision_code: Option<String>,
    pub product_kind: Option<String>,
    pub outcome: String,
    pub decision_code: String,
    pub reason_code: String,
    pub policy_source: String,
    pub policy_version: String,
    pub required_conditions: Vec<String>,
    pub actor_type: String,
    pub actor_id: Option<Uuid>,
    pub trace_id: String,
    pub decided_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct MarketCheckTargetItem {
    pub product_id: Uuid,
    pub variant_id: Option<Uuid>,
    pub product_kind: ProductKind,
}

#[derive(Debug, Clone)]
pub struct MarketAuditTargetContext {
    pub event_kind: &'static str,
    pub cart_id: Option<Uuid>,
    pub checkout_session_id: Option<Uuid>,
    pub order_id: Option<Uuid>,
    pub actor_type: &'static str,
    pub actor_id: Option<Uuid>,
}

pub struct PgMarketAccessRepository;

impl PgMarketAccessRepository {
    /// Loads authoritative platform & store policy context inside an existing transaction.
    pub async fn load_policy_context_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        store_id: StoreId,
        country_code: &str,
    ) -> Result<MarketAccessPolicyContext, DomainError> {
        let store_uuid = store_id.as_uuid();
        let now = Utc::now();

        // 1. Platform hard blocks
        let hard_rows: Vec<(String, Option<String>)> = sqlx::query_as(
            r#"
            SELECT trim(country_code), subdivision_code
              FROM platform_hard_blocks
             WHERE active = true
               AND trim(country_code) = $1
               AND effective_from <= $2
               AND (effective_until IS NULL OR effective_until > $2)
            "#,
        )
        .bind(country_code)
        .bind(now)
        .fetch_all(&mut **tx)
        .await?;

        let mut hard_countries = BTreeSet::new();
        let mut hard_subdivisions = BTreeSet::new();
        for (cc, sub_opt) in hard_rows {
            if let Some(sub) = sub_opt {
                hard_subdivisions.insert(sub);
            } else {
                hard_countries.insert(cc);
            }
        }

        // 2. Platform country readiness (P5-12G-01 Section 4.6: read-only real-time
        // evidence validity check ensures stale `supported` rows immediately fail closed
        // on evidence expiry, revocation, supersession, or hard block without hidden GET writes)
        type ReadinessTuple = (
            String,
            String,
            i64,
            String,
            serde_json::Value,
            serde_json::Value,
            Option<String>,
            Option<String>,
            DateTime<Utc>,
            bool,
        );
        let pr_row: Option<ReadinessTuple> = sqlx::query_as(
            r#"
            SELECT
                trim(country_code), readiness_state, policy_version, policy_source,
                required_conditions, gate_evidence_json, owner_authorization_ref, notes, updated_at,
                is_platform_country_evidence_currently_valid(country_code, $2) AS evidence_currently_valid
              FROM platform_country_readiness
             WHERE trim(country_code) = $1
            "#,
        )
        .bind(country_code)
        .bind(now)
        .fetch_optional(&mut **tx)
        .await?;

        let platform_readiness = match pr_row {
            Some((
                cc,
                state_str,
                policy_version,
                policy_source,
                req_cond_json,
                gate_ev_json,
                owner_auth,
                notes,
                updated_at,
                evidence_currently_valid,
            )) => {
                let raw_state = CountryReadinessState::parse(&state_str)?;
                let effective_state =
                    if raw_state == CountryReadinessState::Supported && !evidence_currently_valid {
                        CountryReadinessState::PendingReview
                    } else {
                        raw_state
                    };
                Some(PlatformCountryReadinessRecord {
                    country_code: cc,
                    readiness_state: effective_state,
                    policy_version,
                    policy_source,
                    required_conditions: serde_json::from_value(req_cond_json).unwrap_or_default(),
                    gate_evidence: serde_json::from_value(gate_ev_json).unwrap_or_default(),
                    owner_authorization_ref: owner_auth,
                    notes,
                    updated_at,
                })
            }
            None => None,
        };

        // 3. Merchant sales-region policy (strictly scoped to store_id)
        type MerchantTuple = (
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
        let mp_row: Option<MerchantTuple> = sqlx::query_as(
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

        // 4. Product & variant restrictions (strictly scoped to store_id)
        type ProdRestrTuple = (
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
        let prod_rows: Vec<ProdRestrTuple> = sqlx::query_as(
            r#"
            SELECT
                id, product_id, variant_id, product_kind,
                allowed_countries, blocked_countries, blocked_subdivisions,
                required_conditions, active, policy_version
              FROM product_market_restrictions
             WHERE store_id = $1 AND active = true
             ORDER BY created_at ASC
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

        Ok(MarketAccessPolicyContext {
            platform_hard_blocked_countries: hard_countries,
            platform_hard_blocked_subdivisions: hard_subdivisions,
            platform_readiness,
            merchant_policy,
            product_restrictions,
        })
    }

    /// Loads the sanctions boundary adapter from persisted `readiness_evidence_records`
    /// (`evidence_kind = 'sanctions_feed_attestation'`) when present, eliminating the hardcoded
    /// `default_unconfigured(now)` staleness blind spot while preserving the offline architectural
    /// boundary when no counsel-approved sanctions provider has been commissioned yet.
    pub async fn load_sanctions_boundary_adapter_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        country_code: &str,
        now: DateTime<Utc>,
    ) -> Result<ConfiguredGeographyBoundaryAdapter, DomainError> {
        type AttestationRow = (
            String,
            String,
            String,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
        );
        let row: Option<AttestationRow> = sqlx::query_as(
            r#"
            SELECT
                evidence_code, status, reviewer_identifier,
                verified_at, expires_at, revoked_at
              FROM readiness_evidence_records e
             WHERE e.readiness_scope = 'platform_country'
               AND e.store_id IS NULL
               AND trim(e.country_code) = $1
               AND e.evidence_kind = 'sanctions_feed_attestation'
               AND e.status <> 'superseded'
               AND e.superseded_at IS NULL
               AND NOT EXISTS (
                   SELECT 1 FROM readiness_evidence_records s
                    WHERE s.supersedes_evidence_id = e.id
               )
             ORDER BY e.created_at DESC
             LIMIT 1
            "#,
        )
        .bind(country_code)
        .fetch_optional(&mut **tx)
        .await?;

        let Some((evidence_code, status, reviewer_id, verified_at_opt, expires_at_opt, revoked_at)) =
            row
        else {
            return Ok(ConfiguredGeographyBoundaryAdapter::default_unconfigured(
                now,
            ));
        };

        let mut adapter = ConfiguredGeographyBoundaryAdapter::default_unconfigured(now);
        adapter.metadata.provider_id = format!("persisted_sanctions_attestation:{reviewer_id}");
        adapter.metadata.policy_source =
            "readiness_evidence_records:sanctions_feed_attestation".to_string();
        adapter.metadata.version = evidence_code;
        adapter.metadata.provenance_note = Some(
            "Derived from persisted readiness_evidence_records sanctions_feed_attestation row"
                .to_string(),
        );

        if status == "revoked" || status == "rejected" || revoked_at.is_some() {
            adapter.provider_available = false;
            return Ok(adapter);
        }

        if let (Some(verified_at), Some(expires_at)) = (verified_at_opt, expires_at_opt) {
            adapter.metadata.updated_at = verified_at;
            adapter.metadata.max_staleness_secs = (expires_at - verified_at).num_seconds().max(0);
            adapter.provider_available = status == "verified";
        } else {
            adapter.provider_available = false;
        }

        Ok(adapter)
    }

    /// Central server-side policy evaluation across 0..N items inside an existing transaction.
    ///
    /// ALWAYS enforces `MarketEvaluationMode::StrictCommercial` (`P5-12B-R1`):
    /// - `PENDING_REVIEW` NEVER silently authorizes final order placement, confirmation,
    ///   payment-intent creation, payment capture/settlement, or commercial fulfillment.
    /// - Zero production bypass flags or compatibility loopholes exist.
    /// - Writes a data-minimized audit record when `audit_ctx` is provided (zero customer PII).
    #[allow(clippy::too_many_arguments)]
    pub async fn evaluate_items_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        country_code: &str,
        subdivision_code: Option<&str>,
        items: &[MarketCheckTargetItem],
        satisfied_conditions: &BTreeSet<String>,
        _force_strict_commercial: bool,
        trace_id: &str,
        audit_ctx: Option<&MarketAuditTargetContext>,
    ) -> Result<MarketAccessDecision, DomainError> {
        let canonical_country = CountryCode::parse_canonical(country_code)?;
        let ctx = Self::load_policy_context_in_tx(tx, scope.store_id(), canonical_country.as_str())
            .await?;
        let now = Utc::now();
        let adapter =
            Self::load_sanctions_boundary_adapter_in_tx(tx, canonical_country.as_str(), now)
                .await?;
        let evaluation_mode = MarketEvaluationMode::StrictCommercial;

        let decision = if items.is_empty() {
            let input = MarketAccessEvaluationInput {
                store_id: scope.store_id(),
                country_code: canonical_country.as_str().to_string(),
                subdivision_code: subdivision_code.map(str::to_string),
                product_id: None,
                variant_id: None,
                product_kind: ProductKind::Physical,
                satisfied_conditions: satisfied_conditions.clone(),
                evaluation_mode,
                trace_id: trace_id.to_string(),
                now,
            };
            MarketAccessPolicyEngine::evaluate(&input, &ctx, &adapter)?
        } else {
            let mut last_allow: Option<MarketAccessDecision> = None;
            let mut blocking: Option<MarketAccessDecision> = None;
            for item in items {
                let input = MarketAccessEvaluationInput {
                    store_id: scope.store_id(),
                    country_code: canonical_country.as_str().to_string(),
                    subdivision_code: subdivision_code.map(str::to_string),
                    product_id: Some(item.product_id),
                    variant_id: item.variant_id,
                    product_kind: item.product_kind,
                    satisfied_conditions: satisfied_conditions.clone(),
                    evaluation_mode,
                    trace_id: trace_id.to_string(),
                    now,
                };
                let dec = MarketAccessPolicyEngine::evaluate(&input, &ctx, &adapter)?;
                if dec.outcome.is_permitted() {
                    last_allow = Some(dec);
                } else {
                    blocking = Some(dec);
                    break;
                }
            }
            blocking
                .or(last_allow)
                .expect("items slice non-empty always yields a decision")
        };

        if let Some(audit) = audit_ctx {
            Self::insert_decision_audit_in_tx(tx, &decision, audit).await?;
        }

        Ok(decision)
    }

    pub async fn insert_decision_audit_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        decision: &MarketAccessDecision,
        audit: &MarketAuditTargetContext,
    ) -> Result<(), DomainError> {
        let req_cond_json = serde_json::to_value(&decision.required_conditions)
            .unwrap_or_else(|_| serde_json::json!([]));
        sqlx::query(
            r#"
            INSERT INTO market_access_decision_audits (
                store_id, event_kind, cart_id, checkout_session_id, order_id,
                product_id, variant_id, country_code, subdivision_code, product_kind,
                outcome, decision_code, reason_code, policy_source, policy_version,
                required_conditions, actor_type, actor_id, trace_id, decided_at
            ) VALUES (
                $1, $2, $3, $4, $5,
                $6, $7, $8, $9, $10,
                $11, $12, $13, $14, $15,
                $16, $17, $18, $19, $20
            )
            "#,
        )
        .bind(decision.store_id.as_uuid())
        .bind(audit.event_kind)
        .bind(audit.cart_id)
        .bind(audit.checkout_session_id)
        .bind(audit.order_id)
        .bind(decision.product_id)
        .bind(decision.variant_id)
        .bind(&decision.country_code)
        .bind(&decision.subdivision_code)
        .bind(decision.product_kind.as_str())
        .bind(decision.outcome.as_str())
        .bind(&decision.decision_code)
        .bind(&decision.reason_code)
        .bind(&decision.policy_source)
        .bind(&decision.policy_version)
        .bind(req_cond_json)
        .bind(audit.actor_type)
        .bind(audit.actor_id)
        .bind(&decision.trace_id)
        .bind(decision.decided_at)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Evaluates market access in a read-only transaction (for Admin explainer or catalog check).
    #[allow(clippy::too_many_arguments)]
    pub async fn evaluate_items(
        pool: &PgPool,
        scope: StoreScopeGuard,
        country_code: &str,
        subdivision_code: Option<&str>,
        items: &[MarketCheckTargetItem],
        satisfied_conditions: &BTreeSet<String>,
        force_strict_commercial: bool,
        trace_id: &str,
        audit_ctx: Option<&MarketAuditTargetContext>,
    ) -> Result<MarketAccessDecision, DomainError> {
        let mut tx = pool.begin().await?;
        let dec = Self::evaluate_items_in_tx(
            &mut tx,
            scope,
            country_code,
            subdivision_code,
            items,
            satisfied_conditions,
            force_strict_commercial,
            trace_id,
            audit_ctx,
        )
        .await?;
        tx.commit().await?;
        Ok(dec)
    }

    /// Verifies that an order is commercially authorized for payment capture, settlement, or
    /// commercial fulfillment (`P5-12B-R1`):
    /// - Fails closed if `orders.market_policy_snapshot->>'outcome'` is present and != `'ALLOW'`.
    /// - Fails closed if the order's destination country is currently hard-blocked, `blocked`, or
    ///   `pending_review` (preventing capture/settlement/fulfillment of unapproved markets while
    ///   leaving historical orders 100% readable via GET endpoints).
    pub async fn verify_order_commercial_authorization_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        scope: StoreScopeGuard,
        order_id: Uuid,
    ) -> Result<(), DomainError> {
        let store_uuid = scope.store_id().as_uuid();
        let snap_row: Option<(Option<serde_json::Value>,)> = sqlx::query_as(
            "SELECT market_policy_snapshot FROM orders WHERE store_id = $1 AND id = $2",
        )
        .bind(store_uuid)
        .bind(order_id)
        .fetch_optional(&mut **tx)
        .await?;

        let Some((snapshot_opt,)) = snap_row else {
            return Ok(());
        };

        if let Some(ref snap) = snapshot_opt {
            let outcome = snap.get("outcome").and_then(|v| v.as_str()).unwrap_or("");
            if outcome != "ALLOW" {
                return Err(DomainError::Forbidden {
                    code: "ORDER_MARKET_ACCESS_NOT_AUTHORIZED",
                    message:
                        "Order cannot be settled or fulfilled because its recorded market-access outcome is not ALLOW."
                            .to_string(),
                });
            }
        }

        // Determine destination country (prefer shipping address, fallback to billing address or snapshot)
        let addr_row: Option<(String, Option<String>)> = sqlx::query_as(
            r#"
            SELECT trim(country_code), subdivision_code
              FROM order_addresses
             WHERE store_id = $1 AND order_id = $2
             ORDER BY CASE address_type WHEN 'shipping' THEN 0 ELSE 1 END ASC
             LIMIT 1
            "#,
        )
        .bind(store_uuid)
        .bind(order_id)
        .fetch_optional(&mut **tx)
        .await?;

        let dest_country = addr_row.as_ref().map(|(c, _)| c.clone()).or_else(|| {
            snapshot_opt
                .as_ref()
                .and_then(|s| s.get("country_code"))
                .and_then(|v| v.as_str())
                .map(str::to_string)
        });
        let dest_sub = addr_row.and_then(|(_, s)| s);

        if let Some(cc) = dest_country {
            let ctx = Self::load_policy_context_in_tx(tx, scope.store_id(), &cc).await?;
            if ctx.platform_hard_blocked_countries.contains(&cc)
                || dest_sub
                    .as_deref()
                    .is_some_and(|s| ctx.platform_hard_blocked_subdivisions.contains(s))
            {
                return Err(DomainError::Forbidden {
                    code: "ORDER_DESTINATION_HARD_BLOCKED",
                    message:
                        "Order cannot be settled or fulfilled because its destination is under a platform hard block."
                            .to_string(),
                });
            }
            match ctx.platform_readiness.as_ref().map(|r| r.readiness_state) {
                Some(CountryReadinessState::Blocked) => {
                    return Err(DomainError::Forbidden {
                        code: "ORDER_DESTINATION_BLOCKED",
                        message:
                            "Order cannot be settled or fulfilled because its destination country is BLOCKED."
                                .to_string(),
                    });
                }
                Some(CountryReadinessState::PendingReview) | None => {
                    return Err(DomainError::Validation {
                        code: "MARKET_ACCESS_REQUIRES_REVIEW",
                        message:
                            "Order cannot be settled or fulfilled while its destination country remains PENDING_REVIEW."
                                .to_string(),
                    });
                }
                Some(CountryReadinessState::Supported | CountryReadinessState::Conditional) => {}
            }
        }
        Ok(())
    }

    pub async fn verify_order_commercial_authorization(
        pool: &PgPool,
        scope: StoreScopeGuard,
        order_id: Uuid,
    ) -> Result<(), DomainError> {
        let mut tx = pool.begin().await?;
        let res = Self::verify_order_commercial_authorization_in_tx(&mut tx, scope, order_id).await;
        tx.commit().await?;
        res
    }

    /// Lists FERQORA platform country readiness ledger (strictly read-only for store admins).
    pub async fn list_platform_readiness(
        pool: &PgPool,
        state_filter: Option<&str>,
        search: Option<&str>,
    ) -> Result<PlatformReadinessSummaryView, DomainError> {
        let state_parsed = match state_filter.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => Some(CountryReadinessState::parse(s)?.as_str().to_string()),
            None => None,
        };
        let search_lower = search
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        type RowTuple = (
            String,
            String,
            i64,
            String,
            serde_json::Value,
            serde_json::Value,
            Option<String>,
            Option<String>,
            DateTime<Utc>,
            bool,
        );
        let rows: Vec<RowTuple> = sqlx::query_as(
            r#"
            SELECT
                trim(pcr.country_code),
                CASE
                    WHEN pcr.readiness_state = 'supported'
                     AND NOT is_platform_country_evidence_currently_valid(pcr.country_code, now())
                    THEN 'pending_review'
                    ELSE pcr.readiness_state
                END AS effective_readiness_state,
                pcr.policy_version,
                pcr.policy_source,
                pcr.required_conditions,
                pcr.gate_evidence_json,
                pcr.owner_authorization_ref,
                pcr.notes,
                pcr.updated_at,
                EXISTS (
                    SELECT 1 FROM platform_hard_blocks phb
                     WHERE phb.country_code = pcr.country_code
                       AND phb.subdivision_code IS NULL
                       AND phb.active = true
                       AND phb.effective_from <= now()
                       AND (phb.effective_until IS NULL OR phb.effective_until > now())
                ) AS has_hard_block
              FROM platform_country_readiness pcr
             ORDER BY pcr.country_code ASC
            "#,
        )
        .fetch_all(pool)
        .await?;

        let mut supported_count = 0usize;
        let mut conditional_count = 0usize;
        let mut pending_review_count = 0usize;
        let mut blocked_count = 0usize;
        let mut items = Vec::new();

        for (
            cc,
            state_str,
            policy_version,
            policy_source,
            req_cond_json,
            gate_ev_json,
            owner_auth,
            notes,
            updated_at,
            has_hard_block,
        ) in rows
        {
            let state = CountryReadinessState::parse(&state_str)?;
            match state {
                CountryReadinessState::Supported => supported_count += 1,
                CountryReadinessState::Conditional => conditional_count += 1,
                CountryReadinessState::PendingReview => pending_review_count += 1,
                CountryReadinessState::Blocked => blocked_count += 1,
            }
            if let Some(ref sf) = state_parsed {
                if state.as_str() != sf {
                    continue;
                }
            }
            let Some(meta) = lookup_country(&cc) else {
                continue;
            };
            if let Some(ref q) = search_lower {
                let matches = cc.to_ascii_lowercase().contains(q)
                    || meta.alpha3.to_ascii_lowercase().contains(q)
                    || meta.official_name_en.to_ascii_lowercase().contains(q)
                    || meta.name_vi.to_ascii_lowercase().contains(q);
                if !matches {
                    continue;
                }
            }
            items.push(PlatformCountryReadinessItemView {
                country_code: cc,
                alpha3: meta.alpha3.to_string(),
                numeric_code: meta.numeric.to_string(),
                stable_id: meta.stable_id.to_string(),
                official_name_en: meta.official_name_en.to_string(),
                entity_type: meta.entity_type.as_str().to_string(),
                readiness_state: state,
                policy_version,
                policy_source,
                required_conditions: serde_json::from_value(req_cond_json).unwrap_or_default(),
                gate_evidence: serde_json::from_value(gate_ev_json).unwrap_or_default(),
                owner_authorization_ref: owner_auth,
                notes,
                has_platform_hard_block: has_hard_block,
                updated_at,
            });
        }

        let total_countries =
            supported_count + conditional_count + pending_review_count + blocked_count;
        Ok(PlatformReadinessSummaryView {
            total_countries,
            supported_count,
            conditional_count,
            pending_review_count,
            blocked_count,
            items,
        })
    }

    pub async fn get_merchant_policy(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<Option<MerchantSalesRegionPolicy>, DomainError> {
        let mut tx = pool.begin().await?;
        let ctx = Self::load_policy_context_in_tx(&mut tx, scope.store_id(), "US").await?;
        tx.commit().await?;
        Ok(ctx.merchant_policy)
    }

    /// Validates and persists merchant sales-region policy with versioning and audit trail.
    ///
    /// Security invariant:
    /// - Validates every country code against the authoritative ISO 3166-1 registry.
    /// - Validates every subdivision code against ISO 3166-2.
    /// - NEVER permits a merchant to allowlist a country that is platform-`BLOCKED` or hard-blocked.
    pub async fn upsert_merchant_policy(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &UpsertMerchantMarketPolicyInput,
    ) -> Result<MerchantSalesRegionPolicy, DomainError> {
        let mut allowed_norm = Vec::with_capacity(input.allowed_countries.len());
        let mut seen_allowed = BTreeSet::new();
        for raw in &input.allowed_countries {
            let cc = CountryCode::parse_canonical(raw)?;
            if seen_allowed.insert(cc.as_str().to_string()) {
                allowed_norm.push(cc.as_str().to_string());
            }
        }

        let mut blocked_norm = Vec::with_capacity(input.blocked_countries.len());
        let mut seen_blocked = BTreeSet::new();
        for raw in &input.blocked_countries {
            let cc = CountryCode::parse_canonical(raw)?;
            if seen_blocked.insert(cc.as_str().to_string()) {
                blocked_norm.push(cc.as_str().to_string());
            }
        }

        let mut sub_rules = Vec::with_capacity(input.subdivision_restrictions.len());
        for rule in &input.subdivision_restrictions {
            let action = rule.action.trim().to_ascii_lowercase();
            if action != "allow" && action != "block" {
                return Err(DomainError::Validation {
                    code: "INVALID_SUBDIVISION_RULE_ACTION",
                    message: format!(
                        "Subdivision rule action '{}' must be 'allow' or 'block'",
                        rule.action
                    ),
                });
            }
            let raw_sub = rule.subdivision_code.trim();
            let Some((cc_prefix, _)) = raw_sub.split_once('-') else {
                return Err(DomainError::Validation {
                    code: "INVALID_SUBDIVISION_CODE",
                    message: format!("Subdivision rule '{raw_sub}' must use canonical ISO 3166-2 format (e.g. US-CA)"),
                });
            };
            let cc = CountryCode::parse_canonical(cc_prefix)?;
            match resolve_subdivision_for_country(cc.as_str(), raw_sub) {
                SubdivisionResolution::Canonical { code, .. } => {
                    sub_rules.push(SubdivisionRestrictionRule {
                        subdivision_code: code,
                        action,
                        reason: rule.reason.clone(),
                    });
                }
                _ => {
                    return Err(DomainError::Validation {
                        code: "INVALID_SUBDIVISION_CODE",
                        message: format!("Unknown ISO 3166-2 subdivision code '{raw_sub}'"),
                    });
                }
            }
        }

        if let (Some(start), Some(end)) = (input.effective_from, input.effective_until) {
            if end <= start {
                return Err(DomainError::Validation {
                    code: "INVALID_EFFECTIVE_WINDOW",
                    message: "effective_until must be later than effective_from".to_string(),
                });
            }
        }

        let mut tx = pool.begin().await?;

        // Prevent merchant allowlist from attempting to override authoritative platform BLOCKED/hard-blocked countries
        if !allowed_norm.is_empty() {
            let blocked_platform: Vec<(String,)> = sqlx::query_as(
                r#"
                SELECT trim(country_code)
                  FROM platform_country_readiness
                 WHERE trim(country_code) = ANY($1)
                   AND readiness_state = 'blocked'
                UNION
                SELECT trim(country_code)
                  FROM platform_hard_blocks
                 WHERE trim(country_code) = ANY($1)
                   AND subdivision_code IS NULL
                   AND active = true
                   AND effective_from <= now()
                   AND (effective_until IS NULL OR effective_until > now())
                "#,
            )
            .bind(&allowed_norm)
            .fetch_all(&mut *tx)
            .await?;

            if !blocked_platform.is_empty() {
                let codes: Vec<String> = blocked_platform.into_iter().map(|(c,)| c).collect();
                return Err(DomainError::Forbidden {
                    code: "PLATFORM_BLOCK_CANNOT_BE_OVERRIDDEN",
                    message: format!(
                        "Merchant allowlist cannot include platform-blocked countries: {}",
                        codes.join(", ")
                    ),
                });
            }
        }

        let sub_json = serde_json::to_value(&sub_rules).unwrap_or_else(|_| serde_json::json!([]));
        let cond_json = serde_json::to_value(&input.required_conditions)
            .unwrap_or_else(|_| serde_json::json!([]));

        let (policy_version, updated_at): (i64, DateTime<Utc>) = sqlx::query_as(
            r#"
            INSERT INTO store_market_access_policies (
                store_id, default_policy, allowed_countries, blocked_countries,
                subdivision_restrictions_json, required_conditions,
                effective_from, effective_until, policy_version, updated_by, updated_at
            ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 1, $9, now())
            ON CONFLICT (store_id) DO UPDATE SET
                default_policy = EXCLUDED.default_policy,
                allowed_countries = EXCLUDED.allowed_countries,
                blocked_countries = EXCLUDED.blocked_countries,
                subdivision_restrictions_json = EXCLUDED.subdivision_restrictions_json,
                required_conditions = EXCLUDED.required_conditions,
                effective_from = EXCLUDED.effective_from,
                effective_until = EXCLUDED.effective_until,
                policy_version = store_market_access_policies.policy_version + 1,
                updated_by = EXCLUDED.updated_by,
                updated_at = now()
            RETURNING policy_version, updated_at
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(input.default_policy.as_str())
        .bind(&allowed_norm)
        .bind(&blocked_norm)
        .bind(&sub_json)
        .bind(&cond_json)
        .bind(input.effective_from)
        .bind(input.effective_until)
        .bind(actor_id.as_uuid())
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query(
            r#"
            INSERT INTO market_access_decision_audits (
                store_id, event_kind, outcome, decision_code, reason_code,
                policy_source, policy_version, required_conditions,
                actor_type, actor_id, trace_id
            ) VALUES (
                $1, 'merchant_policy_updated', 'CONFIG_UPDATED',
                'MERCHANT_POLICY_VERSION_BUMPED', 'ADMIN_CONFIG_MUTATION',
                'merchant_sales_region_policy', $2, $3,
                'staff', $4, $5
            )
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(format!("m{policy_version}"))
        .bind(&cond_json)
        .bind(actor_id.as_uuid())
        .bind(request_id.as_uuid().to_string())
        .execute(&mut *tx)
        .await?;

        PgAuditRepository::record_in_tx(
            &mut tx,
            &NewAuditEvent {
                store_id: Some(scope.store_id()),
                actor_type: AuditActorType::Staff,
                actor_id: actor_id.to_string(),
                action: "market_access.policy.updated".to_string(),
                target_type: "store_market_access_policy".to_string(),
                target_id: scope.store_id().to_string(),
                request_id,
                ip_hash: None,
                metadata: serde_json::json!({
                    "default_policy": input.default_policy.as_str(),
                    "allowed_count": allowed_norm.len(),
                    "blocked_count": blocked_norm.len(),
                    "subdivision_rules_count": sub_rules.len(),
                    "policy_version": policy_version,
                }),
            },
        )
        .await?;

        tx.commit().await?;

        Ok(MerchantSalesRegionPolicy {
            store_id: scope.store_id(),
            policy_version,
            default_policy: input.default_policy,
            allowed_countries: allowed_norm,
            blocked_countries: blocked_norm,
            subdivision_restrictions: sub_rules,
            required_conditions: input.required_conditions.clone(),
            effective_from: input.effective_from,
            effective_until: input.effective_until,
            updated_at,
        })
    }

    pub async fn list_product_restrictions(
        pool: &PgPool,
        scope: StoreScopeGuard,
    ) -> Result<Vec<ProductMarketRestriction>, DomainError> {
        type RowTuple = (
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
        let rows: Vec<RowTuple> = sqlx::query_as(
            r#"
            SELECT
                id, product_id, variant_id, product_kind,
                allowed_countries, blocked_countries, blocked_subdivisions,
                required_conditions, active, policy_version
              FROM product_market_restrictions
             WHERE store_id = $1
             ORDER BY created_at DESC
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .fetch_all(pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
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
        ) in rows
        {
            out.push(ProductMarketRestriction {
                id,
                store_id: scope.store_id(),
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
        Ok(out)
    }

    pub async fn upsert_product_restriction(
        pool: &PgPool,
        scope: StoreScopeGuard,
        actor_id: UserId,
        request_id: RequestId,
        input: &UpsertProductMarketRestrictionInput,
    ) -> Result<ProductMarketRestriction, DomainError> {
        let mut allowed_norm = Vec::new();
        for raw in &input.allowed_countries {
            let cc = CountryCode::parse_canonical(raw)?;
            if !allowed_norm.iter().any(|x| x == cc.as_str()) {
                allowed_norm.push(cc.as_str().to_string());
            }
        }
        let mut blocked_norm = Vec::new();
        for raw in &input.blocked_countries {
            let cc = CountryCode::parse_canonical(raw)?;
            if !blocked_norm.iter().any(|x| x == cc.as_str()) {
                blocked_norm.push(cc.as_str().to_string());
            }
        }
        let mut blocked_subs = Vec::new();
        for raw_sub in &input.blocked_subdivisions {
            let Some((cc_prefix, _)) = raw_sub.trim().split_once('-') else {
                return Err(DomainError::Validation {
                    code: "INVALID_SUBDIVISION_CODE",
                    message: format!(
                        "Subdivision '{raw_sub}' must use canonical ISO 3166-2 format"
                    ),
                });
            };
            let cc = CountryCode::parse_canonical(cc_prefix)?;
            match resolve_subdivision_for_country(cc.as_str(), raw_sub) {
                SubdivisionResolution::Canonical { code, .. } => {
                    if !blocked_subs.iter().any(|x| x == &code) {
                        blocked_subs.push(code);
                    }
                }
                _ => {
                    return Err(DomainError::Validation {
                        code: "INVALID_SUBDIVISION_CODE",
                        message: format!("Unknown ISO 3166-2 subdivision code '{raw_sub}'"),
                    });
                }
            }
        }

        let mut tx = pool.begin().await?;
        let store_uuid = scope.store_id().as_uuid();

        // Verify product (and optional variant) belong to THIS store (tenant isolation!)
        let prod_exists: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM products WHERE store_id = $1 AND id = $2")
                .bind(store_uuid)
                .bind(input.product_id)
                .fetch_optional(&mut *tx)
                .await?;
        if prod_exists.is_none() {
            return Err(DomainError::NotFound {
                code: "PRODUCT_NOT_FOUND",
                message: format!("Product {} not found in store scope", input.product_id),
            });
        }
        if let Some(vid) = input.variant_id {
            let var_exists: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM product_variants WHERE store_id = $1 AND product_id = $2 AND id = $3",
            )
            .bind(store_uuid)
            .bind(input.product_id)
            .bind(vid)
            .fetch_optional(&mut *tx)
            .await?;
            if var_exists.is_none() {
                return Err(DomainError::NotFound {
                    code: "VARIANT_NOT_FOUND",
                    message: format!("Variant {vid} not found for product {}", input.product_id),
                });
            }
        }

        let cond_json = serde_json::to_value(&input.required_conditions)
            .unwrap_or_else(|_| serde_json::json!([]));

        let existing_id: Option<(Uuid,)> = if let Some(vid) = input.variant_id {
            sqlx::query_as(
                "SELECT id FROM product_market_restrictions WHERE store_id = $1 AND product_id = $2 AND variant_id = $3",
            )
            .bind(store_uuid)
            .bind(input.product_id)
            .bind(vid)
            .fetch_optional(&mut *tx)
            .await?
        } else {
            sqlx::query_as(
                "SELECT id FROM product_market_restrictions WHERE store_id = $1 AND product_id = $2 AND variant_id IS NULL",
            )
            .bind(store_uuid)
            .bind(input.product_id)
            .fetch_optional(&mut *tx)
            .await?
        };

        let (id, policy_version): (Uuid, i64) = if let Some((eid,)) = existing_id {
            sqlx::query_as(
                r#"
                UPDATE product_market_restrictions
                   SET product_kind = $3,
                       allowed_countries = $4,
                       blocked_countries = $5,
                       blocked_subdivisions = $6,
                       required_conditions = $7,
                       active = $8,
                       policy_version = policy_version + 1,
                       updated_by = $9,
                       updated_at = now()
                 WHERE store_id = $1 AND id = $2
                RETURNING id, policy_version
                "#,
            )
            .bind(store_uuid)
            .bind(eid)
            .bind(input.product_kind.as_str())
            .bind(&allowed_norm)
            .bind(&blocked_norm)
            .bind(&blocked_subs)
            .bind(&cond_json)
            .bind(input.active)
            .bind(actor_id.as_uuid())
            .fetch_one(&mut *tx)
            .await?
        } else {
            sqlx::query_as(
                r#"
                INSERT INTO product_market_restrictions (
                    store_id, product_id, variant_id, product_kind,
                    allowed_countries, blocked_countries, blocked_subdivisions,
                    required_conditions, active, policy_version, updated_by
                ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 1, $10)
                RETURNING id, policy_version
                "#,
            )
            .bind(store_uuid)
            .bind(input.product_id)
            .bind(input.variant_id)
            .bind(input.product_kind.as_str())
            .bind(&allowed_norm)
            .bind(&blocked_norm)
            .bind(&blocked_subs)
            .bind(&cond_json)
            .bind(input.active)
            .bind(actor_id.as_uuid())
            .fetch_one(&mut *tx)
            .await?
        };

        sqlx::query(
            r#"
            INSERT INTO market_access_decision_audits (
                store_id, event_kind, product_id, variant_id, product_kind,
                outcome, decision_code, reason_code,
                policy_source, policy_version, required_conditions,
                actor_type, actor_id, trace_id
            ) VALUES (
                $1, 'product_restriction_updated', $2, $3, $4,
                'CONFIG_UPDATED', 'PRODUCT_RESTRICTION_UPDATED', 'ADMIN_CONFIG_MUTATION',
                'product_market_restriction', $5, $6,
                'staff', $7, $8
            )
            "#,
        )
        .bind(store_uuid)
        .bind(input.product_id)
        .bind(input.variant_id)
        .bind(input.product_kind.as_str())
        .bind(format!("r{policy_version}"))
        .bind(&cond_json)
        .bind(actor_id.as_uuid())
        .bind(request_id.as_uuid().to_string())
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;

        Ok(ProductMarketRestriction {
            id,
            store_id: scope.store_id(),
            product_id: input.product_id,
            variant_id: input.variant_id,
            product_kind: input.product_kind,
            allowed_countries: allowed_norm,
            blocked_countries: blocked_norm,
            blocked_subdivisions: blocked_subs,
            required_conditions: input.required_conditions.clone(),
            active: input.active,
            policy_version,
        })
    }

    pub async fn delete_product_restriction(
        pool: &PgPool,
        scope: StoreScopeGuard,
        restriction_id: Uuid,
    ) -> Result<(), DomainError> {
        let res =
            sqlx::query("DELETE FROM product_market_restrictions WHERE store_id = $1 AND id = $2")
                .bind(scope.store_id().as_uuid())
                .bind(restriction_id)
                .execute(pool)
                .await?;
        if res.rows_affected() == 0 {
            return Err(DomainError::NotFound {
                code: "PRODUCT_RESTRICTION_NOT_FOUND",
                message: format!("Product market restriction {restriction_id} not found"),
            });
        }
        Ok(())
    }

    pub async fn list_decision_audits(
        pool: &PgPool,
        scope: StoreScopeGuard,
        limit: i64,
    ) -> Result<Vec<MarketAccessAuditView>, DomainError> {
        let clamped = limit.clamp(1, 100);
        let rows = sqlx::query(
            r#"
            SELECT
                id, event_kind, cart_id, checkout_session_id, order_id,
                product_id, variant_id, trim(country_code) AS country_code, subdivision_code, product_kind,
                outcome, decision_code, reason_code, policy_source, policy_version,
                required_conditions, actor_type, actor_id, trace_id, decided_at
              FROM market_access_decision_audits
             WHERE store_id = $1
             ORDER BY decided_at DESC
             LIMIT $2
            "#,
        )
        .bind(scope.store_id().as_uuid())
        .bind(clamped)
        .fetch_all(pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let req_cond_json: serde_json::Value = r.try_get("required_conditions")?;
            out.push(MarketAccessAuditView {
                id: r.try_get("id")?,
                store_id: scope.store_id(),
                event_kind: r.try_get("event_kind")?,
                cart_id: r.try_get("cart_id")?,
                checkout_session_id: r.try_get("checkout_session_id")?,
                order_id: r.try_get("order_id")?,
                product_id: r.try_get("product_id")?,
                variant_id: r.try_get("variant_id")?,
                country_code: r.try_get("country_code")?,
                subdivision_code: r.try_get("subdivision_code")?,
                product_kind: r.try_get("product_kind")?,
                outcome: r.try_get("outcome")?,
                decision_code: r.try_get("decision_code")?,
                reason_code: r.try_get("reason_code")?,
                policy_source: r.try_get("policy_source")?,
                policy_version: r.try_get("policy_version")?,
                required_conditions: serde_json::from_value(req_cond_json).unwrap_or_default(),
                actor_type: r.try_get("actor_type")?,
                actor_id: r.try_get("actor_id")?,
                trace_id: r.try_get("trace_id")?,
                decided_at: r.try_get("decided_at")?,
            });
        }
        Ok(out)
    }
}
