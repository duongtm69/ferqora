//! P4-03 Merchant Admin Dashboard HTTP Handlers (`apps/api/src/admin_dashboard_handlers.rs`).
//!
//! Provides production, PostgreSQL 16-backed Admin endpoints strictly scoped via
//! `StoreScopeGuard`, RBAC (`RbacPolicyEnforcer`), Step-Up MFA where required,
//! bounded pagination, and zero floating-point money calculations:
//! - Session context & logout: `GET /api/v1/admin/auth/me`, `POST /api/v1/admin/auth/logout`
//! - Aggregated merchant analytics: `GET /api/v1/admin/analytics/overview`
//! - Categories: `GET/POST /api/v1/admin/categories`
//! - Customers (minimal PII list + detail): `GET /api/v1/admin/customers`, `GET /api/v1/admin/customers/{customer_id}`
//! - Themes management: `GET/PUT /api/v1/admin/themes`, `POST /api/v1/admin/themes/{theme_id}/{publish,unpublish}`
//! - App status management: `PATCH /api/v1/admin/apps/{app_id}/status`
//! - Admin webhook subscriptions, secret rotation, deliveries & DLQ redrive:
//!   `GET/POST /api/v1/admin/webhooks/subscriptions`,
//!   `POST /api/v1/admin/webhooks/subscriptions/{subscription_id}/rotate-secret`,
//!   `GET /api/v1/admin/webhooks/deliveries`,
//!   `POST /api/v1/admin/webhooks/deliveries/{delivery_id}/redrive`

use std::str::FromStr;

use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::{DateTime, Duration, Utc};
use ferqora_content::{PgThemeRepository, UpsertThemeDraftInput};
use ferqora_extension::{
    AppInstallationStatus, CreateWebhookSubscriptionInput, PgExtensionAppRepository,
    PgWebhookDeliveryRepository, PgWebhookRepository,
};
use ferqora_foundation::{
    CustomerId, DomainError, IdempotencyOutcome, PaginationLimit, PgIdempotencyStore, StoreId,
};
use ferqora_identity::{
    PermissionScope, PgIdentityRepository, PrincipalContext, RbacPolicyEnforcer,
};
use ferqora_observability::{
    AuditActorType, NewAuditEvent, PgAuditRepository, RequestTraceContext,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    extract_bearer_token, extract_idempotency_key, extract_staff_principal, require_step_up_header,
    staff_user_id, ApiAppState, HttpAppError, ListQueryParams,
};

// =============================================================================
// 1. AUTH SESSION CONTEXT & LOGOUT
// =============================================================================

#[derive(Debug, Serialize)]
pub(crate) struct AdminMeResponse {
    pub session_id: Uuid,
    pub user_id: Uuid,
    pub email: String,
    pub full_name: String,
    pub store_id: StoreId,
    pub store_slug: String,
    pub store_name: String,
    pub store_currency: String,
    pub role_slug: String,
    pub permissions: Vec<String>,
    pub mfa_verified: bool,
    pub is_platform_admin: bool,
    pub step_up_verified_until: Option<DateTime<Utc>>,
    pub expires_at: DateTime<Utc>,
}

pub(crate) async fn handle_admin_auth_me(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let (session_id, user_id, store_id, mfa_verified, step_up_verified_until, mut permissions) =
        match &principal {
            PrincipalContext::StaffSession {
                session_id,
                user_id,
                store_id,
                mfa_verified,
                step_up_verified_until,
                permissions,
            } => (
                *session_id,
                *user_id,
                *store_id,
                *mfa_verified,
                *step_up_verified_until,
                permissions
                    .iter()
                    .map(|p| p.as_str().to_string())
                    .collect::<Vec<_>>(),
            ),
            _ => {
                return Err(HttpAppError::from_domain(
                    DomainError::Unauthorized {
                        code: "INVALID_ADMIN_SESSION",
                        message: "Staff session authentication required".to_string(),
                    },
                    trace.request_id,
                ));
            }
        };
    permissions.sort();

    type MeRow = (
        String,
        String,
        String,
        String,
        String,
        String,
        bool,
        DateTime<Utc>,
    );
    let row: MeRow = sqlx::query_as(
        r#"
        SELECT u.email,
               u.full_name,
               st.slug,
               st.name,
               TRIM(st.default_currency),
               COALESCE(r.code, 'staff'),
               u.is_platform_admin,
               s.expires_at
          FROM sessions s
          JOIN users u ON u.id = s.user_id
          JOIN stores st ON st.id = s.store_id
          LEFT JOIN staff_memberships sm
            ON sm.user_id = s.user_id AND sm.store_id = s.store_id AND sm.active = true
          LEFT JOIN roles r ON r.id = sm.role_id
         WHERE s.id = $1 AND s.store_id = $2
        "#,
    )
    .bind(session_id.as_uuid())
    .bind(store_id.as_uuid())
    .fetch_one(&state.pool)
    .await
    .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((
        StatusCode::OK,
        Json(AdminMeResponse {
            session_id: session_id.as_uuid(),
            user_id: user_id.as_uuid(),
            email: row.0,
            full_name: row.1,
            store_id,
            store_slug: row.2,
            store_name: row.3,
            store_currency: row.4,
            role_slug: row.5,
            permissions,
            mfa_verified,
            is_platform_admin: row.6,
            step_up_verified_until,
            expires_at: row.7,
        }),
    ))
}

pub(crate) async fn handle_admin_auth_logout(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, HttpAppError> {
    let raw_token = extract_bearer_token(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    // Validate session first so invalid tokens return 401
    let _principal = PgIdentityRepository::authenticate_staff_session(&state.pool, raw_token)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    PgIdentityRepository::logout_staff_session(&state.pool, raw_token, trace.request_id)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok(StatusCode::NO_CONTENT)
}

// =============================================================================
// 2. AGGREGATED MERCHANT HOME ANALYTICS (SERVER-SIDE SQL, INTEGER MINOR UNITS)
// =============================================================================

#[derive(Debug, Deserialize)]
pub(crate) struct AnalyticsOverviewQuery {
    pub range: Option<String>,
    pub from: Option<DateTime<Utc>>,
    pub to: Option<DateTime<Utc>>,
}

#[derive(Debug, Serialize)]
pub(crate) struct PaymentStatusSummary {
    pub paid: i64,
    pub pending: i64,
    pub partially_refunded: i64,
    pub refunded: i64,
    pub failed: i64,
}

#[derive(Debug, Serialize)]
pub(crate) struct FulfillmentStatusSummary {
    pub unfulfilled: i64,
    pub partially_fulfilled: i64,
    pub fulfilled: i64,
    pub cancelled: i64,
}

#[derive(Debug, Serialize)]
pub(crate) struct DailyAnalyticsPoint {
    pub date: String,
    pub order_count: i64,
    pub gross_revenue_minor: i64,
}

#[derive(Debug, Serialize)]
pub(crate) struct LowStockAlertItem {
    pub balance_id: Uuid,
    pub variant_id: Uuid,
    pub sku: String,
    pub product_title: String,
    pub location_code: String,
    pub on_hand: i64,
    pub reserved: i64,
    pub allocated: i64,
    pub available: i64,
    pub low_stock_threshold: i64,
}

#[derive(Debug, Serialize)]
pub(crate) struct RecentOrderItem {
    pub id: Uuid,
    pub order_number: String,
    pub customer_email: String,
    pub currency: String,
    pub total_minor: i64,
    pub order_status: String,
    pub payment_status: String,
    pub fulfillment_status: String,
    pub placed_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(crate) struct RecentActivityItem {
    pub id: Uuid,
    pub actor_type: String,
    pub actor_id: String,
    pub action: String,
    pub target_type: String,
    pub target_id: String,
    pub request_id: String,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(crate) struct AdminAnalyticsOverviewResponse {
    pub range: String,
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub currency: String,
    pub gross_revenue_minor: i64,
    pub refunded_minor: i64,
    pub net_revenue_minor: i64,
    pub order_count: i64,
    pub average_order_value_minor: i64,
    pub active_promotions_count: i64,
    pub low_stock_count: i64,
    pub out_of_stock_count: i64,
    pub payment_breakdown: PaymentStatusSummary,
    pub fulfillment_breakdown: FulfillmentStatusSummary,
    pub daily_series: Vec<DailyAnalyticsPoint>,
    pub low_stock_alerts: Vec<LowStockAlertItem>,
    pub recent_orders: Vec<RecentOrderItem>,
    pub recent_activity: Vec<RecentActivityItem>,
}

pub(crate) async fn handle_admin_analytics_overview(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(query): Query<AnalyticsOverviewQuery>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let now = Utc::now();
    let (range_label, from_ts, to_ts) = if let (Some(f), Some(t)) = (query.from, query.to) {
        if t <= f || (t - f).num_days() > 366 {
            return Err(HttpAppError::from_domain(
                DomainError::Validation {
                    code: "INVALID_DATE_RANGE",
                    message: "Custom date range must have to > from and span at most 366 days"
                        .to_string(),
                },
                trace.request_id,
            ));
        }
        ("custom".to_string(), f, t)
    } else {
        match query.range.as_deref().unwrap_or("30d") {
            "today" => {
                let start = now
                    .date_naive()
                    .and_hms_opt(0, 0, 0)
                    .map(|ndt| DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc))
                    .unwrap_or_else(|| now - Duration::hours(24));
                ("today".to_string(), start, now)
            }
            "7d" => ("7d".to_string(), now - Duration::days(7), now),
            "30d" => ("30d".to_string(), now - Duration::days(30), now),
            "90d" => ("90d".to_string(), now - Duration::days(90), now),
            other => {
                return Err(HttpAppError::from_domain(
                    DomainError::Validation {
                        code: "INVALID_ANALYTICS_RANGE",
                        message: format!(
                            "Unsupported analytics range '{other}'; expected today, 7d, 30d, or 90d"
                        ),
                    },
                    trace.request_id,
                ));
            }
        }
    };

    let store_uuid = scope.store_id().as_uuid();
    let (store_currency,): (String,) =
        sqlx::query_as("SELECT TRIM(default_currency) FROM stores WHERE id = $1")
            .bind(store_uuid)
            .fetch_one(&state.pool)
            .await
            .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    type OrderAggRow = (i64, i64, i64, i64, i64, i64, i64, i64, i64, i64, i64);
    let agg: OrderAggRow = sqlx::query_as(
        r#"
        SELECT
            COUNT(*)::bigint AS order_count,
            COALESCE(SUM(CASE WHEN order_status <> 'cancelled' THEN total_minor ELSE 0 END), 0)::bigint AS gross_revenue_minor,
            COUNT(*) FILTER (WHERE payment_status = 'paid')::bigint AS pay_paid,
            COUNT(*) FILTER (WHERE payment_status IN ('pending', 'authorized', 'partially_paid'))::bigint AS pay_pending,
            COUNT(*) FILTER (WHERE payment_status = 'partially_refunded')::bigint AS pay_part_ref,
            COUNT(*) FILTER (WHERE payment_status = 'refunded')::bigint AS pay_ref,
            COUNT(*) FILTER (WHERE payment_status IN ('failed', 'voided'))::bigint AS pay_failed,
            COUNT(*) FILTER (WHERE fulfillment_status = 'unfulfilled')::bigint AS ful_unfulfilled,
            COUNT(*) FILTER (WHERE fulfillment_status = 'partially_fulfilled')::bigint AS ful_partial,
            COUNT(*) FILTER (WHERE fulfillment_status = 'fulfilled')::bigint AS ful_fulfilled,
            COUNT(*) FILTER (WHERE fulfillment_status = 'cancelled')::bigint AS ful_cancelled
          FROM orders
         WHERE store_id = $1
           AND placed_at >= $2
           AND placed_at <= $3
        "#,
    )
    .bind(store_uuid)
    .bind(from_ts)
    .bind(to_ts)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let (refunded_minor,): (i64,) = sqlx::query_as(
        r#"
        SELECT COALESCE(SUM(amount_minor), 0)::bigint
          FROM payment_refunds
         WHERE store_id = $1
           AND status = 'succeeded'
           AND created_at >= $2
           AND created_at <= $3
        "#,
    )
    .bind(store_uuid)
    .bind(from_ts)
    .bind(to_ts)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let order_count = agg.0;
    let gross_revenue_minor = agg.1;
    let net_revenue_minor = gross_revenue_minor.saturating_sub(refunded_minor);
    let average_order_value_minor = if order_count > 0 {
        gross_revenue_minor / order_count
    } else {
        0
    };

    let (active_promotions_count,): (i64,) = sqlx::query_as(
        r#"
        SELECT COUNT(*)::bigint
          FROM promotions
         WHERE store_id = $1
           AND active = true
           AND status = 'active'
           AND starts_at <= now()
           AND (ends_at IS NULL OR ends_at > now())
        "#,
    )
    .bind(store_uuid)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let (low_stock_count, out_of_stock_count): (i64, i64) = sqlx::query_as(
        r#"
        SELECT
            COUNT(*) FILTER (WHERE (on_hand - reserved - allocated) <= GREATEST(low_stock_threshold, 5) AND (on_hand - reserved - allocated) > 0)::bigint,
            COUNT(*) FILTER (WHERE (on_hand - reserved - allocated) <= 0)::bigint
          FROM inventory_balances
         WHERE store_id = $1
        "#,
    )
    .bind(store_uuid)
    .fetch_one(&state.pool)
    .await
    .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let series_rows: Vec<(String, i64, i64)> = sqlx::query_as(
        r#"
        SELECT
            TO_CHAR(DATE_TRUNC('day', placed_at AT TIME ZONE 'UTC'), 'YYYY-MM-DD') AS day_key,
            COUNT(*)::bigint AS order_count,
            COALESCE(SUM(CASE WHEN order_status <> 'cancelled' THEN total_minor ELSE 0 END), 0)::bigint AS gross_minor
          FROM orders
         WHERE store_id = $1
           AND placed_at >= $2
           AND placed_at <= $3
         GROUP BY 1
         ORDER BY 1 ASC
         LIMIT 92
        "#,
    )
    .bind(store_uuid)
    .bind(from_ts)
    .bind(to_ts)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let daily_series = series_rows
        .into_iter()
        .map(
            |(date, order_count, gross_revenue_minor)| DailyAnalyticsPoint {
                date,
                order_count,
                gross_revenue_minor,
            },
        )
        .collect();

    type AlertRow = (Uuid, Uuid, String, String, String, i64, i64, i64, i64, i64);
    let alert_rows: Vec<AlertRow> = sqlx::query_as(
        r#"
        SELECT ib.id, ib.variant_id, pv.sku, p.title, il.code,
               ib.on_hand, ib.reserved, ib.allocated,
               (ib.on_hand - ib.reserved - ib.allocated) AS available,
               GREATEST(ib.low_stock_threshold, 5) AS threshold
          FROM inventory_balances ib
          JOIN product_variants pv ON pv.store_id = ib.store_id AND pv.id = ib.variant_id
          JOIN products p ON p.store_id = pv.store_id AND p.id = pv.product_id
          JOIN inventory_locations il ON il.store_id = ib.store_id AND il.id = ib.location_id
         WHERE ib.store_id = $1
           AND (ib.on_hand - ib.reserved - ib.allocated) <= GREATEST(ib.low_stock_threshold, 5)
         ORDER BY (ib.on_hand - ib.reserved - ib.allocated) ASC, ib.id ASC
         LIMIT 10
        "#,
    )
    .bind(store_uuid)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let low_stock_alerts = alert_rows
        .into_iter()
        .map(|r| LowStockAlertItem {
            balance_id: r.0,
            variant_id: r.1,
            sku: r.2,
            product_title: r.3,
            location_code: r.4,
            on_hand: r.5,
            reserved: r.6,
            allocated: r.7,
            available: r.8,
            low_stock_threshold: r.9,
        })
        .collect();

    type RecentOrderRow = (
        Uuid,
        String,
        String,
        String,
        i64,
        String,
        String,
        String,
        DateTime<Utc>,
    );
    let recent_order_rows: Vec<RecentOrderRow> = sqlx::query_as(
        r#"
        SELECT id, order_number, customer_email, TRIM(currency), total_minor,
               order_status, payment_status, fulfillment_status, placed_at
          FROM orders
         WHERE store_id = $1
         ORDER BY placed_at DESC, id ASC
         LIMIT 8
        "#,
    )
    .bind(store_uuid)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let recent_orders = recent_order_rows
        .into_iter()
        .map(|r| RecentOrderItem {
            id: r.0,
            order_number: r.1,
            customer_email: r.2,
            currency: r.3,
            total_minor: r.4,
            order_status: r.5,
            payment_status: r.6,
            fulfillment_status: r.7,
            placed_at: r.8,
        })
        .collect();

    type ActivityRow = (
        Uuid,
        String,
        String,
        String,
        String,
        String,
        String,
        DateTime<Utc>,
    );
    let activity_rows: Vec<ActivityRow> = sqlx::query_as(
        r#"
        SELECT id, actor_type, actor_id, action, target_type, target_id, request_id, occurred_at
          FROM audit_events
         WHERE store_id = $1
         ORDER BY occurred_at DESC, id ASC
         LIMIT 8
        "#,
    )
    .bind(store_uuid)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let recent_activity = activity_rows
        .into_iter()
        .map(|r| RecentActivityItem {
            id: r.0,
            actor_type: r.1,
            actor_id: r.2,
            action: r.3,
            target_type: r.4,
            target_id: r.5,
            request_id: r.6,
            occurred_at: r.7,
        })
        .collect();

    Ok((
        StatusCode::OK,
        Json(AdminAnalyticsOverviewResponse {
            range: range_label,
            from: from_ts,
            to: to_ts,
            currency: store_currency,
            gross_revenue_minor,
            refunded_minor,
            net_revenue_minor,
            order_count,
            average_order_value_minor,
            active_promotions_count,
            low_stock_count,
            out_of_stock_count,
            payment_breakdown: PaymentStatusSummary {
                paid: agg.2,
                pending: agg.3,
                partially_refunded: agg.4,
                refunded: agg.5,
                failed: agg.6,
            },
            fulfillment_breakdown: FulfillmentStatusSummary {
                unfulfilled: agg.7,
                partially_fulfilled: agg.8,
                fulfilled: agg.9,
                cancelled: agg.10,
            },
            daily_series,
            low_stock_alerts,
            recent_orders,
            recent_activity,
        }),
    ))
}

// =============================================================================
// 3. ADMIN CATEGORIES (LIST & CREATE)
// =============================================================================

#[derive(Debug, Serialize)]
pub(crate) struct AdminCategoryItem {
    pub id: Uuid,
    pub store_id: StoreId,
    pub parent_id: Option<Uuid>,
    pub handle: String,
    pub name: String,
    pub description: Option<String>,
    pub position: i32,
    pub active: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct CreateAdminCategoryRequest {
    pub handle: String,
    pub name: String,
    pub description: Option<String>,
    pub parent_id: Option<Uuid>,
    pub position: Option<i32>,
    pub active: Option<bool>,
}

pub(crate) async fn handle_admin_list_categories(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<ListQueryParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CatalogRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    type CatRow = (
        Uuid,
        Option<Uuid>,
        String,
        String,
        Option<String>,
        i32,
        bool,
        DateTime<Utc>,
    );
    let rows: Vec<CatRow> = sqlx::query_as(
        r#"
        SELECT id, parent_id, handle, name, description, position, active, created_at
          FROM categories
         WHERE store_id = $1
         ORDER BY position ASC, name ASC, id ASC
         LIMIT $2
        "#,
    )
    .bind(scope.store_id().as_uuid())
    .bind(limit.get())
    .fetch_all(&state.pool)
    .await
    .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let items: Vec<AdminCategoryItem> = rows
        .into_iter()
        .map(|r| AdminCategoryItem {
            id: r.0,
            store_id: scope.store_id(),
            parent_id: r.1,
            handle: r.2,
            name: r.3,
            description: r.4,
            position: r.5,
            active: r.6,
            created_at: r.7,
        })
        .collect();

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

pub(crate) async fn handle_admin_create_category(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<CreateAdminCategoryRequest>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CatalogWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let handle = body.handle.trim().to_ascii_lowercase();
    let name = body.name.trim().to_string();
    if handle.is_empty()
        || handle.len() > 80
        || !handle
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_CATEGORY_HANDLE",
                message:
                    "Category handle must be 1..=80 lowercase alphanumeric or hyphen characters"
                        .to_string(),
            },
            trace.request_id,
        ));
    }
    if name.is_empty() || name.len() > 160 {
        return Err(HttpAppError::from_domain(
            DomainError::Validation {
                code: "INVALID_CATEGORY_NAME",
                message: "Category name must be between 1 and 160 characters".to_string(),
            },
            trace.request_id,
        ));
    }

    let id = Uuid::new_v4();
    let position = body.position.unwrap_or(0);
    let active = body.active.unwrap_or(true);

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let dup: Option<(Uuid,)> =
        sqlx::query_as("SELECT id FROM categories WHERE store_id = $1 AND handle = $2")
            .bind(scope.store_id().as_uuid())
            .bind(&handle)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
    if dup.is_some() {
        return Err(HttpAppError::from_domain(
            DomainError::Conflict {
                code: "CATEGORY_HANDLE_EXISTS",
                message: format!("Category handle '{handle}' already exists in this store"),
            },
            trace.request_id,
        ));
    }

    let (created_at,): (DateTime<Utc>,) = sqlx::query_as(
        r#"
        INSERT INTO categories (id, store_id, parent_id, handle, name, description, position, active)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        RETURNING created_at
        "#,
    )
    .bind(id)
    .bind(scope.store_id().as_uuid())
    .bind(body.parent_id)
    .bind(&handle)
    .bind(&name)
    .bind(body.description.as_deref())
    .bind(position)
    .bind(active)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    PgAuditRepository::record_in_tx(
        &mut tx,
        &NewAuditEvent {
            store_id: Some(scope.store_id()),
            actor_type: AuditActorType::Staff,
            actor_id: staff_user_id(&principal).to_string(),
            action: "category.created".to_string(),
            target_type: "category".to_string(),
            target_id: id.to_string(),
            request_id: trace.request_id,
            ip_hash: None,
            metadata: serde_json::json!({ "handle": handle, "name": name }),
        },
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((
        StatusCode::CREATED,
        Json(AdminCategoryItem {
            id,
            store_id: scope.store_id(),
            parent_id: body.parent_id,
            handle,
            name,
            description: body.description,
            position,
            active,
            created_at,
        }),
    ))
}

// =============================================================================
// 4. ADMIN CUSTOMERS (MINIMAL-PII LIST & AUTHORIZED DETAIL)
// =============================================================================

#[derive(Debug, Deserialize)]
pub(crate) struct CustomerListQuery {
    pub limit: Option<u32>,
    pub search: Option<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct AdminCustomerListItem {
    pub id: CustomerId,
    pub store_id: StoreId,
    pub display_name: String,
    pub masked_email: String,
    pub status: String,
    pub anonymized_at: Option<DateTime<Utc>>,
    pub order_count: i64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize)]
pub(crate) struct AdminCustomerDetailResponse {
    pub id: CustomerId,
    pub store_id: StoreId,
    pub email: String,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub phone: Option<String>,
    pub locale: Option<String>,
    pub status: String,
    pub anonymized_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub recent_orders: Vec<RecentOrderItem>,
}

fn mask_email_for_list(email: &str) -> String {
    let Some((local, domain)) = email.split_once('@') else {
        return "***".to_string();
    };
    let visible: String = local.chars().take(2).collect();
    format!("{visible}***@{domain}")
}

pub(crate) async fn handle_admin_list_customers(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<CustomerListQuery>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CustomersRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let search_pattern = params
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", s.to_lowercase()));

    type CustRow = (
        Uuid,
        String,
        Option<String>,
        Option<String>,
        String,
        Option<DateTime<Utc>>,
        i64,
        DateTime<Utc>,
    );
    let rows: Vec<CustRow> = sqlx::query_as(
        r#"
        SELECT c.id, c.email, c.first_name, c.last_name, c.status, c.anonymized_at,
               (SELECT COUNT(*)::bigint FROM orders o WHERE o.store_id = c.store_id AND o.customer_id = c.id) AS order_count,
               c.created_at
          FROM customers c
         WHERE c.store_id = $1
           AND (
               $2::text IS NULL
               OR LOWER(c.email) LIKE $2
               OR LOWER(COALESCE(c.first_name, '') || ' ' || COALESCE(c.last_name, '')) LIKE $2
           )
         ORDER BY c.created_at DESC, c.id ASC
         LIMIT $3
        "#,
    )
    .bind(scope.store_id().as_uuid())
    .bind(search_pattern.as_deref())
    .bind(limit.get())
    .fetch_all(&state.pool)
    .await
    .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let items: Vec<AdminCustomerListItem> = rows
        .into_iter()
        .map(|r| {
            let full = match (r.2.as_deref(), r.3.as_deref()) {
                (Some(f), Some(l)) if !f.is_empty() || !l.is_empty() => {
                    format!("{f} {l}").trim().to_string()
                }
                (Some(f), None) if !f.is_empty() => f.to_string(),
                (None, Some(l)) if !l.is_empty() => l.to_string(),
                _ => {
                    if r.5.is_some() {
                        "Anonymized Customer".to_string()
                    } else {
                        "Customer".to_string()
                    }
                }
            };
            AdminCustomerListItem {
                id: CustomerId::from_uuid(r.0),
                store_id: scope.store_id(),
                display_name: full,
                masked_email: if r.5.is_some() {
                    r.1
                } else {
                    mask_email_for_list(&r.1)
                },
                status: r.4,
                anonymized_at: r.5,
                order_count: r.6,
                created_at: r.7,
            }
        })
        .collect();

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

pub(crate) async fn handle_admin_get_customer(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(customer_id): Path<Uuid>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::CustomersRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    type CustDetailRow = (
        Uuid,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
        Option<DateTime<Utc>>,
        DateTime<Utc>,
        DateTime<Utc>,
    );
    let row: Option<CustDetailRow> = sqlx::query_as(
        r#"
        SELECT id, email, first_name, last_name, phone, locale, status,
               anonymized_at, created_at, updated_at
          FROM customers
         WHERE store_id = $1 AND id = $2
        "#,
    )
    .bind(scope.store_id().as_uuid())
    .bind(customer_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let c = row.ok_or_else(|| {
        HttpAppError::from_domain(
            DomainError::NotFound {
                code: "CUSTOMER_NOT_FOUND",
                message: format!("Customer '{customer_id}' not found in store scope"),
            },
            trace.request_id,
        )
    })?;

    type RecentOrderRow = (
        Uuid,
        String,
        String,
        String,
        i64,
        String,
        String,
        String,
        DateTime<Utc>,
    );
    let order_rows: Vec<RecentOrderRow> = sqlx::query_as(
        r#"
        SELECT id, order_number, customer_email, TRIM(currency), total_minor,
               order_status, payment_status, fulfillment_status, placed_at
          FROM orders
         WHERE store_id = $1 AND customer_id = $2
         ORDER BY placed_at DESC, id ASC
         LIMIT 20
        "#,
    )
    .bind(scope.store_id().as_uuid())
    .bind(customer_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    let recent_orders = order_rows
        .into_iter()
        .map(|r| RecentOrderItem {
            id: r.0,
            order_number: r.1,
            customer_email: r.2,
            currency: r.3,
            total_minor: r.4,
            order_status: r.5,
            payment_status: r.6,
            fulfillment_status: r.7,
            placed_at: r.8,
        })
        .collect();

    Ok((
        StatusCode::OK,
        Json(AdminCustomerDetailResponse {
            id: CustomerId::from_uuid(c.0),
            store_id: scope.store_id(),
            email: c.1,
            first_name: c.2,
            last_name: c.3,
            phone: c.4,
            locale: c.5,
            status: c.6,
            anonymized_at: c.7,
            created_at: c.8,
            updated_at: c.9,
            recent_orders,
        }),
    ))
}

// =============================================================================
// 5. ADMIN THEMES MANAGEMENT (LIST, UPSERT DRAFT, PUBLISH, UNPUBLISH)
// =============================================================================

pub(crate) async fn handle_admin_list_themes(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<ListQueryParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::StoreRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgThemeRepository::list_store_themes(&state.pool, scope, limit)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let active_storefront =
        PgThemeRepository::resolve_storefront_published_theme(&state.pool, scope, Some("en-US"))
            .await
            .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "items": items,
            "active_storefront_theme": active_storefront,
        })),
    ))
}

pub(crate) async fn handle_admin_upsert_theme_draft(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<UpsertThemeDraftInput>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::ThemesWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let saved = PgThemeRepository::upsert_store_theme_draft(
        &state.pool,
        scope,
        Some(staff_user_id(&principal)),
        trace.request_id,
        &body,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(saved)))
}

pub(crate) async fn handle_admin_publish_theme(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(theme_id): Path<Uuid>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::ThemesWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let published = PgThemeRepository::publish_theme(
        &state.pool,
        scope,
        theme_id,
        Some(staff_user_id(&principal)),
        trace.request_id,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(published)))
}

pub(crate) async fn handle_admin_unpublish_theme(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(theme_id): Path<Uuid>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::ThemesWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    PgThemeRepository::unpublish_theme(
        &state.pool,
        scope,
        theme_id,
        Some(staff_user_id(&principal)),
        trace.request_id,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "id": theme_id, "role": "draft" })),
    ))
}

// =============================================================================
// 6. ADMIN APP STATUS LIFECYCLE & WEBHOOK MANAGEMENT
// =============================================================================

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateAppStatusRequest {
    pub status: String,
}

pub(crate) async fn handle_admin_update_app_status(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(app_id): Path<Uuid>,
    Json(body): Json<UpdateAppStatusRequest>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(
        &headers,
        trace.request_id,
        "PATCH /api/v1/admin/apps/{app_id}/status",
    )?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::AppsManage,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let status = AppInstallationStatus::from_str(&body.status)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    PgExtensionAppRepository::set_app_status(
        &state.pool,
        scope,
        app_id,
        status,
        staff_user_id(&principal),
        trace.request_id,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "id": app_id, "status": status.as_str() })),
    ))
}

pub(crate) async fn handle_admin_list_webhook_subscriptions(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<ListQueryParams>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::WebhooksRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgWebhookRepository::list_subscriptions_for_store(&state.pool, scope, limit)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

#[derive(Debug, Deserialize)]
pub(crate) struct AdminCreateWebhookSubscriptionRequest {
    pub installed_app_id: Uuid,
    pub event_type: String,
    pub target_url: String,
    pub description: Option<String>,
}

pub(crate) async fn handle_admin_create_webhook_subscription(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Json(body): Json<AdminCreateWebhookSubscriptionRequest>,
) -> Result<Response, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let idem_key = extract_idempotency_key(&headers)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::WebhooksWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let payload_bytes = serde_json::to_vec(&serde_json::json!({
        "installed_app_id": body.installed_app_id,
        "event_type": body.event_type,
        "target_url": body.target_url,
        "description": body.description,
    }))
    .unwrap_or_default();
    let route_key = "POST /admin/webhooks/subscriptions";

    let mut tx = state
        .pool
        .begin()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    match PgIdempotencyStore::acquire_or_replay(
        &mut tx,
        scope.store_id(),
        "staff_webhooks",
        route_key,
        &idem_key,
        &payload_bytes,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?
    {
        IdempotencyOutcome::Replay {
            status_code,
            response_json,
        } => {
            tx.commit()
                .await
                .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;
            let status = StatusCode::from_u16(status_code).unwrap_or(StatusCode::CREATED);
            return Ok((status, Json(response_json)).into_response());
        }
        IdempotencyOutcome::AcquiredFresh => {}
    }

    let created = PgWebhookRepository::create_subscription_in_tx(
        &mut tx,
        scope,
        body.installed_app_id,
        &staff_user_id(&principal).to_string(),
        trace.request_id,
        state.config.master_key.expose_secret().as_bytes(),
        1,
        &CreateWebhookSubscriptionInput {
            event_type: body.event_type,
            target_url: body.target_url,
            description: body.description,
        },
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    // Scrub one-time secrets before persisting replay snapshot
    let mut replay_scrubbed = created.clone();
    replay_scrubbed.signing_secret = None;
    replay_scrubbed.verification_challenge = None;
    let replay_json = serde_json::to_value(&replay_scrubbed).unwrap_or_default();

    PgIdempotencyStore::complete(
        &mut tx,
        scope.store_id(),
        "staff_webhooks",
        route_key,
        &idem_key,
        201,
        &replay_json,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    tx.commit()
        .await
        .map_err(|e| HttpAppError::from_domain(DomainError::from(e), trace.request_id))?;

    Ok((StatusCode::CREATED, Json(created)).into_response())
}

#[derive(Debug, Deserialize)]
pub(crate) struct RotateWebhookSecretRequest {
    pub grace_hours: Option<i64>,
}

pub(crate) async fn handle_admin_rotate_webhook_secret(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(subscription_id): Path<Uuid>,
    Json(body): Json<RotateWebhookSecretRequest>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    require_step_up_header(
        &headers,
        trace.request_id,
        "POST /api/v1/admin/webhooks/subscriptions/{subscription_id}/rotate-secret",
    )?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::WebhooksWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let grace_hours = body.grace_hours.unwrap_or(24).clamp(1, 168);
    let new_secret = PgWebhookRepository::rotate_subscription_secret(
        &state.pool,
        scope,
        subscription_id,
        state.config.master_key.expose_secret().as_bytes(),
        1,
        grace_hours,
        &staff_user_id(&principal).to_string(),
        trace.request_id,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "subscription_id": subscription_id,
            "signing_secret": new_secret,
            "grace_hours": grace_hours,
        })),
    ))
}

#[derive(Debug, Deserialize)]
pub(crate) struct WebhookDeliveriesQuery {
    pub status: Option<String>,
    pub limit: Option<u32>,
}

pub(crate) async fn handle_admin_list_webhook_deliveries(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Query(params): Query<WebhookDeliveriesQuery>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::WebhooksRead,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let limit = PaginationLimit::new(params.limit)
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let items = PgWebhookDeliveryRepository::list_deliveries_for_store(
        &state.pool,
        scope,
        params.status.as_deref().filter(|s| !s.is_empty()),
        limit,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    Ok((StatusCode::OK, Json(serde_json::json!({ "items": items }))))
}

pub(crate) async fn handle_admin_redrive_webhook_delivery(
    State(state): State<ApiAppState>,
    Extension(trace): Extension<RequestTraceContext>,
    headers: HeaderMap,
    Path(delivery_id): Path<Uuid>,
) -> Result<impl IntoResponse, HttpAppError> {
    let principal = extract_staff_principal(&state.pool, &headers)
        .await
        .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;
    let scope = RbacPolicyEnforcer::authorize_staff(
        &principal,
        principal.store_id(),
        PermissionScope::WebhooksWrite,
        Utc::now(),
    )
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    let redriven = PgWebhookDeliveryRepository::redrive_dead_letter_delivery(
        &state.pool,
        scope,
        delivery_id,
        &staff_user_id(&principal).to_string(),
        trace.request_id,
    )
    .await
    .map_err(|e| HttpAppError::from_domain(e, trace.request_id))?;

    if !redriven {
        return Err(HttpAppError::from_domain(
            DomainError::NotFound {
                code: "WEBHOOK_DELIVERY_NOT_REDRIVABLE",
                message: format!(
                    "Webhook delivery '{delivery_id}' not found or not in dead_lettered/failed state"
                ),
            },
            trace.request_id,
        ));
    }

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({ "id": delivery_id, "status": "pending", "redriven": true })),
    ))
}
