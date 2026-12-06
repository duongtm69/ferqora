//! Wave 2 M2.4: Pre-aggregated Analytics Engine (`analytics_daily_store_metrics`,
//! `analytics_cohort_retention`, `analytics_checkout_funnel`).
//!
//! Queries read exclusively from pre-aggregated summary tables (< 100ms, zero locks on `orders`).

use chrono::{DateTime, NaiveDate, Utc};
use ferqora_foundation::{DomainError, StoreId};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CohortRetentionRowView {
    pub cohort_month: String,
    pub period_offset: i32,
    pub cohort_size: i32,
    pub retained_customers: i32,
    pub retention_bps: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckoutFunnelDayView {
    pub metric_date: NaiveDate,
    pub carts_created: i32,
    pub checkouts_quoted: i32,
    pub orders_confirmed: i32,
    pub orders_paid: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalyticsRefreshSummary {
    pub store_id: StoreId,
    pub daily_rows_upserted: u64,
    pub funnel_rows_upserted: u64,
    pub cohort_rows_upserted: u64,
    pub refreshed_at: DateTime<Utc>,
}

pub struct PgAnalyticsRepository;

impl PgAnalyticsRepository {
    pub async fn refresh_store_aggregates(
        pool: &PgPool,
        store_id: StoreId,
    ) -> Result<AnalyticsRefreshSummary, DomainError> {
        let store_uuid = store_id.as_uuid();
        let daily_res = sqlx::query(
            r#"
            INSERT INTO analytics_daily_store_metrics (
                store_id, metric_date, currency, orders_count, gross_revenue_minor,
                refunds_minor, new_customers_count, returning_customers_count, updated_at
            )
            SELECT
                o.store_id,
                (o.placed_at AT TIME ZONE 'UTC')::date AS metric_date,
                o.currency,
                COUNT(*)::integer AS orders_count,
                COALESCE(SUM(o.total_minor), 0)::bigint AS gross_revenue_minor,
                0::bigint AS refunds_minor,
                COUNT(DISTINCT o.customer_email)::integer AS new_customers_count,
                GREATEST(COUNT(*) - COUNT(DISTINCT o.customer_email), 0)::integer AS returning_customers_count,
                now()
              FROM orders o
             WHERE o.store_id = $1
             GROUP BY o.store_id, (o.placed_at AT TIME ZONE 'UTC')::date, o.currency
            ON CONFLICT (store_id, metric_date, currency) DO UPDATE SET
                orders_count = EXCLUDED.orders_count,
                gross_revenue_minor = EXCLUDED.gross_revenue_minor,
                new_customers_count = EXCLUDED.new_customers_count,
                returning_customers_count = EXCLUDED.returning_customers_count,
                updated_at = now()
            "#,
        )
        .bind(store_uuid)
        .execute(pool)
        .await?;

        let funnel_res = sqlx::query(
            r#"
            INSERT INTO analytics_checkout_funnel (
                store_id, metric_date, carts_created, checkouts_quoted, orders_confirmed, orders_paid, updated_at
            )
            SELECT
                $1,
                d.metric_date,
                COALESCE((SELECT COUNT(*) FROM carts c WHERE c.store_id = $1 AND (c.created_at AT TIME ZONE 'UTC')::date = d.metric_date), 0)::integer,
                COALESCE((SELECT COUNT(*) FROM checkout_sessions cs WHERE cs.store_id = $1 AND (cs.created_at AT TIME ZONE 'UTC')::date = d.metric_date), 0)::integer,
                COALESCE((SELECT COUNT(*) FROM orders o WHERE o.store_id = $1 AND (o.placed_at AT TIME ZONE 'UTC')::date = d.metric_date), 0)::integer,
                COALESCE((SELECT COUNT(*) FROM orders o WHERE o.store_id = $1 AND o.payment_status = 'paid' AND (o.placed_at AT TIME ZONE 'UTC')::date = d.metric_date), 0)::integer,
                now()
              FROM (
                SELECT (created_at AT TIME ZONE 'UTC')::date AS metric_date FROM carts WHERE store_id = $1
                UNION
                SELECT (placed_at AT TIME ZONE 'UTC')::date AS metric_date FROM orders WHERE store_id = $1
              ) d
            ON CONFLICT (store_id, metric_date) DO UPDATE SET
                carts_created = EXCLUDED.carts_created,
                checkouts_quoted = EXCLUDED.checkouts_quoted,
                orders_confirmed = EXCLUDED.orders_confirmed,
                orders_paid = EXCLUDED.orders_paid,
                updated_at = now()
            "#,
        )
        .bind(store_uuid)
        .execute(pool)
        .await?;

        let cohort_res = sqlx::query(
            r#"
            WITH first_orders AS (
                SELECT
                    lower(customer_email) AS email,
                    date_trunc('month', MIN(placed_at) AT TIME ZONE 'UTC') AS cohort_ts
                  FROM orders
                 WHERE store_id = $1
                 GROUP BY lower(customer_email)
            ),
            activity AS (
                SELECT
                    f.cohort_ts,
                    ((EXTRACT(YEAR FROM date_trunc('month', o.placed_at AT TIME ZONE 'UTC'))
                      - EXTRACT(YEAR FROM f.cohort_ts)) * 12
                     + (EXTRACT(MONTH FROM date_trunc('month', o.placed_at AT TIME ZONE 'UTC'))
                      - EXTRACT(MONTH FROM f.cohort_ts)))::integer AS period_offset,
                    COUNT(DISTINCT lower(o.customer_email))::integer AS retained
                  FROM first_orders f
                  JOIN orders o ON o.store_id = $1 AND lower(o.customer_email) = f.email
                 GROUP BY f.cohort_ts, period_offset
            ),
            sizes AS (
                SELECT cohort_ts, COUNT(*)::integer AS cohort_size FROM first_orders GROUP BY cohort_ts
            )
            INSERT INTO analytics_cohort_retention (
                store_id, cohort_month, period_offset, cohort_size, retained_customers, retention_bps, updated_at
            )
            SELECT
                $1,
                to_char(a.cohort_ts, 'YYYY-MM'),
                a.period_offset,
                s.cohort_size,
                a.retained,
                LEAST(10000, ((a.retained::bigint * 10000) / GREATEST(s.cohort_size, 1)))::integer,
                now()
              FROM activity a
              JOIN sizes s ON s.cohort_ts = a.cohort_ts
            ON CONFLICT (store_id, cohort_month, period_offset) DO UPDATE SET
                cohort_size = EXCLUDED.cohort_size,
                retained_customers = EXCLUDED.retained_customers,
                retention_bps = EXCLUDED.retention_bps,
                updated_at = now()
            "#,
        )
        .bind(store_uuid)
        .execute(pool)
        .await?;

        Ok(AnalyticsRefreshSummary {
            store_id,
            daily_rows_upserted: daily_res.rows_affected(),
            funnel_rows_upserted: funnel_res.rows_affected(),
            cohort_rows_upserted: cohort_res.rows_affected(),
            refreshed_at: Utc::now(),
        })
    }

    pub async fn get_cohort_retention(
        pool: &PgPool,
        store_id: StoreId,
    ) -> Result<Vec<CohortRetentionRowView>, DomainError> {
        let rows: Vec<(String, i32, i32, i32, i32)> = sqlx::query_as(
            r#"
            SELECT cohort_month, period_offset, cohort_size, retained_customers, retention_bps
              FROM analytics_cohort_retention
             WHERE store_id = $1
             ORDER BY cohort_month DESC, period_offset ASC
             LIMIT 120
            "#,
        )
        .bind(store_id.as_uuid())
        .fetch_all(pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(
                |(cohort_month, period_offset, cohort_size, retained_customers, retention_bps)| {
                    CohortRetentionRowView {
                        cohort_month,
                        period_offset,
                        cohort_size,
                        retained_customers,
                        retention_bps,
                    }
                },
            )
            .collect())
    }

    pub async fn get_checkout_funnel(
        pool: &PgPool,
        store_id: StoreId,
    ) -> Result<Vec<CheckoutFunnelDayView>, DomainError> {
        let rows: Vec<(NaiveDate, i32, i32, i32, i32)> = sqlx::query_as(
            r#"
            SELECT metric_date, carts_created, checkouts_quoted, orders_confirmed, orders_paid
              FROM analytics_checkout_funnel
             WHERE store_id = $1
             ORDER BY metric_date DESC
             LIMIT 90
            "#,
        )
        .bind(store_id.as_uuid())
        .fetch_all(pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(
                |(metric_date, carts_created, checkouts_quoted, orders_confirmed, orders_paid)| {
                    CheckoutFunnelDayView {
                        metric_date,
                        carts_created,
                        checkouts_quoted,
                        orders_confirmed,
                        orders_paid,
                    }
                },
            )
            .collect())
    }
}
