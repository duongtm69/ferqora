import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { AlertTriangle, RefreshCw } from 'lucide-react';
import type { AdminAnalyticsOverviewResponse, AdminOnboardingStatusView } from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { extractApiError, type FormattedApiError } from '../../lib/sdk';
import { formatDateTime, formatMoney } from '../../lib/money';
import {
  Badge,
  EmptyState,
  ErrorBanner,
  LoadingSkeleton,
  PageHeader,
  ResponsiveTable,
  StatusBadge,
} from '../../components/ui';

type DateRangeKey = 'today' | '7d' | '30d' | '90d' | 'custom';

export const OverviewPage: React.FC = () => {
  const { client, user } = useAuth();
  const [range, setRange] = useState<DateRangeKey>('30d');
  const [customFrom, setCustomFrom] = useState('');
  const [customTo, setCustomTo] = useState('');
  const [data, setData] = useState<AdminAnalyticsOverviewResponse | null>(null);
  const [onboarding, setOnboarding] = useState<AdminOnboardingStatusView | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const params =
        range === 'custom' && customFrom && customTo
          ? { from: new Date(customFrom).toISOString(), to: new Date(customTo).toISOString() }
          : { range: range === 'custom' ? '30d' : range };
      const res = await client.adminGetAnalyticsOverview(params);
      setData(res);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client, range, customFrom, customTo]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    if (typeof (client as { adminGetOnboardingStatus?: unknown }).adminGetOnboardingStatus !== 'function') {
      return;
    }
    let cancelled = false;
    void client
      .adminGetOnboardingStatus()
      .then((res) => {
        if (!cancelled) setOnboarding(res);
      })
      .catch(() => {
        // Non-blocking setup banner
      });
    return () => {
      cancelled = true;
    };
  }, [client]);

  const currency = data?.currency ?? user?.store_currency ?? 'USD';
  const maxDailyRev = Math.max(1, ...(data?.daily_series.map((p) => p.gross_revenue_minor) ?? [1]));

  return (
    <div className="stack-lg">
      <PageHeader
        title="Operations Overview"
        subtitle={
          user
            ? `${user.store_name} — Server-aggregated PostgreSQL metrics (${currency})`
            : 'Store performance & operations'
        }
        actions={
          <div className="row">
            {(['today', '7d', '30d', '90d'] as const).map((r) => (
              <button
                key={r}
                type="button"
                className={`btn btn-sm ${range === r ? 'btn-primary' : 'btn-secondary'}`}
                onClick={() => setRange(r)}
              >
                {r === 'today' ? 'Today' : r.toUpperCase()}
              </button>
            ))}
            <button
              type="button"
              className={`btn btn-sm ${range === 'custom' ? 'btn-primary' : 'btn-secondary'}`}
              onClick={() => setRange('custom')}
            >
              Custom
            </button>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()}>
              <RefreshCw size={14} aria-hidden="true" />
              Refresh
            </button>
          </div>
        }
      />

      {range === 'custom' && (
        <div className="card">
          <div className="row">
            <div className="field" style={{ minWidth: 200 }}>
              <label className="field-label" htmlFor="ov-from">
                From (UTC)
              </label>
              <input
                id="ov-from"
                type="date"
                className="input"
                value={customFrom}
                onChange={(e) => setCustomFrom(e.target.value)}
              />
            </div>
            <div className="field" style={{ minWidth: 200 }}>
              <label className="field-label" htmlFor="ov-to">
                To (UTC)
              </label>
              <input
                id="ov-to"
                type="date"
                className="input"
                value={customTo}
                onChange={(e) => setCustomTo(e.target.value)}
              />
            </div>
            <button
              type="button"
              className="btn btn-primary"
              style={{ alignSelf: 'flex-end' }}
              disabled={!customFrom || !customTo}
              onClick={() => void load()}
            >
              Apply Range
            </button>
          </div>
        </div>
      )}

      <ErrorBanner error={error} onRetry={() => void load()} />

      {onboarding && !onboarding.is_complete && !onboarding.dismissed_at && (
        <section className="banner banner-info row-between" data-testid="overview-onboarding-banner">
          <div>
            <strong>
              Store Launch Checklist: {onboarding.completed_steps}/{onboarding.total_steps} steps complete ({onboarding.percent_complete}%)
            </strong>
            <div style={{ fontSize: '0.84rem', marginTop: 2 }}>
              Finish configuring your catalog, inventory, payments, and transactional email to go live.
            </div>
          </div>
          <Link to="/onboarding" className="btn btn-primary btn-sm">
            Continue Setup
          </Link>
        </section>
      )}

      {loading && !data ? (
        <LoadingSkeleton rows={6} />
      ) : data ? (
        <>
          <section className="kpi-grid" aria-label="Store key performance metrics">
            <div className="card">
              <div className="kpi-label">Gross Revenue</div>
              <div className="kpi-value">{formatMoney(data.gross_revenue_minor, currency)}</div>
              <div className="kpi-meta num">
                Net: {formatMoney(data.net_revenue_minor, currency)} &bull; Refunded:{' '}
                {formatMoney(data.refunded_minor, currency)}
              </div>
            </div>
            <div className="card">
              <div className="kpi-label">Orders</div>
              <div className="kpi-value">{data.order_count}</div>
              <div className="kpi-meta num">
                AOV: {formatMoney(data.average_order_value_minor, currency)}
              </div>
            </div>
            <div className="card">
              <div className="kpi-label">Fulfillment Queue</div>
              <div className="kpi-value">{data.fulfillment_breakdown.unfulfilled}</div>
              <div className="kpi-meta">
                {data.fulfillment_breakdown.partially_fulfilled} partial &bull;{' '}
                {data.fulfillment_breakdown.fulfilled} fulfilled
              </div>
            </div>
            <div className="card">
              <div className="kpi-label">Inventory &amp; Promotions</div>
              <div className="kpi-value">
                {data.low_stock_count + data.out_of_stock_count} Alerts
              </div>
              <div className="kpi-meta">
                {data.out_of_stock_count} out of stock &bull; {data.active_promotions_count} active
                promos
              </div>
            </div>
          </section>

          <div className="grid-main-aside">
            <section className="card" aria-label="Daily revenue chart">
              <div className="card-header">
                <h2 className="card-title">Daily Revenue Trend ({data.range.toUpperCase()})</h2>
                <span className="badge badge-neutral mono">{currency}</span>
              </div>
              {data.daily_series.length === 0 ? (
                <EmptyState
                  title="No orders recorded in this window"
                  description="Completed storefront checkouts and confirmed orders will automatically populate your daily revenue chart."
                  action={
                    <Link to="/products/new" className="btn btn-primary btn-sm">
                      Create First Product
                    </Link>
                  }
                />
              ) : (
                <div style={{ overflowX: 'auto' }}>
                  <svg
                    role="img"
                    aria-label="Daily gross revenue bar chart"
                    viewBox={`0 0 ${Math.max(420, data.daily_series.length * 56)} 180`}
                    style={{ width: '100%', height: 180, display: 'block' }}
                  >
                    {data.daily_series.map((pt, idx) => {
                      const barH = Math.max(
                        6,
                        Math.round((pt.gross_revenue_minor / maxDailyRev) * 120)
                      );
                      const x = 16 + idx * 54;
                      const y = 140 - barH;
                      return (
                        <g key={pt.date}>
                          <rect
                            x={x}
                            y={y}
                            width={34}
                            height={barH}
                            rx={4}
                            fill="#0F766E"
                          >
                            <title>
                              {pt.date}: {formatMoney(pt.gross_revenue_minor, currency)} (
                              {pt.order_count} orders)
                            </title>
                          </rect>
                          <text
                            x={x + 17}
                            y={162}
                            textAnchor="middle"
                            fontSize="10"
                            fill="#475569"
                          >
                            {pt.date.slice(5)}
                          </text>
                        </g>
                      );
                    })}
                  </svg>
                </div>
              )}
            </section>

            <section className="card" aria-label="Payment and fulfillment status breakdown">
              <h2 className="card-title" style={{ marginBottom: 14 }}>
                Order Status Breakdown
              </h2>
              <div className="stack-sm">
                <div className="row-between">
                  <span>Paid</span>
                  <Badge variant="success">{data.payment_breakdown.paid}</Badge>
                </div>
                <div className="row-between">
                  <span>Pending / Authorized</span>
                  <Badge variant="warning">{data.payment_breakdown.pending}</Badge>
                </div>
                <div className="row-between">
                  <span>Partially Refunded</span>
                  <Badge variant="warning">{data.payment_breakdown.partially_refunded}</Badge>
                </div>
                <div className="row-between">
                  <span>Refunded</span>
                  <Badge variant="neutral">{data.payment_breakdown.refunded}</Badge>
                </div>
                <div className="row-between">
                  <span>Failed / Voided</span>
                  <Badge variant="danger">{data.payment_breakdown.failed}</Badge>
                </div>
              </div>
            </section>
          </div>

          <div className="grid-2">
            <section className="card" aria-label="Recent orders">
              <div className="card-header">
                <h2 className="card-title">Recent Orders</h2>
                <Link to="/orders" className="btn btn-ghost btn-sm">
                  View all orders
                </Link>
              </div>
              <ResponsiveTable
                rows={data.recent_orders}
                rowKey={(o) => o.id}
                emptyTitle="No orders yet"
                emptyDescription="Orders placed through Storefront Checkout will appear here with real-time payment and fulfillment status."
                columns={[
                  {
                    key: 'order',
                    header: 'Order',
                    render: (o) => (
                      <Link to={`/orders/${o.id}`} className="mono" style={{ fontWeight: 600 }}>
                        {o.order_number}
                      </Link>
                    ),
                  },
                  {
                    key: 'payment',
                    header: 'Payment',
                    render: (o) => <StatusBadge status={o.payment_status} />,
                  },
                  {
                    key: 'fulfillment',
                    header: 'Fulfillment',
                    render: (o) => <StatusBadge status={o.fulfillment_status} />,
                  },
                  {
                    key: 'total',
                    header: 'Total',
                    align: 'right',
                    render: (o) => (
                      <span className="num" style={{ fontWeight: 600 }}>
                        {formatMoney(o.total_minor, o.currency)}
                      </span>
                    ),
                  },
                ]}
              />
            </section>

            <section className="card" aria-label="Inventory alerts">
              <div className="card-header">
                <h2 className="card-title">Low Stock &amp; Out-of-Stock Alerts</h2>
                <Link to="/inventory" className="btn btn-ghost btn-sm">
                  Manage inventory
                </Link>
              </div>
              <ResponsiveTable
                rows={data.low_stock_alerts}
                rowKey={(a) => a.balance_id}
                emptyTitle="Inventory levels healthy"
                emptyDescription="No SKU balances are at or below their low-stock threshold."
                columns={[
                  {
                    key: 'sku',
                    header: 'SKU',
                    render: (a) => (
                      <div>
                        <div className="mono" style={{ fontWeight: 600 }}>
                          {a.sku}
                        </div>
                        <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)' }}>
                          {a.product_title}
                        </div>
                      </div>
                    ),
                  },
                  {
                    key: 'loc',
                    header: 'Location',
                    render: (a) => <span className="mono">{a.location_code}</span>,
                  },
                  {
                    key: 'avail',
                    header: 'Available',
                    align: 'right',
                    render: (a) => (
                      <Badge variant={a.available <= 0 ? 'danger' : 'warning'}>
                        <AlertTriangle size={12} aria-hidden="true" />
                        {a.available} / {a.on_hand}
                      </Badge>
                    ),
                  },
                ]}
              />
            </section>
          </div>

          <section className="card" aria-label="Recent audit activity">
            <div className="card-header">
              <h2 className="card-title">Recent Administrative Activity</h2>
              <Link to="/activity" className="btn btn-ghost btn-sm">
                Full activity log
              </Link>
            </div>
            <ResponsiveTable
              rows={data.recent_activity}
              rowKey={(e) => e.id}
              emptyTitle="No activity recorded"
              emptyDescription="Security, financial, catalog, and configuration events appear here."
              columns={[
                { key: 'action', header: 'Action', render: (e) => <span className="mono">{e.action}</span> },
                {
                  key: 'target',
                  header: 'Resource',
                  render: (e) => (
                    <span>
                      {e.target_type} <span className="mono">({e.target_id.slice(0, 8)})</span>
                    </span>
                  ),
                },
                {
                  key: 'time',
                  header: 'Timestamp',
                  render: (e) => <span className="num">{formatDateTime(e.occurred_at)}</span>,
                },
              ]}
            />
          </section>
        </>
      ) : null}
    </div>
  );
};
