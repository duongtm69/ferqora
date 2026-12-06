import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { RefreshCw } from 'lucide-react';
import type { Order } from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { extractApiError, type FormattedApiError } from '../../lib/sdk';
import { formatDateTime, formatMoney } from '../../lib/money';
import {
  ErrorBanner,
  LoadingSkeleton,
  PageHeader,
  ResponsiveTable,
  StatusBadge,
} from '../../components/ui';

export const OrdersListPage: React.FC = () => {
  const { client } = useAuth();
  const [items, setItems] = useState<readonly Order[]>([]);
  const [limit, setLimit] = useState(25);
  const [search, setSearch] = useState('');
  const [paymentFilter, setPaymentFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const page = await client.adminListOrders({ limit });
      setItems(page.items);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client, limit]);

  useEffect(() => {
    void load();
  }, [load]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return items.filter((o) => {
      if (paymentFilter && o.payment_status !== paymentFilter) return false;
      if (!q) return true;
      return (
        o.order_number.toLowerCase().includes(q) ||
        (o.customer_email ?? '').toLowerCase().includes(q) ||
        o.order_status.toLowerCase().includes(q)
      );
    });
  }, [items, search, paymentFilter]);

  return (
    <div className="stack-lg">
      <PageHeader
        title="Orders"
        subtitle="Inspect immutable order snapshots, orthogonal payment/fulfillment states, and refunds."
        actions={
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()}>
            <RefreshCw size={14} aria-hidden="true" />
            Refresh
          </button>
        }
      />

      <div className="card">
        <div className="row" style={{ marginBottom: 16 }}>
          <div className="field" style={{ flex: 1, minWidth: 220 }}>
            <label className="sr-only" htmlFor="ord-search">
              Search orders
            </label>
            <input
              id="ord-search"
              className="input"
              placeholder="Search order number or customer email..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <div className="field" style={{ width: 170 }}>
            <label className="sr-only" htmlFor="ord-pay-filter">
              Payment status
            </label>
            <select
              id="ord-pay-filter"
              className="select"
              value={paymentFilter}
              onChange={(e) => setPaymentFilter(e.target.value)}
            >
              <option value="">All Payment States</option>
              <option value="pending">Pending</option>
              <option value="paid">Paid</option>
              <option value="partially_refunded">Partially Refunded</option>
              <option value="refunded">Refunded</option>
              <option value="failed">Failed</option>
            </select>
          </div>
          <div className="field" style={{ width: 120 }}>
            <label className="sr-only" htmlFor="ord-limit">
              Page size
            </label>
            <select
              id="ord-limit"
              className="select"
              value={limit}
              onChange={(e) => setLimit(Number(e.target.value))}
            >
              <option value={25}>25 / page</option>
              <option value={50}>50 / page</option>
              <option value={100}>100 / page</option>
            </select>
          </div>
        </div>

        <ErrorBanner error={error} onRetry={() => void load()} />

        {loading ? (
          <LoadingSkeleton rows={5} />
        ) : (
          <ResponsiveTable
            rows={filtered}
            rowKey={(o) => o.id}
            emptyTitle="No orders found"
            emptyDescription="Completed checkouts will appear here with immutable financial totals."
            columns={[
              {
                key: 'num',
                header: 'Order',
                render: (o) => (
                  <Link to={`/orders/${o.id}`} className="mono" style={{ fontWeight: 700 }}>
                    {o.order_number}
                  </Link>
                ),
              },
              {
                key: 'customer',
                header: 'Customer',
                render: (o) => <span>{o.customer_email ?? 'Guest'}</span>,
              },
              { key: 'order', header: 'Order Status', render: (o) => <StatusBadge status={o.order_status} /> },
              { key: 'pay', header: 'Payment', render: (o) => <StatusBadge status={o.payment_status} /> },
              {
                key: 'fulfill',
                header: 'Fulfillment',
                render: (o) => <StatusBadge status={o.fulfillment_status} />,
              },
              {
                key: 'placed',
                header: 'Placed',
                render: (o) => <span className="num">{formatDateTime(o.placed_at)}</span>,
              },
              {
                key: 'total',
                header: 'Total',
                align: 'right',
                render: (o) => (
                  <span className="num" style={{ fontWeight: 700 }}>
                    {formatMoney(o.total.amount_minor, o.total.currency)}
                  </span>
                ),
              },
            ]}
          />
        )}
      </div>
    </div>
  );
};
