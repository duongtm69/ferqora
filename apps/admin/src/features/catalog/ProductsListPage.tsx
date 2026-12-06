import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Plus, RefreshCw } from 'lucide-react';
import type { Product, ProductStatus } from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { extractApiError, type FormattedApiError } from '../../lib/sdk';
import { formatMoney } from '../../lib/money';
import { hasPermission } from '../../lib/permissions';
import {
  Badge,
  ErrorBanner,
  LoadingSkeleton,
  PageHeader,
  ResponsiveTable,
  StatusBadge,
} from '../../components/ui';

export const ProductsListPage: React.FC = () => {
  const { client, user } = useAuth();
  const [items, setItems] = useState<readonly Product[]>([]);
  const [statusFilter, setStatusFilter] = useState<'' | ProductStatus>('');
  const [limit, setLimit] = useState(25);
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const canWrite = hasPermission(user?.permissions, 'catalog.write');

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const page = await client.adminListProducts({
        limit,
        ...(statusFilter ? { status: statusFilter } : {}),
      });
      setItems(page.items);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client, limit, statusFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (p) =>
        p.title.toLowerCase().includes(q) ||
        p.handle.toLowerCase().includes(q) ||
        p.variants.some((v) => v.sku.toLowerCase().includes(q))
    );
  }, [items, search]);

  return (
    <div className="stack-lg">
      <PageHeader
        title="Products"
        subtitle="Manage catalog items, variants, pricing, media, and publication state."
        actions={
          <div className="row">
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()}>
              <RefreshCw size={14} aria-hidden="true" />
              Refresh
            </button>
            {canWrite && (
              <Link to="/products/new" className="btn btn-primary btn-sm">
                <Plus size={15} aria-hidden="true" />
                Add Product
              </Link>
            )}
          </div>
        }
      />

      <div className="card">
        <div className="row" style={{ marginBottom: 16 }}>
          <div className="field" style={{ flex: 1, minWidth: 220 }}>
            <label className="sr-only" htmlFor="prod-search">
              Search loaded products
            </label>
            <input
              id="prod-search"
              className="input"
              placeholder="Filter by product title, handle, or SKU..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <div className="field" style={{ width: 160 }}>
            <label className="sr-only" htmlFor="prod-status-filter">
              Filter by status
            </label>
            <select
              id="prod-status-filter"
              className="select"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as '' | ProductStatus)}
            >
              <option value="">All Statuses</option>
              <option value="active">Active</option>
              <option value="draft">Draft</option>
              <option value="archived">Archived</option>
            </select>
          </div>
          <div className="field" style={{ width: 120 }}>
            <label className="sr-only" htmlFor="prod-limit">
              Page size
            </label>
            <select
              id="prod-limit"
              className="select"
              value={limit}
              onChange={(e) => setLimit(Number(e.target.value))}
            >
              <option value={20}>20 / page</option>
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
            rowKey={(p) => p.id}
            emptyTitle="No products found"
            emptyDescription="Create your first product with SKU variants to start selling."
            emptyAction={
              canWrite ? (
                <Link to="/products/new" className="btn btn-primary btn-sm">
                  Add Product
                </Link>
              ) : undefined
            }
            columns={[
              {
                key: 'title',
                header: 'Product',
                render: (p) => (
                  <div>
                    <Link to={`/products/${p.id}`} style={{ fontWeight: 600 }}>
                      {p.title}
                    </Link>
                    <div className="mono" style={{ fontSize: '0.76rem', color: 'var(--text-secondary)' }}>
                      /{p.handle}
                    </div>
                  </div>
                ),
              },
              {
                key: 'status',
                header: 'Status',
                render: (p) => <StatusBadge status={p.status} />,
              },
              {
                key: 'variants',
                header: 'Variants / SKUs',
                render: (p) => (
                  <div>
                    <Badge variant="neutral">{p.variants.length} variant(s)</Badge>
                    {p.variants[0] && (
                      <div className="mono" style={{ fontSize: '0.75rem', marginTop: 2 }}>
                        {p.variants[0].sku}
                      </div>
                    )}
                  </div>
                ),
              },
              {
                key: 'price',
                header: 'Base Price',
                align: 'right',
                render: (p) =>
                  p.variants[0] ? (
                    <span className="num" style={{ fontWeight: 600 }}>
                      {formatMoney(p.variants[0].price.amount_minor, p.variants[0].price.currency)}
                    </span>
                  ) : (
                    '—'
                  ),
              },
              {
                key: 'inv',
                header: 'Available',
                align: 'right',
                render: (p) => {
                  const total = p.variants.reduce((acc, v) => acc + (v.available_quantity ?? 0), 0);
                  return (
                    <Badge variant={total > 0 ? 'success' : 'warning'}>{total} units</Badge>
                  );
                },
              },
            ]}
          />
        )}
      </div>
    </div>
  );
};
