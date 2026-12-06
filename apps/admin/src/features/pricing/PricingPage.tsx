import React, { useCallback, useEffect, useState } from 'react';
import { Calculator, Plus } from 'lucide-react';
import type { Product } from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { createIdempotencyKey, extractApiError, type FormattedApiError } from '../../lib/sdk';
import { formatMoney, parseMoneyToMinor } from '../../lib/money';
import {
  Badge,
  ErrorBanner,
  LoadingSkeleton,
  Modal,
  PageHeader,
  ResponsiveTable,
} from '../../components/ui';

interface PriceListRow {
  readonly id: string;
  readonly code: string;
  readonly name: string;
  readonly priority: number;
  readonly is_default: boolean;
  readonly active: boolean;
}

interface PriceEntryRow {
  readonly id: string;
  readonly variant_id: string;
  readonly currency: string;
  readonly amount?: { readonly amount_minor: number; readonly currency: string };
  readonly amount_minor?: number;
  readonly compare_at?: { readonly amount_minor: number; readonly currency: string } | null;
  readonly min_quantity: number;
}

export const PricingPage: React.FC = () => {
  const { client, user } = useAuth();
  const { pushToast } = useToast();
  const currency = user?.store_currency ?? 'USD';

  const [lists, setLists] = useState<readonly PriceListRow[]>([]);
  const [selectedListId, setSelectedListId] = useState<string>('');
  const [entries, setEntries] = useState<readonly PriceEntryRow[]>([]);
  const [products, setProducts] = useState<readonly Product[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const [createListOpen, setCreateListOpen] = useState(false);
  const [listCode, setListCode] = useState('');
  const [listName, setListName] = useState('');
  const [listPriority, setListPriority] = useState('10');

  const [variantId, setVariantId] = useState('');
  const [amountInput, setAmountInput] = useState('99.00');
  const [compareInput, setCompareInput] = useState('');
  const [minQty, setMinQty] = useState('1');

  const [previewVariantId, setPreviewVariantId] = useState('');
  const [previewQty, setPreviewQty] = useState('1');
  const [previewResult, setPreviewResult] = useState<Record<string, unknown> | null>(null);

  const allVariants = products.flatMap((p) =>
    p.variants.map((v) => ({ id: v.id, label: `${v.sku} — ${p.title} (${v.title})` }))
  );

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [plRes, prodRes] = await Promise.all([
        client.adminListPriceLists(),
        client.adminListProducts({ limit: 50 }),
      ]);
      const plItems = (plRes.items as PriceListRow[] | undefined) ?? [];
      setLists(plItems);
      setProducts(prodRes.items);
      if (plItems.length > 0) {
        setSelectedListId((prev) => prev || plItems[0].id);
      }
      const firstVariant = prodRes.items[0]?.variants[0]?.id;
      if (firstVariant) {
        setVariantId((prev) => prev || firstVariant);
        setPreviewVariantId((prev) => prev || firstVariant);
      }
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client]);

  const loadEntries = useCallback(async () => {
    if (!selectedListId) {
      setEntries([]);
      return;
    }
    try {
      const res = await client.adminListPricesForList(selectedListId);
      setEntries((res.items as PriceEntryRow[] | undefined) ?? []);
    } catch (err) {
      setError(extractApiError(err));
    }
  }, [client, selectedListId]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    void loadEntries();
  }, [loadEntries]);

  const onCreateList = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const created = await client.adminCreatePriceList(createIdempotencyKey('pl'), {
        code: listCode.trim().toLowerCase(),
        name: listName.trim(),
        priority: Number.parseInt(listPriority || '0', 10) || 0,
        active: true,
      });
      setCreateListOpen(false);
      setListCode('');
      setListName('');
      pushToast('Price list created.', 'success');
      if (typeof created.id === 'string') setSelectedListId(created.id);
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const onUpsertPrice = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedListId || !variantId) return;
    setError(null);
    const amountMinor = parseMoneyToMinor(amountInput, currency);
    if (amountMinor === null) {
      setError(extractApiError(new Error('Invalid price amount')));
      return;
    }
    const compareMinor = compareInput.trim()
      ? parseMoneyToMinor(compareInput, currency)
      : null;
    try {
      await client.adminUpsertPriceEntry(selectedListId, createIdempotencyKey('pe'), {
        variant_id: variantId,
        currency,
        amount_minor: amountMinor,
        compare_at_amount_minor: compareMinor,
        min_quantity: Math.max(1, Number.parseInt(minQty || '1', 10) || 1),
      });
      pushToast('Variant price saved to price list.', 'success');
      await loadEntries();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const onPreview = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!previewVariantId) return;
    setError(null);
    try {
      const res = await client.adminPreviewPricing({
        variant_id: previewVariantId,
        currency,
        quantity: Math.max(1, Number.parseInt(previewQty || '1', 10) || 1),
      });
      setPreviewResult(res);
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Pricing & Price Lists"
        subtitle="Manage multi-currency price lists, priority rules, quantity tiers, and server-authoritative pricing previews."
        actions={
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => setCreateListOpen(true)}
          >
            <Plus size={14} aria-hidden="true" />
            New Price List
          </button>
        }
      />

      <ErrorBanner error={error} onRetry={() => void load()} />

      {loading ? (
        <LoadingSkeleton rows={5} />
      ) : (
        <div className="grid-main-aside">
          <div className="stack-md">
            <div className="card">
              <h2 className="card-title" style={{ marginBottom: 12 }}>
                Price Lists
              </h2>
              <ResponsiveTable
                rows={lists}
                rowKey={(l) => l.id}
                emptyTitle="No price lists configured"
                emptyDescription="Create a price list to manage channel, VIP, or tiered variant prices."
                columns={[
                  {
                    key: 'name',
                    header: 'Name',
                    render: (l) => (
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        style={{
                          fontWeight: selectedListId === l.id ? 700 : 500,
                          color:
                            selectedListId === l.id ? 'var(--brand-primary)' : 'var(--text-primary)',
                        }}
                        onClick={() => setSelectedListId(l.id)}
                      >
                        {l.name}
                      </button>
                    ),
                  },
                  { key: 'code', header: 'Code', render: (l) => <span className="mono">{l.code}</span> },
                  { key: 'prio', header: 'Priority', render: (l) => <span className="num">{l.priority}</span> },
                  {
                    key: 'state',
                    header: 'Status',
                    render: (l) => (
                      <Badge variant={l.active ? 'success' : 'neutral'}>
                        {l.is_default ? 'Default' : l.active ? 'Active' : 'Inactive'}
                      </Badge>
                    ),
                  },
                ]}
              />
            </div>

            {selectedListId && (
              <div className="card stack-md">
                <h2 className="card-title">Assign Variant Price</h2>
                <form className="grid-2" onSubmit={onUpsertPrice}>
                  <div className="field">
                    <label className="field-label" htmlFor="pl-variant">
                      Variant
                    </label>
                    <select
                      id="pl-variant"
                      className="select"
                      value={variantId}
                      onChange={(e) => setVariantId(e.target.value)}
                      required
                    >
                      <option value="">Select variant...</option>
                      {allVariants.map((v) => (
                        <option key={v.id} value={v.id}>
                          {v.label}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="field">
                    <label className="field-label" htmlFor="pl-amt">
                      Price ({currency})
                    </label>
                    <input
                      id="pl-amt"
                      className="input mono"
                      value={amountInput}
                      onChange={(e) => setAmountInput(e.target.value)}
                      required
                    />
                  </div>
                  <div className="field">
                    <label className="field-label" htmlFor="pl-compare">
                      Compare-At Price (optional)
                    </label>
                    <input
                      id="pl-compare"
                      className="input mono"
                      value={compareInput}
                      onChange={(e) => setCompareInput(e.target.value)}
                      placeholder="129.00"
                    />
                  </div>
                  <div className="field">
                    <label className="field-label" htmlFor="pl-qty">
                      Min Quantity Tier
                    </label>
                    <input
                      id="pl-qty"
                      type="number"
                      min={1}
                      className="input mono"
                      value={minQty}
                      onChange={(e) => setMinQty(e.target.value)}
                    />
                  </div>
                  <div style={{ gridColumn: '1 / -1' }}>
                    <button type="submit" className="btn btn-primary btn-sm" disabled={!variantId}>
                      Save Price Entry
                    </button>
                  </div>
                </form>

                <ResponsiveTable
                  rows={entries}
                  rowKey={(e) => e.id}
                  emptyTitle="No price entries in this list"
                  emptyDescription="Assign a variant price above."
                  columns={[
                    {
                      key: 'variant',
                      header: 'Variant ID',
                      render: (e) => <span className="mono">{e.variant_id.slice(0, 8)}</span>,
                    },
                    {
                      key: 'qty',
                      header: 'Min Qty',
                      render: (e) => <span className="num">{e.min_quantity}+</span>,
                    },
                    {
                      key: 'price',
                      header: 'Price',
                      align: 'right',
                      render: (e) => {
                        const minor = e.amount?.amount_minor ?? e.amount_minor ?? 0;
                        const cur = e.amount?.currency ?? e.currency ?? currency;
                        return (
                          <span className="num" style={{ fontWeight: 700 }}>
                            {formatMoney(minor, cur)}
                          </span>
                        );
                      },
                    },
                  ]}
                />
              </div>
            )}
          </div>

          <aside className="card stack-md">
            <h2 className="card-title">Live Backend Pricing Preview</h2>
            <p className="field-hint">
              Evaluates active price lists, priority, and quantity tiers on the Rust server.
            </p>
            <form className="stack-sm" onSubmit={onPreview}>
              <div className="field">
                <label className="field-label" htmlFor="prev-var">
                  Variant
                </label>
                <select
                  id="prev-var"
                  className="select"
                  value={previewVariantId}
                  onChange={(e) => setPreviewVariantId(e.target.value)}
                  required
                >
                  <option value="">Select variant...</option>
                  {allVariants.map((v) => (
                    <option key={v.id} value={v.id}>
                      {v.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label className="field-label" htmlFor="prev-qty">
                  Quantity
                </label>
                <input
                  id="prev-qty"
                  type="number"
                  min={1}
                  className="input mono"
                  value={previewQty}
                  onChange={(e) => setPreviewQty(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-secondary btn-sm" disabled={!previewVariantId}>
                <Calculator size={14} aria-hidden="true" />
                Evaluate Price
              </button>
            </form>
            {previewResult && (
              <pre
                className="mono"
                style={{
                  background: 'var(--bg-canvas)',
                  padding: 12,
                  borderRadius: 'var(--radius-sm)',
                  fontSize: '0.78rem',
                  overflowX: 'auto',
                }}
              >
                {JSON.stringify(previewResult, null, 2)}
              </pre>
            )}
          </aside>
        </div>
      )}

      <Modal open={createListOpen} title="Create Price List" onClose={() => setCreateListOpen(false)}>
        <form className="stack-md" onSubmit={onCreateList}>
          <div className="field">
            <label className="field-label" htmlFor="new-pl-name">
              Price List Name
            </label>
            <input
              id="new-pl-name"
              className="input"
              value={listName}
              onChange={(e) => setListName(e.target.value)}
              placeholder="VIP Autumn Pricing"
              required
            />
          </div>
          <div className="field">
            <label className="field-label" htmlFor="new-pl-code">
              Code
            </label>
            <input
              id="new-pl-code"
              className="input mono"
              value={listCode}
              onChange={(e) => setListCode(e.target.value)}
              placeholder="vip-autumn"
              required
            />
          </div>
          <div className="field">
            <label className="field-label" htmlFor="new-pl-prio">
              Priority (Higher wins)
            </label>
            <input
              id="new-pl-prio"
              type="number"
              className="input mono"
              value={listPriority}
              onChange={(e) => setListPriority(e.target.value)}
            />
          </div>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setCreateListOpen(false)}
            >
              Cancel
            </button>
            <button type="submit" className="btn btn-primary">
              Create Price List
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
