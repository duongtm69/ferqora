import React, { useCallback, useEffect, useState } from 'react';
import { Check, Plus, RefreshCw, Sliders } from 'lucide-react';
import type { InventoryBalance, Product } from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { createIdempotencyKey, extractApiError, type FormattedApiError } from '../../lib/sdk';
import { formatDateTime } from '../../lib/money';
import {
  Badge,
  ErrorBanner,
  LoadingSkeleton,
  Modal,
  PageHeader,
  ResponsiveTable,
  StatusBadge,
} from '../../components/ui';

type InvTab = 'balances' | 'locations' | 'movements' | 'cycle_counts' | 'exceptions';

interface StockLocation {
  readonly id: string;
  readonly code: string;
  readonly name: string;
  readonly country_code: string;
  readonly priority: number;
  readonly active: boolean;
}

interface StockMovement {
  readonly id: string;
  readonly movement_type: string;
  readonly quantity_delta: number;
  readonly reason?: string | null;
  readonly created_at: string;
}

interface CycleCountRow {
  readonly id: string;
  readonly location_id: string;
  readonly status: string;
  readonly created_at: string;
  readonly lines?: readonly {
    readonly id: string;
    readonly balance_id: string;
    readonly variant_id: string;
    readonly expected_on_hand: number;
    readonly counted_on_hand?: number | null;
  }[];
}

export const InventoryPage: React.FC = () => {
  const { client } = useAuth();
  const { pushToast } = useToast();
  const [tab, setTab] = useState<InvTab>('balances');
  const [balances, setBalances] = useState<readonly InventoryBalance[]>([]);
  const [locations, setLocations] = useState<readonly StockLocation[]>([]);
  const [movements, setMovements] = useState<readonly StockMovement[]>([]);
  const [cycleCounts, setCycleCounts] = useState<readonly CycleCountRow[]>([]);
  const [exceptions, setExceptions] = useState<readonly Record<string, unknown>[]>([]);
  const [products, setProducts] = useState<readonly Product[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const [adjOpen, setAdjOpen] = useState(false);
  const [adjVariantId, setAdjVariantId] = useState('');
  const [adjLocationId, setAdjLocationId] = useState('');
  const [adjDelta, setAdjDelta] = useState('25');
  const [adjReason, setAdjReason] = useState('Initial warehouse receiving');

  const [locOpen, setLocOpen] = useState(false);
  const [locCode, setLocCode] = useState('');
  const [locName, setLocName] = useState('');
  const [locCountry, setLocCountry] = useState('US');

  const [ccOpen, setCcOpen] = useState(false);
  const [ccLocationId, setCcLocationId] = useState('');

  const allVariants = products.flatMap((p) =>
    p.variants.map((v) => ({ id: v.id, label: `${v.sku} — ${p.title}` }))
  );

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [balRes, locRes, movRes, ccRes, excRes, prodRes] = await Promise.all([
        client.adminListInventoryBalances({ limit: 100 }),
        client.adminListInventoryLocations(),
        client.adminListStockMovements(),
        client.adminListCycleCounts(),
        client.adminListReconciliationExceptions({ limit: 50 }),
        client.adminListProducts({ limit: 50 }),
      ]);
      setBalances(balRes.items);
      const locs = (locRes.items as StockLocation[] | undefined) ?? [];
      setLocations(locs);
      setMovements((movRes.items as StockMovement[] | undefined) ?? []);
      setCycleCounts((ccRes.items as CycleCountRow[] | undefined) ?? []);
      setExceptions((excRes.items as Record<string, unknown>[] | undefined) ?? []);
      setProducts(prodRes.items);
      if (locs[0]) {
        setAdjLocationId((prev) => prev || locs[0].id);
        setCcLocationId((prev) => prev || locs[0].id);
      }
      const firstVar = prodRes.items[0]?.variants[0]?.id;
      if (firstVar) {
        setAdjVariantId((prev) => prev || firstVar);
      }
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load]);

  const onAdjust = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!adjVariantId || !adjLocationId) return;
    setError(null);
    const delta = Number.parseInt(adjDelta, 10);
    if (Number.isNaN(delta) || delta === 0) {
      setError(extractApiError(new Error('Quantity delta must be a non-zero integer')));
      return;
    }
    try {
      await client.adminAdjustInventory(createIdempotencyKey('adj'), {
        variant_id: adjVariantId,
        location_id: adjLocationId,
        quantity_delta: delta,
        reason: adjReason.trim() || 'Manual stock adjustment',
      });
      setAdjOpen(false);
      pushToast(`Inventory adjusted by ${delta > 0 ? `+${delta}` : delta} units.`, 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const onCreateLocation = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await client.adminCreateInventoryLocation(
        {
          code: locCode.trim().toLowerCase(),
          name: locName.trim(),
          country_code: locCountry.trim().toUpperCase(),
          location_type: 'warehouse',
          priority: 10,
          active: true,
        },
        createIdempotencyKey('loc')
      );
      setLocOpen(false);
      setLocCode('');
      setLocName('');
      pushToast('Inventory location created.', 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const onCreateCycleCount = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ccLocationId) return;
    setError(null);
    try {
      await client.adminCreateCycleCount(
        { location_id: ccLocationId, note: 'Scheduled admin cycle count' },
        createIdempotencyKey('cc')
      );
      setCcOpen(false);
      pushToast('Cycle count created.', 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Inventory & Stock Reconciliation"
        subtitle="Authoritative formula: available = on_hand - reserved - allocated. All changes append immutable stock movements."
        actions={
          <div className="row">
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()}>
              <RefreshCw size={14} aria-hidden="true" />
              Refresh
            </button>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => setLocOpen(true)}>
              <Plus size={14} aria-hidden="true" />
              New Location
            </button>
            <button type="button" className="btn btn-primary btn-sm" onClick={() => setAdjOpen(true)}>
              <Sliders size={14} aria-hidden="true" />
              Adjust Stock
            </button>
          </div>
        }
      />

      <div className="tabs" role="tablist" aria-label="Inventory sections">
        {(
          [
            ['balances', `Stock Balances (${balances.length})`],
            ['locations', `Locations (${locations.length})`],
            ['movements', `Movements (${movements.length})`],
            ['cycle_counts', `Cycle Counts (${cycleCounts.length})`],
            ['exceptions', `Exceptions (${exceptions.length})`],
          ] as const
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            role="tab"
            className="tab-btn"
            aria-selected={tab === key}
            onClick={() => setTab(key)}
          >
            {label}
          </button>
        ))}
      </div>

      <ErrorBanner error={error} onRetry={() => void load()} />

      <div className="card">
        {loading ? (
          <LoadingSkeleton rows={5} />
        ) : tab === 'balances' ? (
          <ResponsiveTable
            rows={balances}
            rowKey={(b) => `${b.variant_id}-${b.location_id}`}
            emptyTitle="No inventory balances yet"
            emptyDescription="Create an inventory location and record an initial stock adjustment."
            columns={[
              {
                key: 'variant',
                header: 'Variant ID',
                render: (b) => <span className="mono">{b.variant_id.slice(0, 8)}</span>,
              },
              {
                key: 'loc',
                header: 'Location',
                render: (b) => <span className="mono">{b.location_id.slice(0, 8)}</span>,
              },
              { key: 'onhand', header: 'On Hand', align: 'right', render: (b) => <span className="num">{b.on_hand}</span> },
              { key: 'res', header: 'Reserved', align: 'right', render: (b) => <span className="num">{b.reserved}</span> },
              { key: 'alloc', header: 'Allocated', align: 'right', render: (b) => <span className="num">{b.allocated}</span> },
              {
                key: 'avail',
                header: 'Available (ATS)',
                align: 'right',
                render: (b) => {
                  const avail = b.on_hand - b.reserved - b.allocated;
                  return (
                    <Badge variant={avail > 5 ? 'success' : avail > 0 ? 'warning' : 'danger'}>
                      {avail}
                    </Badge>
                  );
                },
              },
            ]}
          />
        ) : tab === 'locations' ? (
          <ResponsiveTable
            rows={locations}
            rowKey={(l) => l.id}
            emptyTitle="No inventory locations"
            emptyDescription="Add a warehouse or retail location to track stock balances."
            columns={[
              { key: 'code', header: 'Code', render: (l) => <span className="mono">{l.code}</span> },
              { key: 'name', header: 'Name', render: (l) => <strong>{l.name}</strong> },
              { key: 'country', header: 'Country', render: (l) => <span className="mono">{l.country_code}</span> },
              { key: 'prio', header: 'Priority', render: (l) => <span className="num">{l.priority}</span> },
              {
                key: 'active',
                header: 'Status',
                render: (l) => <StatusBadge status={l.active ? 'active' : 'disabled'} />,
              },
            ]}
          />
        ) : tab === 'movements' ? (
          <ResponsiveTable
            rows={movements}
            rowKey={(m) => m.id}
            emptyTitle="No stock movements recorded"
            emptyDescription="Adjustments, reservations, fulfillments, and return restocks appear in this immutable ledger."
            columns={[
              { key: 'type', header: 'Movement Type', render: (m) => <StatusBadge status={m.movement_type} /> },
              {
                key: 'delta',
                header: 'Delta',
                align: 'right',
                render: (m) => (
                  <span className="num" style={{ fontWeight: 700 }}>
                    {m.quantity_delta > 0 ? `+${m.quantity_delta}` : m.quantity_delta}
                  </span>
                ),
              },
              { key: 'reason', header: 'Reason', render: (m) => m.reason ?? '—' },
              { key: 'at', header: 'Timestamp', render: (m) => <span className="num">{formatDateTime(m.created_at)}</span> },
            ]}
          />
        ) : tab === 'cycle_counts' ? (
          <div className="stack-md">
            <div className="row" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn btn-primary btn-sm" onClick={() => setCcOpen(true)}>
                <Plus size={14} aria-hidden="true" />
                Start Cycle Count
              </button>
            </div>
            <ResponsiveTable
              rows={cycleCounts}
              rowKey={(c) => c.id}
              emptyTitle="No cycle counts"
              emptyDescription="Start a cycle count to audit physical warehouse inventory against system balances."
              columns={[
                { key: 'id', header: 'Count ID', render: (c) => <span className="mono">{c.id.slice(0, 8)}</span> },
                { key: 'status', header: 'Status', render: (c) => <StatusBadge status={c.status} /> },
                { key: 'created', header: 'Created', render: (c) => <span className="num">{formatDateTime(c.created_at)}</span> },
                {
                  key: 'act',
                  header: 'Action',
                  align: 'right',
                  render: (c) =>
                    c.status === 'submitted' ? (
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={async () => {
                          try {
                            await client.adminApproveCycleCount(c.id, {
                              approve: true,
                              note: 'Approved in Merchant Admin',
                            });
                            pushToast('Cycle count approved.', 'success');
                            await load();
                          } catch (err) {
                            setError(extractApiError(err));
                          }
                        }}
                      >
                        <Check size={14} aria-hidden="true" />
                        Approve
                      </button>
                    ) : (
                      <span className="field-hint">—</span>
                    ),
                },
              ]}
            />
          </div>
        ) : (
          <ResponsiveTable
            rows={exceptions}
            rowKey={(ex) => String(ex.id ?? Math.random())}
            emptyTitle="Zero reconciliation exceptions"
            emptyDescription="Late-payment stock shortages and inventory anomalies appear here for operator resolution."
            columns={[
              { key: 'id', header: 'Exception ID', render: (ex) => <span className="mono">{String(ex.id ?? '').slice(0, 8)}</span> },
              { key: 'type', header: 'Type', render: (ex) => <StatusBadge status={String(ex.exception_type ?? ex.status ?? 'open')} /> },
              { key: 'notes', header: 'Details', render: (ex) => <span>{String(ex.reason ?? ex.notes ?? '—')}</span> },
            ]}
          />
        )}
      </div>

      <Modal open={adjOpen} title="Adjust Stock Balance" onClose={() => setAdjOpen(false)}>
        <form className="stack-md" onSubmit={onAdjust}>
          <div className="field">
            <label className="field-label" htmlFor="adj-var">
              Product Variant
            </label>
            <select
              id="adj-var"
              className="select"
              value={adjVariantId}
              onChange={(e) => setAdjVariantId(e.target.value)}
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
            <label className="field-label" htmlFor="adj-loc">
              Location
            </label>
            <select
              id="adj-loc"
              className="select"
              value={adjLocationId}
              onChange={(e) => setAdjLocationId(e.target.value)}
              required
            >
              <option value="">Select location...</option>
              {locations.map((l) => (
                <option key={l.id} value={l.id}>
                  {l.name} ({l.code})
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label className="field-label" htmlFor="adj-delta">
              Quantity Delta (positive to receive, negative to deduct)
            </label>
            <input
              id="adj-delta"
              type="number"
              className="input mono"
              value={adjDelta}
              onChange={(e) => setAdjDelta(e.target.value)}
              required
            />
          </div>
          <div className="field">
            <label className="field-label" htmlFor="adj-reason">
              Audit Reason Code / Note
            </label>
            <input
              id="adj-reason"
              className="input"
              value={adjReason}
              onChange={(e) => setAdjReason(e.target.value)}
              required
            />
          </div>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-secondary" onClick={() => setAdjOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={!adjVariantId || !adjLocationId}>
              Apply Stock Adjustment
            </button>
          </div>
        </form>
      </Modal>

      <Modal open={locOpen} title="Create Inventory Location" onClose={() => setLocOpen(false)}>
        <form className="stack-md" onSubmit={onCreateLocation}>
          <div className="field">
            <label className="field-label" htmlFor="loc-code">
              Location Code
            </label>
            <input
              id="loc-code"
              className="input mono"
              value={locCode}
              onChange={(e) => setLocCode(e.target.value)}
              placeholder="wh-us-east"
              required
            />
          </div>
          <div className="field">
            <label className="field-label" htmlFor="loc-name">
              Location Name
            </label>
            <input
              id="loc-name"
              className="input"
              value={locName}
              onChange={(e) => setLocName(e.target.value)}
              placeholder="East Coast Warehouse"
              required
            />
          </div>
          <div className="field">
            <label className="field-label" htmlFor="loc-country">
              Country Code (ISO-2)
            </label>
            <input
              id="loc-country"
              className="input mono"
              maxLength={2}
              value={locCountry}
              onChange={(e) => setLocCountry(e.target.value)}
              required
            />
          </div>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-secondary" onClick={() => setLocOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary">
              Create Location
            </button>
          </div>
        </form>
      </Modal>

      <Modal open={ccOpen} title="Start Cycle Count" onClose={() => setCcOpen(false)}>
        <form className="stack-md" onSubmit={onCreateCycleCount}>
          <div className="field">
            <label className="field-label" htmlFor="cc-loc">
              Warehouse Location
            </label>
            <select
              id="cc-loc"
              className="select"
              value={ccLocationId}
              onChange={(e) => setCcLocationId(e.target.value)}
              required
            >
              {locations.map((l) => (
                <option key={l.id} value={l.id}>
                  {l.name} ({l.code})
                </option>
              ))}
            </select>
          </div>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-secondary" onClick={() => setCcOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={!ccLocationId}>
              Create Cycle Count
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
