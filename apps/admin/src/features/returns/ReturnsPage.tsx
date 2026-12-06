import React, { useCallback, useEffect, useState } from 'react';
import { ClipboardCheck, Plus, RefreshCw } from 'lucide-react';
import type { Order } from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { createIdempotencyKey, extractApiError, type FormattedApiError } from '../../lib/sdk';
import { formatDateTime } from '../../lib/money';
import {
  ErrorBanner,
  LoadingSkeleton,
  Modal,
  PageHeader,
  ResponsiveTable,
  StatusBadge,
} from '../../components/ui';

interface ReturnRow {
  readonly id: string;
  readonly order_id: string;
  readonly status: string;
  readonly version?: number;
  readonly reason?: string | null;
  readonly created_at: string;
  readonly lines?: readonly {
    readonly id: string;
    readonly order_line_id: string;
    readonly quantity: number;
    readonly disposition?: string | null;
  }[];
}

export const ReturnsPage: React.FC = () => {
  const { client } = useAuth();
  const { pushToast } = useToast();
  const [items, setItems] = useState<readonly ReturnRow[]>([]);
  const [orders, setOrders] = useState<readonly Order[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const [createOpen, setCreateOpen] = useState(false);
  const [orderId, setOrderId] = useState('');
  const [reason, setReason] = useState('Size exchange / customer return');

  const [inspectTarget, setInspectTarget] = useState<ReturnRow | null>(null);
  const [inspectLineId, setInspectLineId] = useState('');
  const [condition, setCondition] = useState('unopened');
  const [disposition, setDisposition] = useState('restock');

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [rRes, oRes] = await Promise.all([
        client.adminListReturns(),
        client.adminListOrders({ limit: 50 }),
      ]);
      setItems((rRes.items as ReturnRow[] | undefined) ?? []);
      setOrders(oRes.items);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load]);

  const onCreateReturn = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!orderId) return;
    setError(null);
    try {
      const detail = await client.adminGetOrder(orderId);
      const firstLine = detail.lines?.[0];
      if (!firstLine) throw new Error('Selected order has no line items');
      await client.adminCreateReturnRequest(
        {
          order_id: orderId,
          reason: reason.trim(),
          lines: [{ order_line_id: firstLine.id, quantity: 1 }],
        },
        createIdempotencyKey('rma')
      );
      setCreateOpen(false);
      pushToast('Return request created (awaiting approval & physical inspection).', 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const transitionReturn = async (r: ReturnRow, nextStatus: string) => {
    setError(null);
    try {
      await client.adminUpdateReturn(r.id, {
        status: nextStatus,
        expected_version: r.version ?? 1,
      });
      pushToast(`Return transitioned to "${nextStatus}".`, 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const onInspect = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!inspectTarget || !inspectLineId) return;
    setError(null);
    try {
      await client.adminInspectReturnLine(inspectTarget.id, {
        return_line_id: inspectLineId,
        item_condition: condition,
        disposition,
        execute_restock: disposition === 'restock',
      });
      setInspectTarget(null);
      pushToast(`Return line inspected (${disposition}).`, 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Returns & Inspection (RMA)"
        subtitle="Enforces backend return state machine: items are never automatically restocked before receipt and inspection."
        actions={
          <div className="row">
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()}>
              <RefreshCw size={14} aria-hidden="true" />
              Refresh
            </button>
            <button type="button" className="btn btn-primary btn-sm" onClick={() => setCreateOpen(true)}>
              <Plus size={14} aria-hidden="true" />
              New Return Request
            </button>
          </div>
        }
      />

      <ErrorBanner error={error} onRetry={() => void load()} />

      <div className="card">
        {loading ? (
          <LoadingSkeleton rows={4} />
        ) : (
          <ResponsiveTable
            rows={items}
            rowKey={(r) => r.id}
            emptyTitle="No return requests"
            emptyDescription="Create an RMA request to track customer returns, warehouse inspection, and restock disposition."
            columns={[
              { key: 'id', header: 'RMA ID', render: (r) => <span className="mono">{r.id.slice(0, 8)}</span> },
              { key: 'ord', header: 'Order', render: (r) => <span className="mono">{r.order_id.slice(0, 8)}</span> },
              { key: 'status', header: 'Status', render: (r) => <StatusBadge status={r.status} /> },
              { key: 'reason', header: 'Reason', render: (r) => r.reason ?? '—' },
              { key: 'at', header: 'Created', render: (r) => <span className="num">{formatDateTime(r.created_at)}</span> },
              {
                key: 'act',
                header: 'Workflow',
                align: 'right',
                render: (r) => (
                  <div className="row" style={{ justifyContent: 'flex-end' }}>
                    {r.status === 'requested' && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => void transitionReturn(r, 'approved')}
                      >
                        Approve
                      </button>
                    )}
                    {r.status === 'approved' && (
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() => void transitionReturn(r, 'received')}
                      >
                        Mark Received
                      </button>
                    )}
                    {r.status === 'received' && (
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={async () => {
                          try {
                            const detail = (await client.adminGetReturn(r.id)) as unknown as ReturnRow;
                            setInspectTarget(detail);
                            setInspectLineId(detail.lines?.[0]?.id ?? '');
                          } catch (err) {
                            setError(extractApiError(err));
                          }
                        }}
                      >
                        <ClipboardCheck size={14} aria-hidden="true" />
                        Inspect
                      </button>
                    )}
                  </div>
                ),
              },
            ]}
          />
        )}
      </div>

      <Modal open={createOpen} title="Create Return Request (RMA)" onClose={() => setCreateOpen(false)}>
        <form className="stack-md" onSubmit={onCreateReturn}>
          <div className="field">
            <label className="field-label" htmlFor="rma-order">
              Order
            </label>
            <select
              id="rma-order"
              className="select"
              value={orderId}
              onChange={(e) => setOrderId(e.target.value)}
              required
            >
              <option value="">Select order...</option>
              {orders.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.order_number} ({o.fulfillment_status})
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label className="field-label" htmlFor="rma-reason">
              Return Reason
            </label>
            <input
              id="rma-reason"
              className="input"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              required
            />
          </div>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-secondary" onClick={() => setCreateOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={!orderId}>
              Create RMA
            </button>
          </div>
        </form>
      </Modal>

      <Modal open={Boolean(inspectTarget)} title="Inspect Returned Item" onClose={() => setInspectTarget(null)}>
        <form className="stack-md" onSubmit={onInspect}>
          <div className="field">
            <label className="field-label" htmlFor="ins-cond">
              Item Condition
            </label>
            <select
              id="ins-cond"
              className="select"
              value={condition}
              onChange={(e) => setCondition(e.target.value)}
            >
              <option value="unopened">Unopened</option>
              <option value="like_new">Like New</option>
              <option value="opened">Opened</option>
              <option value="damaged">Damaged</option>
              <option value="defective">Defective</option>
            </select>
          </div>
          <div className="field">
            <label className="field-label" htmlFor="ins-disp">
              Inventory Disposition
            </label>
            <select
              id="ins-disp"
              className="select"
              value={disposition}
              onChange={(e) => setDisposition(e.target.value)}
            >
              <option value="restock">Restock (Credit Inventory)</option>
              <option value="quarantine">Quarantine</option>
              <option value="damaged">Damaged (No Restock)</option>
              <option value="scrap">Scrap</option>
            </select>
          </div>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-secondary" onClick={() => setInspectTarget(null)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={!inspectLineId}>
              Record Inspection
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
