import React, { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, CheckCircle2, CreditCard, RotateCcw, XCircle } from 'lucide-react';
import type { Order, Refund } from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { createIdempotencyKey, extractApiError, type FormattedApiError } from '../../lib/sdk';
import { formatDateTime, formatMinorInputValue, formatMoney, parseMoneyToMinor } from '../../lib/money';
import { hasPermission } from '../../lib/permissions';
import {
  Badge,
  ErrorBanner,
  LoadingSkeleton,
  Modal,
  PageHeader,
  ResponsiveTable,
  StatusBadge,
} from '../../components/ui';

type EnrichedOrder = Order & {
  readonly payment_intent_id?: string | null;
  readonly payment_provider?: string | null;
  readonly captured_amount_minor?: number | null;
  readonly refunded_total_minor?: number | null;
  readonly refunds?: readonly Refund[];
};

export const OrderDetailPage: React.FC = () => {
  const { orderId } = useParams<{ orderId: string }>();
  const { client, user, ensureStepUp } = useAuth();
  const { pushToast } = useToast();

  const [order, setOrder] = useState<EnrichedOrder | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const [manualPayOpen, setManualPayOpen] = useState(false);
  const [evidenceRef, setEvidenceRef] = useState('');
  const [payNote, setPayNote] = useState('');

  const [refundOpen, setRefundOpen] = useState(false);
  const [refundInput, setRefundInput] = useState('');
  const [refundReason, setRefundReason] = useState('');
  const [refundIdemKey, setRefundIdemKey] = useState(() => createIdempotencyKey('ref'));
  const [lastRefund, setLastRefund] = useState<Refund | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const [cancelOpen, setCancelOpen] = useState(false);
  const [cancelReason, setCancelReason] = useState('');

  const canRefund = hasPermission(user?.permissions, 'refunds.approve');
  const canConfirmPay = hasPermission(user?.permissions, 'payments.manage');
  const canWriteOrders = hasPermission(user?.permissions, 'orders.write');

  const load = useCallback(async () => {
    if (!orderId) return;
    setLoading(true);
    setError(null);
    try {
      const o = (await client.adminGetOrder(orderId)) as EnrichedOrder;
      setOrder(o);
      if (o.refunds && o.refunds.length > 0) {
        setLastRefund(o.refunds[0]);
      }
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client, orderId]);

  useEffect(() => {
    void load();
  }, [load]);

  const onManualConfirm = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!order) return;
    const ok = await ensureStepUp('manual payment confirmation');
    if (!ok) return;
    setSubmitting(true);
    setError(null);
    try {
      await client.adminConfirmManualPayment(order.id, createIdempotencyKey('mpay'), 'true', {
        ...(order.payment_intent_id ? { payment_intent_id: order.payment_intent_id } : {}),
        amount: order.total,
        evidence_reference: evidenceRef.trim(),
        note: payNote.trim() || undefined,
      });
      setManualPayOpen(false);
      setEvidenceRef('');
      setPayNote('');
      pushToast('Manual payment confirmed and order updated.', 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setSubmitting(false);
    }
  };

  const onCreateRefund = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!order) return;
    const minor = parseMoneyToMinor(refundInput, order.total.currency);
    if (minor === null || minor <= 0) {
      setError(extractApiError(new Error('Refund amount must be positive')));
      return;
    }
    const paymentIntentId = order.payment_intent_id;
    if (!paymentIntentId) {
      setError(extractApiError(new Error('No captured payment intent found for this order')));
      return;
    }
    const ok = await ensureStepUp(`initiating refund on ${order.order_number}`);
    if (!ok) return;
    setSubmitting(true);
    setError(null);
    try {
      const created = await client.adminCreateRefund(order.id, refundIdemKey, 'true', {
        payment_intent_id: paymentIntentId,
        amount: { amount_minor: minor, currency: order.total.currency },
        reason: refundReason.trim() || 'Merchant-initiated refund',
      });
      setLastRefund(created);
      setRefundOpen(false);
      setRefundReason('');
      setRefundIdemKey(createIdempotencyKey('ref'));
      // NEVER claim "Refund successful" on HTTP 202 — show exact durable backend status!
      pushToast(
        `Refund request recorded with status "${created.status}". Awaiting provider reconciliation.`,
        'default'
      );
      await load();
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setSubmitting(false);
    }
  };

  const onReconcileRefund = async (refundId: string, succeeded: boolean) => {
    setError(null);
    try {
      const reconciled = await client.adminReconcileRefundOutcome(
        refundId,
        createIdempotencyKey('rec'),
        {
          succeeded,
          provider_refund_ref: succeeded ? `re_manual_${Date.now()}` : null,
          failure_reason: succeeded ? null : 'Provider declined refund',
        }
      );
      setLastRefund(reconciled);
      pushToast(`Refund reconciled as "${reconciled.status}".`, succeeded ? 'success' : 'danger');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const onCancelOrder = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!order) return;
    setSubmitting(true);
    setError(null);
    try {
      await client.adminCancelOrder(
        order.id,
        createIdempotencyKey('can'),
        cancelReason.trim() || 'Cancelled by merchant'
      );
      setCancelOpen(false);
      setCancelReason('');
      pushToast(`Order ${order.order_number} cancelled.`, 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setSubmitting(false);
    }
  };

  const refundableMinor = order
    ? Math.max(
        0,
        (order.captured_amount_minor ?? order.total.amount_minor) -
          (order.refunded_total_minor ?? 0)
      )
    : 0;

  return (
    <div className="stack-lg">
      <PageHeader
        title={order ? `Order ${order.order_number}` : 'Order Details'}
        subtitle={
          order
            ? `Placed ${formatDateTime(order.placed_at)} • Customer: ${order.customer_email ?? 'Guest'}`
            : 'Immutable purchase-time snapshot'
        }
        actions={
          <div className="row">
            <Link to="/orders" className="btn btn-secondary btn-sm">
              <ArrowLeft size={14} aria-hidden="true" />
              Orders
            </Link>
            {order && canConfirmPay && order.payment_status === 'pending' && (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => setManualPayOpen(true)}
              >
                <CreditCard size={14} aria-hidden="true" />
                Confirm Manual Payment
              </button>
            )}
            {order &&
              canRefund &&
              ['paid', 'partially_refunded'].includes(order.payment_status) && (
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => {
                    setRefundInput(formatMinorInputValue(refundableMinor, order.total.currency));
                    setRefundIdemKey(createIdempotencyKey('ref'));
                    setRefundOpen(true);
                  }}
                >
                  <RotateCcw size={14} aria-hidden="true" />
                  Issue Refund
                </button>
              )}
            {order && canWriteOrders && order.order_status !== 'cancelled' && (
              <button
                type="button"
                className="btn btn-danger btn-sm"
                onClick={() => setCancelOpen(true)}
              >
                <XCircle size={14} aria-hidden="true" />
                Cancel Order
              </button>
            )}
          </div>
        }
      />

      <ErrorBanner error={error} onRetry={() => void load()} />

      {loading && !order ? (
        <LoadingSkeleton rows={6} />
      ) : order ? (
        <>
          <div className="card row" aria-label="Orthogonal order state summary">
            <span>
              Order: <StatusBadge status={order.order_status} />
            </span>
            <span>
              Payment: <StatusBadge status={order.payment_status} />
            </span>
            <span>
              Fulfillment: <StatusBadge status={order.fulfillment_status} />
            </span>
            <span>
              Return: <StatusBadge status={order.return_status} />
            </span>
          </div>

          {lastRefund && (
            <div className="banner banner-warning" role="status">
              <div className="stack-sm">
                <div>
                  <strong>Durable Refund #{lastRefund.id.slice(0, 8)}</strong> — Backend status:{' '}
                  <StatusBadge status={lastRefund.status} /> (
                  <span className="num">
                    {formatMoney(lastRefund.amount.amount_minor, lastRefund.amount.currency)}
                  </span>
                  )
                </div>
                <div style={{ fontSize: '0.82rem' }}>
                  Refunds transition asynchronously from <code>requested</code>/<code>processing</code>{' '}
                  to <code>succeeded</code> or <code>failed</code> only after authoritative provider
                  reconciliation.
                </div>
              </div>
              {['requested', 'processing', 'pending'].includes(lastRefund.status) && (
                <div className="row">
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => void onReconcileRefund(lastRefund.id, true)}
                  >
                    <CheckCircle2 size={14} aria-hidden="true" />
                    Reconcile Succeeded
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => void onReconcileRefund(lastRefund.id, false)}
                  >
                    Reconcile Failed
                  </button>
                </div>
              )}
            </div>
          )}

          <div className="grid-main-aside">
            <section className="card stack-md">
              <h2 className="card-title">Immutable Order Lines</h2>
              <ResponsiveTable
                rows={order.lines ?? []}
                rowKey={(l) => l.id}
                emptyTitle="No line items recorded"
                emptyDescription="Line items are stored immutably at checkout confirmation."
                columns={[
                  {
                    key: 'sku',
                    header: 'SKU',
                    render: (l) => <span className="mono">{l.sku_snapshot}</span>,
                  },
                  { key: 'title', header: 'Product', render: (l) => <span>{l.name_snapshot}</span> },
                  {
                    key: 'qty',
                    header: 'Qty',
                    align: 'right',
                    render: (l) => <span className="num">{l.quantity}</span>,
                  },
                  {
                    key: 'unit',
                    header: 'Unit Price',
                    align: 'right',
                    render: (l) => (
                      <span className="num">
                        {formatMoney(l.unit_amount.amount_minor, l.unit_amount.currency)}
                      </span>
                    ),
                  },
                  {
                    key: 'total',
                    header: 'Line Total',
                    align: 'right',
                    render: (l) => (
                      <span className="num" style={{ fontWeight: 700 }}>
                        {formatMoney(l.total_amount.amount_minor, l.total_amount.currency)}
                      </span>
                    ),
                  },
                ]}
              />
            </section>

            <aside className="card stack-sm">
              <h2 className="card-title" style={{ marginBottom: 8 }}>
                Financial Ledger ({order.total.currency})
              </h2>
              <div className="row-between">
                <span>Subtotal</span>
                <span className="num">
                  {formatMoney(order.subtotal.amount_minor, order.subtotal.currency)}
                </span>
              </div>
              <div className="row-between">
                <span>Discounts</span>
                <span className="num">
                  -{formatMoney(order.discount_total.amount_minor, order.discount_total.currency)}
                </span>
              </div>
              <div className="row-between">
                <span>Shipping</span>
                <span className="num">
                  {formatMoney(order.shipping_total.amount_minor, order.shipping_total.currency)}
                </span>
              </div>
              <div className="row-between">
                <span>Tax</span>
                <span className="num">
                  {formatMoney(order.tax_total.amount_minor, order.tax_total.currency)}
                </span>
              </div>
              <hr style={{ border: 'none', borderTop: '1px solid var(--border-subtle)', margin: '8px 0' }} />
              <div className="row-between" style={{ fontWeight: 700, fontSize: '1.05rem' }}>
                <span>Order Total</span>
                <span className="num">
                  {formatMoney(order.total.amount_minor, order.total.currency)}
                </span>
              </div>
              <div style={{ marginTop: 12 }}>
                <Badge variant="neutral">Server-Authoritative Snapshot</Badge>
              </div>
            </aside>
          </div>
        </>
      ) : null}

      <Modal open={manualPayOpen} title="Confirm Manual / Bank Transfer Payment" onClose={() => setManualPayOpen(false)}>
        <form className="stack-md" onSubmit={onManualConfirm}>
          <div className="field">
            <label className="field-label" htmlFor="mp-ref">
              Payment Evidence Reference
            </label>
            <input
              id="mp-ref"
              className="input mono"
              value={evidenceRef}
              onChange={(e) => setEvidenceRef(e.target.value)}
              placeholder="WIRE-2026-00491"
              required
            />
          </div>
          <div className="field">
            <label className="field-label" htmlFor="mp-note">
              Operator Note
            </label>
            <input
              id="mp-note"
              className="input"
              value={payNote}
              onChange={(e) => setPayNote(e.target.value)}
              placeholder="Verified bank statement receipt"
            />
          </div>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-secondary" onClick={() => setManualPayOpen(false)}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              {submitting ? 'Confirming...' : 'Confirm Payment (Step-Up MFA)'}
            </button>
          </div>
        </form>
      </Modal>

      <Modal open={refundOpen} title="Initiate Bounded Refund" onClose={() => setRefundOpen(false)}>
        {order && (
          <form className="stack-md" onSubmit={onCreateRefund}>
            <div className="banner banner-warning">
              <div>
                <strong>Asynchronous Provider Processing:</strong> Submitting this form creates a
                durable refund record (<code>HTTP 202</code>) bound to an idempotency key. External
                provider settlement is asynchronous; funds are only final once the backend status
                reconciles to <code>succeeded</code>.
              </div>
            </div>
            <div className="row-between">
              <span>Order Total / Maximum Ceiling</span>
              <strong className="num">
                {formatMoney(order.total.amount_minor, order.total.currency)}
              </strong>
            </div>
            <div className="row-between">
              <span>Idempotency Key</span>
              <code className="mono">{refundIdemKey}</code>
            </div>
            <div className="field">
              <label className="field-label" htmlFor="ref-amt">
                Refund Amount ({order.total.currency})
              </label>
              <input
                id="ref-amt"
                className="input mono"
                value={refundInput}
                onChange={(e) => setRefundInput(e.target.value)}
                required
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="ref-reason">
                Reason
              </label>
              <input
                id="ref-reason"
                className="input"
                value={refundReason}
                onChange={(e) => setRefundReason(e.target.value)}
                placeholder="Customer requested partial refund"
                required
              />
            </div>
            <div className="row" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn btn-secondary" onClick={() => setRefundOpen(false)}>
                Cancel
              </button>
              <button type="submit" className="btn btn-danger" disabled={submitting}>
                {submitting ? 'Submitting...' : 'Submit Refund Request'}
              </button>
            </div>
          </form>
        )}
      </Modal>

      <Modal open={cancelOpen} title="Cancel Order" onClose={() => setCancelOpen(false)}>
        <form className="stack-md" onSubmit={onCancelOrder}>
          <div className="field">
            <label className="field-label" htmlFor="cancel-reason">
              Cancellation Reason
            </label>
            <input
              id="cancel-reason"
              className="input"
              value={cancelReason}
              onChange={(e) => setCancelReason(e.target.value)}
              placeholder="Customer requested cancellation before shipment"
              required
            />
          </div>
          <div className="row" style={{ justifyContent: 'flex-end' }}>
            <button type="button" className="btn btn-secondary" onClick={() => setCancelOpen(false)}>
              Keep Order
            </button>
            <button type="submit" className="btn btn-danger" disabled={submitting}>
              Confirm Cancellation
            </button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
