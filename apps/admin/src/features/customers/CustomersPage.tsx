import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Eye, ShieldAlert, UserX } from 'lucide-react';
import type { AdminCustomerDetailResponse, AdminCustomerListItem } from '@ferqora/sdk';
import { useAuth } from '../auth/AuthContext';
import { useToast } from '../../components/ToastContext';
import { createIdempotencyKey, extractApiError, type FormattedApiError } from '../../lib/sdk';
import { formatDateTime, formatMoney } from '../../lib/money';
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

export const CustomersPage: React.FC = () => {
  const { client, user, ensureStepUp } = useAuth();
  const { pushToast } = useToast();
  const canManage = hasPermission(user?.permissions, 'customers.manage');

  const [items, setItems] = useState<readonly AdminCustomerListItem[]>([]);
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const [detail, setDetail] = useState<AdminCustomerDetailResponse | null>(null);
  const [confirmAnon, setConfirmAnon] = useState<AdminCustomerDetailResponse | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await client.adminListCustomers({
        limit: 50,
        ...(search.trim() ? { search: search.trim() } : {}),
      });
      setItems(res.items);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client, search]);

  useEffect(() => {
    void load();
  }, [load]);

  const openDetail = async (id: string) => {
    setError(null);
    try {
      const d = await client.adminGetCustomer(id);
      setDetail(d);
    } catch (err) {
      setError(extractApiError(err));
    }
  };

  const onAnonymize = async () => {
    if (!confirmAnon) return;
    const ok = await ensureStepUp(`irreversibly anonymizing customer ${confirmAnon.id}`);
    if (!ok) return;
    setSubmitting(true);
    setError(null);
    try {
      await client.adminAnonymizeCustomer(confirmAnon.id, createIdempotencyKey('gdpr'));
      setConfirmAnon(null);
      setDetail(null);
      pushToast('Customer PII anonymized. Immutable accounting totals preserved.', 'success');
      await load();
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="stack-lg">
      <PageHeader
        title="Customers & Privacy"
        subtitle="Minimal-PII directory with authorized profile inspection and GDPR anonymization workflows."
      />

      <div className="card">
        <div className="row" style={{ marginBottom: 16 }}>
          <div className="field" style={{ flex: 1, maxWidth: 380 }}>
            <label className="sr-only" htmlFor="cust-search">
              Search customers
            </label>
            <input
              id="cust-search"
              className="input"
              placeholder="Search customers by name or email..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
        </div>

        <ErrorBanner error={error} onRetry={() => void load()} />

        {loading ? (
          <LoadingSkeleton rows={4} />
        ) : (
          <ResponsiveTable
            rows={items}
            rowKey={(c) => c.id}
            emptyTitle="No customers found"
            emptyDescription="Registered customers will appear here with masked contact information in list views."
            columns={[
              { key: 'name', header: 'Customer', render: (c) => <strong>{c.display_name}</strong> },
              {
                key: 'email',
                header: 'Masked Contact',
                render: (c) => <span className="mono">{c.masked_email}</span>,
              },
              {
                key: 'orders',
                header: 'Orders',
                align: 'right',
                render: (c) => <Badge variant="neutral">{c.order_count}</Badge>,
              },
              {
                key: 'status',
                header: 'Status',
                render: (c) => <StatusBadge status={c.anonymized_at ? 'anonymized' : c.status} />,
              },
              {
                key: 'act',
                header: 'Profile',
                align: 'right',
                render: (c) => (
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    onClick={() => void openDetail(c.id)}
                  >
                    <Eye size={14} aria-hidden="true" />
                    Inspect
                  </button>
                ),
              },
            ]}
          />
        )}
      </div>

      <Modal open={Boolean(detail)} title="Customer Profile" onClose={() => setDetail(null)} size="lg">
        {detail && (
          <div className="stack-md">
            <div className="grid-2">
              <div>
                <div className="field-hint">Email</div>
                <div className="mono">{detail.email}</div>
              </div>
              <div>
                <div className="field-hint">Phone</div>
                <div className="mono">{detail.phone ?? '—'}</div>
              </div>
              <div>
                <div className="field-hint">Status</div>
                <StatusBadge status={detail.anonymized_at ? 'anonymized' : detail.status} />
              </div>
              <div>
                <div className="field-hint">Joined</div>
                <div className="num">{formatDateTime(detail.created_at)}</div>
              </div>
            </div>

            <h3 style={{ fontSize: '0.95rem' }}>Recent Orders ({detail.recent_orders.length})</h3>
            <ResponsiveTable
              rows={detail.recent_orders}
              rowKey={(o) => o.id}
              emptyTitle="No orders"
              emptyDescription="This customer has not placed any orders yet."
              columns={[
                {
                  key: 'num',
                  header: 'Order',
                  render: (o) => (
                    <Link to={`/orders/${o.id}`} className="mono" onClick={() => setDetail(null)}>
                      {o.order_number}
                    </Link>
                  ),
                },
                { key: 'pay', header: 'Payment', render: (o) => <StatusBadge status={o.payment_status} /> },
                {
                  key: 'tot',
                  header: 'Total',
                  align: 'right',
                  render: (o) => (
                    <span className="num">{formatMoney(o.total_minor, o.currency)}</span>
                  ),
                },
              ]}
            />

            {canManage && !detail.anonymized_at && (
              <div className="row" style={{ justifyContent: 'flex-end' }}>
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  onClick={() => setConfirmAnon(detail)}
                >
                  <UserX size={14} aria-hidden="true" />
                  Anonymize Customer (GDPR)
                </button>
              </div>
            )}
          </div>
        )}
      </Modal>

      <Modal
        open={Boolean(confirmAnon)}
        title="Confirm Irreversible GDPR Anonymization"
        onClose={() => setConfirmAnon(null)}
      >
        {confirmAnon && (
          <div className="stack-md">
            <div className="banner banner-danger">
              <div className="row" style={{ alignItems: 'flex-start' }}>
                <ShieldAlert size={18} style={{ flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
                <div>
                  <strong>Irreversible Action:</strong> Scrubbing{' '}
                  <code className="mono">{confirmAnon.email}</code> permanently removes personal
                  identifiers and saved addresses. Immutable financial order totals and statutory
                  tax/audit ledgers are retained for accounting integrity.
                </div>
              </div>
            </div>
            <div className="row" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn btn-secondary" onClick={() => setConfirmAnon(null)}>
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-danger"
                disabled={submitting}
                onClick={() => void onAnonymize()}
              >
                {submitting ? 'Anonymizing...' : 'Confirm Anonymization (Step-Up MFA)'}
              </button>
            </div>
          </div>
        )}
      </Modal>
    </div>
  );
};
