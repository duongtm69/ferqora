import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { useAuth } from '../auth/AuthContext';
import { extractApiError, type FormattedApiError } from '../../lib/sdk';
import { formatDateTime } from '../../lib/money';
import {
  Badge,
  ErrorBanner,
  LoadingSkeleton,
  PageHeader,
  ResponsiveTable,
} from '../../components/ui';

interface AuditEventRow {
  readonly id: string;
  readonly actor_type: string;
  readonly actor_id: string;
  readonly action: string;
  readonly target_type: string;
  readonly target_id: string;
  readonly request_id: string;
  readonly occurred_at: string;
}

export const ActivityLogPage: React.FC = () => {
  const { client } = useAuth();
  const [items, setItems] = useState<readonly AuditEventRow[]>([]);
  const [limit, setLimit] = useState(50);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<FormattedApiError | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await client.adminListAuditEvents({ limit });
      setItems(res.items as unknown as AuditEventRow[]);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  }, [client, limit]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <div className="stack-lg">
      <PageHeader
        title="Activity & Security Audit Log"
        subtitle="Append-only PostgreSQL audit ledger (UPDATE/DELETE blocked by database trigger). Credentials and secrets are never recorded."
        actions={
          <div className="row">
            <select
              aria-label="Audit rows limit"
              className="select"
              style={{ width: 120 }}
              value={limit}
              onChange={(e) => setLimit(Number(e.target.value))}
            >
              <option value={25}>25 rows</option>
              <option value={50}>50 rows</option>
              <option value={100}>100 rows</option>
            </select>
            <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load()}>
              <RefreshCw size={14} aria-hidden="true" />
              Refresh
            </button>
          </div>
        }
      />

      <ErrorBanner error={error} onRetry={() => void load()} />

      <div className="card">
        {loading ? (
          <LoadingSkeleton rows={6} />
        ) : (
          <ResponsiveTable
            rows={items}
            rowKey={(e) => e.id}
            emptyTitle="No audit events"
            emptyDescription="Authentication, store configuration, catalog, and financial events appear here automatically."
            columns={[
              {
                key: 'action',
                header: 'Action',
                render: (e) => <span className="mono" style={{ fontWeight: 600 }}>{e.action}</span>,
              },
              {
                key: 'actor',
                header: 'Actor',
                render: (e) => (
                  <div className="row">
                    <Badge variant="neutral">{e.actor_type}</Badge>
                    <span className="mono" style={{ fontSize: '0.78rem' }}>
                      {e.actor_id.slice(0, 12)}
                    </span>
                  </div>
                ),
              },
              {
                key: 'target',
                header: 'Resource',
                render: (e) => (
                  <span>
                    {e.target_type}{' '}
                    <span className="mono" style={{ color: 'var(--text-secondary)' }}>
                      ({e.target_id.slice(0, 8)})
                    </span>
                  </span>
                ),
              },
              {
                key: 'req',
                header: 'Request ID',
                render: (e) => <span className="mono">{e.request_id.slice(0, 12)}</span>,
              },
              {
                key: 'time',
                header: 'Occurred At',
                render: (e) => <span className="num">{formatDateTime(e.occurred_at)}</span>,
              },
            ]}
          />
        )}
      </div>
    </div>
  );
};
